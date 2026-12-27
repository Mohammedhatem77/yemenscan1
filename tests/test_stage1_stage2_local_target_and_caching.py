"""
Targeted tests for Stage 1 (Safe Target Policy endpoint) and Stage 2
(Tamper-evident snapshot verification cache, content-stat readiness caches,
shared headless readiness reuse, and single-pass post-egress integrity validation).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from core import nuclei_repository_service as repo_svc
from core.auth_vars_readiness import (
    AuthVarsReadinessService,
    _GLOBAL_AUTH_VARS_CACHE,
    _auth_vars_snap_key,
)
from core.dast_readiness import DastReadinessService, _GLOBAL_DAST_CACHE
from core.headless_readiness import (
    DockerHeadlessProbeExecutor,
    HeadlessReadinessReport,
    HeadlessReadinessService,
    _GLOBAL_HEADLESS_READY_CACHE,
)
from core.nuclei_execution_engine import (
    ExecutionContext,
    ExecutionSecurityValidator,
    NucleiExecutionContract,
    NucleiExecutionEngine,
)
from core.sequential_execution_planner import PlanIntegrityError
from core.dependencies import get_current_user
from core.target_validator import LabEnvironmentConfig, LabTargetEntry
from main import app
from models.user import User


# ---------------------------------------------------------------------------
# Stage 1: Safe GET /api/system/target-policy
# ---------------------------------------------------------------------------

def test_target_policy_production_hides_lab_targets():
    client = TestClient(app)
    assert client.get("/api/system/target-policy").status_code == 401
    prod_cfg = LabEnvironmentConfig(
        environment="production",
        allow_local_lab=False,
        default_lab_network="ys_lab_secret_net",
        registered_targets=(
            LabTargetEntry(
                registration_id="lab_juice",
                input_aliases=("juice-shop", "http://juice-shop:3000"),
                destination_host="juice-shop",
                authorized_ports=(3000,),
                allowed_schemes=("http",),
                network_name="ys_lab_secret_net",
                description="Juice Shop",
            ),
        ),
    )
    prev_override = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="policy_tester", role="user", is_active=True
    )
    try:
        with patch("core.target_validator.get_lab_environment_config", return_value=prod_cfg):
            resp = client.get("/api/system/target-policy")
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_current_user] = prev_override
        else:
            app.dependency_overrides.pop(get_current_user, None)
    assert resp.status_code == 200
    body = resp.json()
    assert body["local_lab_enabled"] is False
    assert body["registered_lab_targets"] == []
    assert "ys_lab_secret_net" not in json.dumps(body)


def test_target_policy_development_exposes_only_safe_lab_metadata():
    client = TestClient(app)
    assert client.get("/api/system/target-policy").status_code == 401
    dev_cfg = LabEnvironmentConfig(
        environment="development",
        allow_local_lab=True,
        default_lab_network="ys_lab_internal_net",
        registered_targets=(
            LabTargetEntry(
                registration_id="lab_juice",
                input_aliases=("juice-shop", "juice-shop:3000"),
                destination_host="juice-shop",
                authorized_ports=(3000,),
                allowed_schemes=("http",),
                network_name="ys_lab_internal_net",
                description="OWASP Juice Shop",
            ),
        ),
    )
    prev_override = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, username="policy_tester", role="user", is_active=True
    )
    try:
        with patch("core.target_validator.get_lab_environment_config", return_value=dev_cfg):
            resp = client.get("/api/system/target-policy")
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_current_user] = prev_override
        else:
            app.dependency_overrides.pop(get_current_user, None)
    assert resp.status_code == 200
    body = resp.json()
    assert body["local_lab_enabled"] is True
    assert len(body["registered_lab_targets"]) == 1
    entry = body["registered_lab_targets"][0]
    assert entry["id"] == "lab_juice"
    assert entry["display_target"] == "http://juice-shop:3000"
    assert entry["authorized_ports"] == [3000]
    assert entry["allowed_schemes"] == ["http"]
    # Never leak internal Docker network names or DB/Redis hosts
    serialized = json.dumps(body)
    assert "ys_lab_internal_net" not in serialized
    assert "postgres" not in serialized
    assert "redis" not in serialized


# ---------------------------------------------------------------------------
# Stage 2: Snapshot Integrity Cache + Tamper Detection
# ---------------------------------------------------------------------------

def test_snapshot_verify_cache_hit_and_tamper_invalidation(tmp_path):
    snap_dir = tmp_path / "snap_v1"
    snap_dir.mkdir()
    tpl_file = snap_dir / "test.yaml"
    tpl_file.write_text("id: test-1\ninfo:\n  name: Test\n", encoding="utf-8")

    # Backdate mtime by 10 seconds so it is outside the 2-second safety window
    old_ts = time.time() - 10.0
    os.utime(tpl_file, (old_ts, old_ts))

    expected_hash, file_count, _ = repo_svc.compute_deterministic_snapshot_hash(str(snap_dir))
    assert file_count == 1

    fake_version = MagicMock()
    fake_version.id = "ver-cache-test"
    fake_version.repository_path = str(snap_dir)
    fake_version.snapshot_hash = expected_hash

    cache_file = tmp_path / ".snapshot_verify_cache.json"
    with (
        patch.object(repo_svc, "_SNAPSHOT_VERIFY_CACHE_FILE", str(cache_file)),
        patch.object(repo_svc, "_VERIFIED_SNAPSHOT_CACHE", {}),
        patch.object(repo_svc, "_DISK_CACHE_LOADED", False),
        patch.object(repo_svc, "get_version", return_value=fake_version),
    ):
        # 1st call: cold miss -> full SHA-256 hash
        ok1, info1 = repo_svc.verify_snapshot_integrity("ver-cache-test", db=MagicMock())
        assert ok1 is True
        assert info1["cache_hit"] is False
        assert cache_file.is_file()

        # 2nd call: warm cache hit (zero file reads for unchanged aged snapshot)
        ok2, info2 = repo_svc.verify_snapshot_integrity("ver-cache-test", db=MagicMock())
        assert ok2 is True
        assert info2["cache_hit"] is True

        # Verified stat map is available for post-egress check
        smap = repo_svc.get_verified_snapshot_stat_map("ver-cache-test", expected_hash, str(snap_dir))
        assert smap is not None
        assert "test.yaml" in smap

        # Tamper with file (even if backdated again) -> stat mismatch forces re-hash and detects tamper!
        os.chmod(tpl_file, stat.S_IWRITE | stat.S_IREAD)
        tpl_file.write_text("id: test-1\ninfo:\n  name: TAMPERED\n", encoding="utf-8")
        os.utime(tpl_file, (old_ts, old_ts))

        ok3, info3 = repo_svc.verify_snapshot_integrity("ver-cache-test", db=MagicMock())
        assert ok3 is False
        assert info3["cache_hit"] is False
        assert info3["actual_hash"] != expected_hash
        # Stale cache entry must be purged on failure
        assert repo_svc.get_verified_snapshot_stat_map("ver-cache-test", expected_hash, str(snap_dir)) is None


def test_snapshot_fresh_file_never_bypasses_hash_check(tmp_path):
    """Files created/modified within the 2-second mtime safety window always re-hash."""
    snap_dir = tmp_path / "snap_fresh"
    snap_dir.mkdir()
    tpl_file = snap_dir / "fresh.yaml"
    tpl_file.write_text("id: fresh-1\ninfo:\n  name: Fresh\n", encoding="utf-8")

    expected_hash, _, _ = repo_svc.compute_deterministic_snapshot_hash(str(snap_dir))
    fake_version = MagicMock()
    fake_version.id = "ver-fresh-test"
    fake_version.repository_path = str(snap_dir)
    fake_version.snapshot_hash = expected_hash

    cache_file = tmp_path / ".snapshot_verify_cache.json"
    with (
        patch.object(repo_svc, "_SNAPSHOT_VERIFY_CACHE_FILE", str(cache_file)),
        patch.object(repo_svc, "_VERIFIED_SNAPSHOT_CACHE", {}),
        patch.object(repo_svc, "_DISK_CACHE_LOADED", False),
        patch.object(repo_svc, "get_version", return_value=fake_version),
    ):
        ok1, info1 = repo_svc.verify_snapshot_integrity("ver-fresh-test", db=MagicMock())
        assert ok1 is True
        assert info1["cache_hit"] is False
        ok2, info2 = repo_svc.verify_snapshot_integrity("ver-fresh-test", db=MagicMock())
        assert ok2 is True
        assert info2["cache_hit"] is False


# ---------------------------------------------------------------------------
# Stage 2: Readiness Shared Disk Cache (AuthVars & DAST)
# ---------------------------------------------------------------------------

def test_auth_vars_and_dast_shared_disk_cache_persists_and_reloads(tmp_path):
    snap_dir = tmp_path / "snap_readiness"
    (snap_dir / "dast").mkdir(parents=True)
    tpl_path = snap_dir / "dast" / "sample.yaml"
    tpl_path.write_text(
        "id: sample-dast\ninfo:\n  name: Sample DAST\n  severity: medium\n"
        "http:\n  - method: GET\n    path:\n      - '{{BaseURL}}'\n    fuzzing:\n      - part: query\n",
        encoding="utf-8",
    )
    old_ts = time.time() - 10.0
    os.utime(tpl_path, (old_ts, old_ts))

    cache_dir = tmp_path / "readiness_cache"
    snap_key = _auth_vars_snap_key(str(snap_dir))

    with (
        patch("core.auth_vars_readiness._READINESS_CACHE_DIR", str(cache_dir)),
        patch("core.auth_vars_readiness._GLOBAL_AUTH_VARS_CACHE", {}),
        patch("core.dast_readiness._DAST_READINESS_CACHE_DIR", str(cache_dir)),
        patch("core.dast_readiness._GLOBAL_DAST_CACHE", {}),
    ):
        av1 = AuthVarsReadinessService(snapshot_dir=str(snap_dir))
        req1 = av1.inspect_template("sample-dast", "dast/sample.yaml", protocols=["http"], tags=["dast"])
        av1.flush_disk_cache()

        dast1 = DastReadinessService(snapshot_dir=str(snap_dir))
        dreq1 = dast1.inspect_template("sample-dast", "dast/sample.yaml", protocols=["http"], tags=["dast"])
        dast1.flush_disk_cache()

        assert (cache_dir / f"auth_vars_{snap_key}.json").is_file()
        assert (cache_dir / f"dast_{snap_key}.json").is_file()

        # Simulate fresh worker process (empty in-memory global dict) reloading from disk without parsing YAML
        with (
            patch("core.auth_vars_readiness._GLOBAL_AUTH_VARS_CACHE", {}),
            patch("core.dast_readiness._GLOBAL_DAST_CACHE", {}),
            patch("core.auth_vars_readiness.load_template_auth_vars_requirements", side_effect=AssertionError("Should hit disk cache")),
            patch("core.dast_readiness.load_dast_template_requirements", side_effect=AssertionError("Should hit disk cache")),
        ):
            av2 = AuthVarsReadinessService(snapshot_dir=str(snap_dir))
            req2 = av2.inspect_template("sample-dast", "dast/sample.yaml", protocols=["http"], tags=["dast"])
            assert req2.template_id == req1.template_id
            # Per-instance cache must still record entry so planning_metrics counter stays accurate
            assert len(av2._cache) == 1

            dast2 = DastReadinessService(snapshot_dir=str(snap_dir))
            dreq2 = dast2.inspect_template("sample-dast", "dast/sample.yaml", protocols=["http"], tags=["dast"])
            assert dreq2.required_fuzz_parts == dreq1.required_fuzz_parts


# ---------------------------------------------------------------------------
# Stage 2: Headless Global Cache Scoped to Docker Executor Only
# ---------------------------------------------------------------------------

def test_headless_global_cache_reuses_ready_report_for_docker_executor():
    fake_ready = HeadlessReadinessReport(
        ready=True,
        checked_at="2026-12-20T00:00:00+00:00",
        elapsed_seconds=1.0,
        engine_version="v3.11.1",
        engine_image="projectdiscovery/nuclei:v3.11.1@sha256:test",
        engine_image_digest="sha256:test",
        browser_available=True,
        browser_binary_path="/usr/bin/chromium",
        browser_version="150",
        engine_compatible=True,
        browser_launch_ok=True,
        isolation_verified=True,
        resources_ok=True,
    )
    mock_exec = MagicMock(spec=DockerHeadlessProbeExecutor)
    with patch("core.headless_readiness._GLOBAL_HEADLESS_READY_CACHE", {}) as gcache:
        svc = HeadlessReadinessService(executor=mock_exec, cache_ttl_seconds=300.0)
        gkey = svc._global_cache_key()
        assert gkey is not None
        gcache[gkey] = (fake_ready, time.monotonic())
        assert svc.has_fresh_ready_report() is True
        rep = svc.check_readiness(force_refresh=False)
        assert rep.ready is True
        mock_exec.run_probe.assert_not_called()

    # Non-Docker custom mock executor must NEVER use the global cache
    custom_exec = MagicMock()
    svc_custom = HeadlessReadinessService(executor=custom_exec, cache_ttl_seconds=300.0)
    assert svc_custom._global_cache_key() is None


# ---------------------------------------------------------------------------
# Stage 2: Single-pass Validation + Tampered File Detection in post-egress
# ---------------------------------------------------------------------------

def test_verify_post_egress_integrity_detects_tampered_template(tmp_path):
    snap = tmp_path / "snap"
    snap.mkdir()
    tpl = snap / "http.yaml"
    tpl.write_text("id: h1\n", encoding="utf-8")
    real_hash = hashlib.sha256(tpl.read_bytes()).hexdigest()

    entry = MagicMock()
    entry.template_id = "h1"
    entry.relative_path = "http.yaml"
    entry.content_hash = real_hash

    ctx = ExecutionContext(
        scan_job_id="job-1",
        scan_mode="sequential",
        owner_id="1",
        primary_target="example.com",
        authorized_scopes=["example.com"],
        repository_version_id="ver-1",
        session_dir=str(tmp_path),
    )
    contract = MagicMock(spec=NucleiExecutionContract)
    contract.context = ctx
    contract.repository_version_id = "ver-1"
    contract.repository_snapshot_hash = "snap-hash"
    contract.planned_templates = [entry]
    contract.planned_execution_groups = []
    contract.execution_requirements = {}

    validator = ExecutionSecurityValidator()
    # Passes when intact
    validator.verify_post_egress_integrity(
        contract=contract,
        trusted_snapshot_dir=str(snap),
        verify_template_hashes=True,
        verify_full_snapshot_tree=False,
        verify_live_headless=False,
    )

    # Tamper -> must raise PlanIntegrityError
    tpl.write_text("id: h1\n# tampered\n", encoding="utf-8")
    with pytest.raises(PlanIntegrityError, match="hash mismatch"):
        validator.verify_post_egress_integrity(
            contract=contract,
            trusted_snapshot_dir=str(snap),
            verify_template_hashes=True,
            verify_full_snapshot_tree=False,
            verify_live_headless=False,
        )
