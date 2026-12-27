"""
Acceptance & Security Verification Suite for IAM Phase 02 (IAM.2.1 — IAM.2.8).

Runs strictly against isolated PostgreSQL (`yemenscan_test_db`) — NEVER touches
production `yemenscan_db`.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from sqlalchemy import text

from core.ai_analysis.exceptions import CrossTenantViolationError, RepositoryAccessError
from core.ai_analysis.integration.live_runtime import (
    EphemeralISAERuntimeStore,
    LiveRuntimeAnalysisService,
    LiveRuntimeReportService,
    LiveScanAnalysisInputBuilder,
    ISAERuntimeSettingsStore,
    build_process_runtime_trust_keys,
)
from core.ai_analysis.repositories import AccessContext
from core.db_service import create_target_and_session
from core.legacy_scan_cleanup import (
    analyze_legacy_unowned_scans,
    execute_legacy_unowned_cleanup,
)
from core.scan_access import (
    assert_scan_owner_id,
    authorize_scan_access,
    resolve_owned_scan_session,
    resolve_scan_owner,
)
from core.security import get_password_hash
from core.session import get_session_dir
from core.standalone_nuclei_service import (
    StandaloneNucleiApiError,
    _resolve_owned_nuclei_session,
    enqueue_independent_nuclei_task,
    list_user_nuclei_scans,
)
from core.tasks import (
    celery_run_standalone_tool,
    dispatch_scan_pipeline,
    dispatch_stage1,
    dispatch_standalone_tool,
)
from database import Base, SessionLocal, engine
from init_db import migrate_schema
from models.scan import AIReports, Assets, ScanSessions, Targets, VulnerabilityFindings
from models.user import User, UserRole
from routers.standalone.hub_router import save_standalone_to_db_endpoint
from routers.standalone.schemas import SaveStandaloneReq


def _require_isolated_test_db() -> None:
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"SAFETY ABORT: test_iam_phase02_ownership must run against yemenscan_test_db, got {db_url!r}"
    )


class TestIAMPhase02Ownership(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _require_isolated_test_db()
        Base.metadata.create_all(bind=engine)
        assert migrate_schema() is True

        cls.run_tag = uuid.uuid4().hex[:8]
        cls.created_dirs: list[str] = []
        cls.db = SessionLocal()

        pw = get_password_hash("Phase02Test!2026")
        cls.user_a = User(
            username=f"p2_user_a_{cls.run_tag}",
            email=f"p2_a_{cls.run_tag}@example.test",
            hashed_password=pw,
            role=UserRole.user.value,
            is_active=True,
        )
        cls.user_b = User(
            username=f"p2_user_b_{cls.run_tag}",
            email=f"p2_b_{cls.run_tag}@example.test",
            hashed_password=pw,
            role=UserRole.user.value,
            is_active=True,
        )
        cls.admin_u = User(
            username=f"p2_admin_{cls.run_tag}",
            email=f"p2_adm_{cls.run_tag}@example.test",
            hashed_password=pw,
            role=UserRole.admin.value,
            is_active=True,
        )
        cls.db.add_all([cls.user_a, cls.user_b, cls.admin_u])
        cls.db.commit()
        cls.db.refresh(cls.user_a)
        cls.db.refresh(cls.user_b)
        cls.db.refresh(cls.admin_u)

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            uids = [cls.user_a.id, cls.user_b.id, cls.admin_u.id]
            cls.db.query(ScanSessions).filter(ScanSessions.owner_id.in_(uids)).delete(synchronize_session=False)
            cls.db.query(Targets).filter(Targets.owner_id.in_(uids)).delete(synchronize_session=False)
            cls.db.query(User).filter(User.id.in_(uids)).delete(synchronize_session=False)
            cls.db.commit()
        finally:
            cls.db.close()
        for d in cls.created_dirs:
            shutil.rmtree(d, ignore_errors=True)

    def _track_scan_dir(self, scan_id: str) -> str:
        d = get_session_dir(scan_id)
        self.created_dirs.append(d)
        return d

    # ------------------------------------------------------------------
    # IAM.2.1: PostgreSQL is sole official ownership authority
    # ------------------------------------------------------------------
    def test_iam_2_1_postgres_only_authority_ignores_disk_only_scans(self) -> None:
        disk_only_id = f"standalone_nuclei_20261221_000001_{self.run_tag}_ghost"
        sdir = self._track_scan_dir(disk_only_id)
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as fh:
            json.dump({"scan_id": disk_only_id, "owner_id": self.user_a.id, "tool": "nuclei", "status": "completed"}, fh)

        exists, owner_id = resolve_scan_owner(self.db, disk_only_id)
        self.assertFalse(exists)
        self.assertIsNone(owner_id)

        with self.assertRaises(HTTPException) as ctx:
            authorize_scan_access(self.db, disk_only_id, self.user_a)
        self.assertEqual(ctx.exception.status_code, 404)

        listed = list_user_nuclei_scans(self.db, self.user_a)
        self.assertNotIn(disk_only_id, [s["scan_id"] for s in listed["scans"]])

    # ------------------------------------------------------------------
    # IAM.2.2: Composite (owner_id, domain_name) prevents cross-user mixing
    # ------------------------------------------------------------------
    def test_iam_2_2_same_domain_isolated_per_owner(self) -> None:
        shared_domain = f"shared-{self.run_tag}.example.com"
        scan_a = f"scan_20261221_a_{self.run_tag}"
        scan_b = f"scan_20261221_b_{self.run_tag}"

        t_a, s_a = create_target_and_session(self.db, shared_domain, scan_a, owner_id=self.user_a.id, initial_status="completed")
        t_b, s_b = create_target_and_session(self.db, shared_domain, scan_b, owner_id=self.user_b.id, initial_status="completed")

        self.assertNotEqual(t_a.id, t_b.id)
        self.assertEqual(t_a.owner_id, self.user_a.id)
        self.assertEqual(t_b.owner_id, self.user_b.id)
        self.assertEqual(s_a.target_id, t_a.id)
        self.assertEqual(s_b.target_id, t_b.id)

        # Reject unowned creation
        with self.assertRaises(ValueError):
            create_target_and_session(self.db, shared_domain, f"scan_unowned_{self.run_tag}", owner_id=None)

        # Reject cross-owner scan_id overwrite
        with self.assertRaises(PermissionError):
            create_target_and_session(self.db, shared_domain, scan_a, owner_id=self.user_b.id)

    # ------------------------------------------------------------------
    # IAM.2.3 & IAM.2.7: Pre-schedule DB registration + minimal Celery args
    # ------------------------------------------------------------------
    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_iam_2_3_and_2_7_standalone_registers_before_celery_with_scan_id_only(
        self, mock_apply_async, mock_reachable
    ) -> None:
        # Unowned standalone dispatch must fail closed
        with self.assertRaises(ValueError):
            dispatch_standalone_tool("subfinder", "example.com", owner_id=None, db=self.db)

        observed_db_owner = {}

        def _check_db_before_enqueue(*args, **kwargs):
            # IAM.2.7: args must contain ONLY [scan_id] — NO target domain/options!
            passed_args = kwargs.get("args", [])
            self.assertEqual(len(passed_args), 1)
            sid = passed_args[0]
            self.assertNotIn("secret-target.example.com", json.dumps(passed_args))
            self.assertNotIn("secret-target.example.com", json.dumps(kwargs.get("kwargs", {})))
            # IAM.2.3: PostgreSQL row must ALREADY exist with owner_id before enqueue!
            row = self.db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
            self.assertIsNotNone(row)
            observed_db_owner["owner_id"] = row.owner_id
            observed_db_owner["status"] = row.status
            observed_db_owner["exec_spec"] = (row.stats_summary or {}).get("_exec_spec")
            m = MagicMock()
            m.id = f"standalone_{sid}"
            return m

        mock_apply_async.side_effect = _check_db_before_enqueue

        res = dispatch_standalone_tool(
            "subfinder",
            "secret-target.example.com",
            owner_id=self.user_a.id,
            db=self.db,
        )
        self._track_scan_dir(res["scan_id"])
        self.assertEqual(observed_db_owner["owner_id"], self.user_a.id)
        self.assertEqual(observed_db_owner["status"], "queued")
        self.assertEqual(observed_db_owner["exec_spec"]["tool"], "subfinder")
        self.assertEqual(observed_db_owner["exec_spec"]["target"], "secret-target.example.com")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_full_pipeline.apply_async")
    @patch("core.tasks.celery_run_stage1.apply_async")
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_iam_2_7_sequential_stage1_and_nuclei_omit_raw_targets_in_broker_args(
        self, mock_standalone, mock_stage1, mock_full, mock_reachable
    ) -> None:
        mock_standalone.return_value = MagicMock(id="task_nuc")
        sid = f"scan_20261221_min_{self.run_tag}"
        secret_dom = f"private-corp-{self.run_tag}.example.com"

        dispatch_scan_pipeline(secret_dom, sid, scan_profile="safe")
        full_kwargs = mock_full.call_args.kwargs
        self.assertEqual(full_kwargs.get("kwargs"), {"scan_id": sid, "scan_profile": "comprehensive", "resume": False})
        self.assertNotIn(secret_dom, json.dumps(full_kwargs, default=str))

        dispatch_stage1(sid, secret_dom)
        s1_args = mock_stage1.call_args.kwargs.get("args", [])
        self.assertEqual(s1_args, [sid])
        self.assertNotIn(secret_dom, json.dumps(s1_args))

        enqueue_independent_nuclei_task(
            scan_id=f"standalone_nuclei_{self.run_tag}",
            clean_target=f"https://{secret_dom}",
            repository_version_id="ver-1",
            frozen_template_ids=["cve-2024-0001"],
            rate_limit=100,
            concurrency=10,
        )
        nuc_args = mock_standalone.call_args.kwargs.get("args", [])
        self.assertEqual(nuc_args, [f"standalone_nuclei_{self.run_tag}"])
        self.assertNotIn(secret_dom, json.dumps(nuc_args))

    # ------------------------------------------------------------------
    # IAM.2.4: Guarded Legacy Cleanup Dry-Run + Execution + Safety Gates
    # ------------------------------------------------------------------
    def test_iam_2_4_guarded_cleanup_aborts_on_active_and_deletes_confirmed_only(self) -> None:
        # Temporarily relax NOT NULL in isolated yemenscan_test_db to simulate legacy NULL rows
        temp_scans_dir = tempfile.mkdtemp(prefix="yemscan_p2_cleanup_")
        try:
            self.db.execute(text("ALTER TABLE targets ALTER COLUMN owner_id DROP NOT NULL"))
            self.db.execute(text("ALTER TABLE scan_sessions ALTER COLUMN owner_id DROP NOT NULL"))
            self.db.commit()

            legacy_tid = self.db.execute(
                text(
                    "INSERT INTO targets (domain_name, created_at, owner_id) "
                    "VALUES (:dom, NOW(), NULL) RETURNING id"
                ),
                {"dom": f"legacy-unowned-{self.run_tag}.example"},
            ).scalar_one()
            legacy_sid = f"scan_legacy_unowned_{self.run_tag}"
            self.db.execute(
                text(
                    "INSERT INTO scan_sessions (scan_id, target_id, status, progress, started_at, owner_id) "
                    "VALUES (:sid, :tid, 'running', 10, NOW(), NULL)"
                ),
                {"sid": legacy_sid, "tid": legacy_tid},
            )
            self.db.execute(
                text("INSERT INTO assets (scan_id, url, is_api) VALUES (:sid, 'https://legacy.test', FALSE)"),
                {"sid": legacy_sid},
            )
            self.db.commit()

            # Create confined file inside temp_scans_dir
            legacy_dir = Path(temp_scans_dir) / legacy_sid
            legacy_dir.mkdir(parents=True, exist_ok=True)
            (legacy_dir / "status.json").write_text(json.dumps({"scan_id": legacy_sid, "owner_id": None}), encoding="utf-8")
            (legacy_dir / "raw.txt").write_text("legacy output", encoding="utf-8")

            # 1. Dry run must detect active unowned scan and block deletion
            dry = analyze_legacy_unowned_scans(self.db, scans_dir=temp_scans_dir)
            self.assertFalse(dry["safe_to_delete"])
            self.assertEqual(len(dry["active_unowned"]), 1)
            with self.assertRaises(RuntimeError):
                execute_legacy_unowned_cleanup(self.db, dry_run=False, scans_dir=temp_scans_dir)

            # 2. Mark completed and execute guarded cleanup
            self.db.execute(
                text("UPDATE scan_sessions SET status = 'completed' WHERE scan_id = :sid"),
                {"sid": legacy_sid},
            )
            self.db.commit()

            res = execute_legacy_unowned_cleanup(self.db, dry_run=False, scans_dir=temp_scans_dir)
            self.assertEqual(res["deleted"]["scan_sessions"], 1)
            self.assertEqual(res["deleted"]["assets"], 1)
            self.assertEqual(res["deleted"]["targets"], 1)
            self.assertEqual(res["deleted"]["disk_dirs_deleted"], 1)
            self.assertEqual(res["deleted"]["disk_files_deleted"], 2)
            self.assertTrue(res["post_verification"]["all_checks_passed"])
            self.assertFalse(legacy_dir.exists())
        finally:
            self.db.execute(text("DELETE FROM scan_sessions WHERE owner_id IS NULL"))
            self.db.execute(text("DELETE FROM targets WHERE owner_id IS NULL"))
            self.db.execute(text("ALTER TABLE targets ALTER COLUMN owner_id SET NOT NULL"))
            self.db.execute(text("ALTER TABLE scan_sessions ALTER COLUMN owner_id SET NOT NULL"))
            self.db.commit()
            shutil.rmtree(temp_scans_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # IAM.2.5: Unified ownership across Sequential, Independent, ISAE, Reports
    # ------------------------------------------------------------------
    def test_iam_2_5_unified_ownership_across_all_subsystems(self) -> None:
        nuc_sid = f"standalone_nuclei_20261221_uni_{self.run_tag}"
        create_target_and_session(self.db, f"uni-{self.run_tag}.example.com", nuc_sid, owner_id=self.user_a.id)

        # Sequential guard: owner passes, other user & admin denied (IAM.4.8: 404 anti-enumeration)
        self.assertEqual(authorize_scan_access(self.db, nuc_sid, self.user_a), self.user_a.id)
        for intruder in (self.user_b, self.admin_u):
            with self.assertRaises(HTTPException) as ctx:
                authorize_scan_access(self.db, nuc_sid, intruder)
            self.assertEqual(ctx.exception.status_code, 404)

        # Independent Nuclei guard: owner passes, admin & other user denied (IAM.4.8: 404 anti-enumeration)
        st, _ = _resolve_owned_nuclei_session(self.db, nuc_sid, self.user_a)
        self.assertEqual(st["scan_id"], nuc_sid)
        for intruder in (self.user_b, self.admin_u):
            with self.assertRaises(StandaloneNucleiApiError) as ctx:
                _resolve_owned_nuclei_session(self.db, nuc_sid, intruder)
            self.assertEqual(ctx.exception.status_code, 404)

        # ISAE & Reports live services: admin & other user denied (CrossTenantViolationError), missing -> RepositoryAccessError
        trust = build_process_runtime_trust_keys()
        store = EphemeralISAERuntimeStore(ram_ipc_dir=None, ipc_hmac_key=trust.validation_binding_key)
        settings_store = ISAERuntimeSettingsStore(SessionLocal)
        analysis_svc = LiveRuntimeAnalysisService(
            session_factory=SessionLocal,
            settings_store=settings_store,
            runtime_store=store,
            trust_keys=trust,
        )
        report_svc = LiveRuntimeReportService(
            session_factory=SessionLocal,
            runtime_store=store,
            trust_keys=trust,
        )

        # Owner succeeds listing empty analyses/reports
        self.assertEqual(analysis_svc.list_scan_analyses(access=AccessContext(owner_id=self.user_a.id, scan_id=nuc_sid)), ())
        self.assertEqual(report_svc.list_scan_reports(access=AccessContext(owner_id=self.user_a.id, scan_id=nuc_sid)), ())

        # Other user & admin rejected identically across ISAE and Reports
        for intruder in (self.user_b, self.admin_u):
            bad_ctx = AccessContext(owner_id=intruder.id, scan_id=nuc_sid)
            with self.assertRaises(CrossTenantViolationError):
                analysis_svc.list_scan_analyses(access=bad_ctx)
            with self.assertRaises(CrossTenantViolationError):
                report_svc.list_scan_reports(access=bad_ctx)

        # Missing scan -> RepositoryAccessError (404)
        missing_ctx = AccessContext(owner_id=self.user_a.id, scan_id=f"scan_missing_{self.run_tag}")
        with self.assertRaises(RepositoryAccessError):
            analysis_svc.list_scan_analyses(access=missing_ctx)
        with self.assertRaises(RepositoryAccessError):
            report_svc.list_scan_reports(access=missing_ctx)

    # ------------------------------------------------------------------
    # IAM.2.6: Standalone persistence integrity (rejects forged client JSON)
    # ------------------------------------------------------------------
    def test_iam_2_6_save_to_db_uses_verified_server_results_and_blocks_forgery(self) -> None:
        sid = f"standalone_subfinder_20261221_int_{self.run_tag}"
        sdir = self._track_scan_dir(sid)
        os.makedirs(sdir, exist_ok=True)
        create_target_and_session(
            self.db,
            f"int-{self.run_tag}.example.com",
            sid,
            owner_id=self.user_a.id,
            initial_status="queued",
            current_stage="queued_subfinder",
            stats_summary={"_exec_spec": {"mode": "standalone", "tool": "subfinder", "target": f"int-{self.run_tag}.example.com", "options": {}}},
        )

        # 1. Incomplete scan must be rejected with 409 Conflict
        with self.assertRaises(HTTPException) as ctx_409:
            save_standalone_to_db_endpoint(
                SaveStandaloneReq(scan_id=sid, tool="subfinder", results={"subdomains": ["https://forged.evil"]}),
                db=self.db,
                current_user=self.user_a,
            )
        self.assertEqual(ctx_409.exception.status_code, 409)

        # 2. Write verified server-side results.json and mark completed
        with open(os.path.join(sdir, "results.json"), "w", encoding="utf-8") as rf:
            json.dump({"tool": "subfinder", "status": "success", "subdomains": ["https://verified.example.com"]}, rf)
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": sid, "owner_id": self.user_a.id, "tool": "subfinder", "status": "completed", "is_completed": True}, sf)

        # 3. Cross-user save attempt must be blocked (IAM.4.8: 404 anti-enumeration)
        with self.assertRaises(HTTPException) as ctx_404:
            save_standalone_to_db_endpoint(
                SaveStandaloneReq(scan_id=sid, tool="subfinder"),
                db=self.db,
                current_user=self.user_b,
            )
        self.assertEqual(ctx_404.exception.status_code, 404)

        # 4. Owner save with forged client results must IGNORE client results and persist ONLY verified server results!
        out = save_standalone_to_db_endpoint(
            SaveStandaloneReq(
                scan_id=sid,
                tool="subfinder",
                results={"subdomains": ["https://forged-by-client.evil"]},
            ),
            db=self.db,
            current_user=self.user_a,
        )
        self.assertEqual(out["status"], "success")
        self.assertEqual(out["scan_id"], sid)
        saved_urls = [a.url for a in self.db.query(Assets).filter(Assets.scan_id == sid).all()]
        self.assertEqual(saved_urls, ["https://verified.example.com"])
        self.assertNotIn("https://forged-by-client.evil", saved_urls)

    # ------------------------------------------------------------------
    # IAM.2.8: DB3-compatible constraints & indexes verified in PostgreSQL
    # ------------------------------------------------------------------
    def test_iam_2_8_db3_compatible_constraints_and_indexes_present(self) -> None:
        constraints = {
            r[0]
            for r in self.db.execute(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE conrelid IN ('users'::regclass, 'targets'::regclass, 'scan_sessions'::regclass)"
                )
            ).fetchall()
        }
        self.assertIn("uq_targets_owner_domain", constraints)
        self.assertIn("ck_users_role_valid", constraints)

        indexes = {
            r[0]
            for r in self.db.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE schemaname = 'public' AND tablename IN ('targets', 'scan_sessions')"
                )
            ).fetchall()
        }
        self.assertNotIn("ix_targets_domain_name", indexes)
        self.assertIn("ix_targets_owner_id", indexes)
        self.assertIn("ix_scan_sessions_owner_id", indexes)
        self.assertIn("ix_scan_sessions_owner_started", indexes)
        self.assertIn("ix_scan_sessions_status", indexes)

        nullability = {
            (r[0], r[1]): r[2]
            for r in self.db.execute(
                text(
                    "SELECT table_name, column_name, is_nullable "
                    "FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND column_name = 'owner_id' "
                    "  AND table_name IN ('targets', 'scan_sessions')"
                )
            ).fetchall()
        }
        self.assertEqual(nullability[("targets", "owner_id")], "NO")
        self.assertEqual(nullability[("scan_sessions", "owner_id")], "NO")


if __name__ == "__main__":
    unittest.main()
