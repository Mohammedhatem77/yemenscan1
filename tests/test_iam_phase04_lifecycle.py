"""
Acceptance & Security Verification Suite for IAM Phase 04 (IAM.4.1 — IAM.4.8).

Tests executed strictly against isolated PostgreSQL (`yemenscan_test_db`) + live Redis
(and simulated Redis outages for Fail-Closed / auth_version durability tests).
NEVER modifies production `yemenscan_db`.

Coverage:
- IAM.4.1: Unified central RBAC dependencies across protected user/admin/operational APIs.
- IAM.4.2: Profile editing (`PATCH /api/auth/me/profile`) persisted in PostgreSQL (`full_name`, `email`, `updated_at`),
           rejecting privilege-escalation field injection (`role`, `is_active`, `auth_version`).
- IAM.4.3: Password change (`POST /api/auth/change-password`) verifying current password, hashing with Argon2id,
           and revoking ALL active multi-device sessions immediately.
- IAM.4.4: Account role/status/password/logout-all session invalidation GUARANTEED even under concurrent
           requests or transient Redis revocation outages via PostgreSQL `users.auth_version` fence.
- IAM.4.5: Queued background Celery/fallback tasks refused safely when owner account is disabled in PostgreSQL,
           while normal browser logout / session expiry NEVER stops or blocks running/queued scans.
- IAM.4.6: Disabling an account with active/queued scans and active ISAE analyses safely cancels both while
           preserving partial findings/assets and without touching other users' resources.
- IAM.4.7: Real multi-threaded concurrent PostgreSQL transaction test proving two active System Administrators
           simultaneously attempting to demote or disable each other CANNOT reduce active admins to 0 (exactly 1
           succeeds with 200 OK and 1 fails with 409 Conflict via `SELECT ... FOR UPDATE`).
- IAM.4.8: Standardized HTTP 401 / 403 / 404 / 409 response contract across auth, admin, scans, ISAE, and reports,
           plus React UI source verification confirming fake profile/password/settings stubs are removed.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid
from typing import Any, Dict, List, Optional, Tuple

import main
from core.account_lifecycle import cancel_active_workloads_for_disabled_user
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.integration.live_runtime import (
    EphemeralISAERuntimeStore,
    _RuntimeAnalysisEntry,
    build_process_runtime_trust_keys,
)
from core.db_service import create_target_and_session
from core.security import get_password_hash, verify_password
from core.session import get_session_dir
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_session,
    revoke_all_user_sessions,
    set_redis_client_override,
)
from core.tasks import (
    celery_run_full_pipeline,
    celery_run_stage1,
    celery_run_stage2,
    celery_run_stage3,
    celery_run_standalone_tool,
    celery_run_tool,
)
from database import Base, SessionLocal, engine
from init_db import migrate_schema
from models.scan import Assets, ScanSessions, Targets, VulnerabilityFindings
from models.user import User, UserRole
from routers.admin_users import UpdateUserRoleRequest, UpdateUserStatusRequest, update_user_role, update_user_status

ROOT = Path(__file__).resolve().parents[1]


def _require_isolated_test_db() -> None:
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"SAFETY ABORT: test_iam_phase04_lifecycle must run against yemenscan_test_db, got {db_url!r}"
    )


class _ASGIResult:
    def __init__(self, status_code: int, raw_headers: List[Tuple[str, str]], body: bytes) -> None:
        self.status_code = status_code
        self.headers: Dict[str, str] = {k.lower(): v for k, v in raw_headers}
        self.set_cookies: List[str] = [v for k, v in raw_headers if k.lower() == "set-cookie"]
        self.text = body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)

    def cookie_value(self, name: str) -> Optional[str]:
        prefix = f"{name}="
        for raw in self.set_cookies:
            if raw.startswith(prefix):
                return raw.split(";", 1)[0].split("=", 1)[1]
        return None


def _asgi_request(
    method: str,
    path: str,
    *,
    json_body: Any = None,
    cookies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    client_ip: str = "127.0.0.1",
) -> _ASGIResult:
    parsed = urlsplit(path)
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    hdr_map: Dict[str, str] = {"host": "127.0.0.1:8000"}
    if json_body is not None:
        hdr_map["content-type"] = "application/json"
    if cookies:
        hdr_map["cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items() if v is not None)
    for k, v in (headers or {}).items():
        hdr_map[k.lower()] = v

    raw_hdrs = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in hdr_map.items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": parsed.path,
        "raw_path": parsed.path.encode("latin-1"),
        "query_string": parsed.query.encode("latin-1"),
        "headers": raw_hdrs,
        "client": (client_ip, 52000),
        "server": ("127.0.0.1", 8000),
    }

    async def _call() -> _ASGIResult:
        status_code = 500
        resp_hdrs: List[Tuple[str, str]] = []
        chunks: List[bytes] = []
        sent_body = False

        async def receive():
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = msg["status"]
                for k, v in msg.get("headers", []):
                    resp_hdrs.append((k.decode("latin-1"), v.decode("latin-1")))
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await main.app(scope, receive, send)
        return _ASGIResult(status_code, resp_hdrs, b"".join(chunks))

    return asyncio.run(_call())


class TestIAMPhase04Lifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _require_isolated_test_db()
        Base.metadata.create_all(bind=engine)
        assert migrate_schema() is True

        cls.run_tag = uuid.uuid4().hex[:8]
        cls.created_dirs: List[str] = []
        cls.created_user_ids: List[int] = []
        cls.db = SessionLocal()
        cls.pw = "Phase04Strong!2026"
        pw_hash = get_password_hash(cls.pw)

        cls.user_a = User(
            username=f"p4_user_a_{cls.run_tag}",
            email=f"p4_a_{cls.run_tag}@example.test",
            full_name="Initial Analyst A",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
        )
        cls.user_b = User(
            username=f"p4_user_b_{cls.run_tag}",
            email=f"p4_b_{cls.run_tag}@example.test",
            full_name="Initial Analyst B",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
        )
        cls.admin_1 = User(
            username=f"p4_admin1_{cls.run_tag}",
            email=f"p4_adm1_{cls.run_tag}@example.test",
            full_name="Primary Admin One",
            hashed_password=pw_hash,
            role=UserRole.admin.value,
            is_active=True,
            auth_version=1,
        )
        cls.db.add_all([cls.user_a, cls.user_b, cls.admin_1])
        cls.db.commit()
        for u in (cls.user_a, cls.user_b, cls.admin_1):
            cls.db.refresh(u)
            cls.created_user_ids.append(u.id)

    @classmethod
    def tearDownClass(cls) -> None:
        set_redis_client_override(None)
        try:
            for uid in cls.created_user_ids:
                try:
                    revoke_all_user_sessions(uid, reason="p4_teardown")
                except Exception:
                    pass
            sids = [
                r[0]
                for r in cls.db.query(ScanSessions.scan_id)
                .filter(ScanSessions.owner_id.in_(cls.created_user_ids))
                .all()
            ]
            if sids:
                cls.db.query(VulnerabilityFindings).filter(
                    VulnerabilityFindings.scan_id.in_(sids)
                ).delete(synchronize_session=False)
                cls.db.query(Assets).filter(Assets.scan_id.in_(sids)).delete(synchronize_session=False)
            cls.db.query(ScanSessions).filter(
                ScanSessions.owner_id.in_(cls.created_user_ids)
            ).delete(synchronize_session=False)
            cls.db.query(Targets).filter(
                Targets.owner_id.in_(cls.created_user_ids)
            ).delete(synchronize_session=False)
            cls.db.query(User).filter(User.id.in_(cls.created_user_ids)).delete(
                synchronize_session=False
            )
            cls.db.commit()
        finally:
            cls.db.close()
        for d in cls.created_dirs:
            shutil.rmtree(d, ignore_errors=True)

    def _login(
        self,
        username: str,
        password: Optional[str] = None,
        client_ip: str = "10.4.0.10",
    ) -> Tuple[str, str, _ASGIResult]:
        res = _asgi_request(
            "POST",
            "/api/auth/login",
            json_body={"username_or_email": username, "password": password or self.pw},
            client_ip=client_ip,
        )
        sid = res.cookie_value(SESSION_COOKIE_NAME) or ""
        csrf = res.cookie_value(CSRF_COOKIE_NAME) or ""
        return sid, csrf, res

    # ------------------------------------------------------------------
    # IAM.4.1 — Unified RBAC across previously unprotected operational APIs
    # ------------------------------------------------------------------
    def test_01_unified_rbac_protects_all_operational_and_admin_endpoints(self) -> None:
        # Unauthenticated calls MUST return 401 (Default Deny)
        for method, path in (
            ("POST", "/api/target/validate?domain=example.com"),
            ("GET", "/api/nuclei/info"),
            ("GET", "/api/templates/status"),
            ("GET", "/api/tools/status"),
            ("GET", "/api/admin/users"),
            ("PATCH", "/api/auth/me/profile"),
            ("POST", "/api/auth/change-password"),
        ):
            r = _asgi_request(method, path)
            self.assertEqual(r.status_code, 401, f"Expected 401 for anonymous {method} {path}, got {r.status_code}")

        # Public health check stays accessible for container healthchecks
        health_r = _asgi_request("GET", "/api/health")
        self.assertEqual(health_r.status_code, 200)

        # Standard user can access user operational endpoints, NEVER admin endpoints (403)
        u_sid, u_csrf, login_r = self._login(self.user_a.username, client_ip="10.4.1.1")
        self.assertEqual(login_r.status_code, 200)
        cookies = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}
        hdrs = {CSRF_HEADER_NAME: u_csrf}

        with patch("core.template_updater.get_template_status", return_value={"status": "ok", "total_templates": 0}), \
             patch("routers.standalone.hub_router.get_tools_readiness_status", return_value={"status": "ok", "tools": {}}), \
             patch("core.stage3_vulnerabilities.get_nuclei_templates_info", return_value=[]), \
             patch("core.template_updater.count_templates", return_value=0), \
             patch("core.runner.is_docker_available", return_value=True):
            self.assertEqual(_asgi_request("GET", "/api/templates/status", cookies=cookies).status_code, 200)
            self.assertEqual(_asgi_request("GET", "/api/tools/status", cookies=cookies).status_code, 200)
            self.assertEqual(_asgi_request("GET", "/api/nuclei/info", cookies=cookies).status_code, 200)

        for method, path, body in (
            ("GET", "/api/admin/users", None),
            ("PATCH", f"/api/admin/users/{self.user_b.id}/role", {"role": "admin"}),
            ("PATCH", f"/api/admin/users/{self.user_b.id}/status", {"is_active": False}),
            ("POST", "/api/templates/update", None),
            ("POST", "/api/enrichment/sync-kev", None),
        ):
            r = _asgi_request(method, path, json_body=body, cookies=cookies, headers=hdrs)
            self.assertEqual(r.status_code, 403, f"Expected 403 for user on {method} {path}, got {r.status_code}")

        revoke_all_user_sessions(self.user_a.id, reason="t01_done")

    # ------------------------------------------------------------------
    # IAM.4.2 — Real Profile Editing Persisted in PostgreSQL
    # ------------------------------------------------------------------
    def test_02_profile_editing_persists_in_postgres_and_blocks_escalation(self) -> None:
        sid, csrf, res = self._login(self.user_a.username, client_ip="10.4.2.1")
        self.assertEqual(res.status_code, 200)
        cookies = {SESSION_COOKIE_NAME: sid, CSRF_COOKIE_NAME: csrf}
        hdrs = {CSRF_HEADER_NAME: csrf}

        # Reject privilege escalation field injection (extra="forbid" -> 422)
        for bad_payload in (
            {"full_name": "Attacker", "role": "admin"},
            {"full_name": "Attacker", "is_active": False},
            {"full_name": "Attacker", "auth_version": 999},
        ):
            r_bad = _asgi_request("PATCH", "/api/auth/me/profile", json_body=bad_payload, cookies=cookies, headers=hdrs)
            self.assertEqual(r_bad.status_code, 422)

        # Duplicate email owned by user_b -> 409 Conflict (IAM.4.8)
        r_dup = _asgi_request(
            "PATCH",
            "/api/auth/me/profile",
            json_body={"email": self.user_b.email},
            cookies=cookies,
            headers=hdrs,
        )
        self.assertEqual(r_dup.status_code, 409)

        # Legitimate profile update persists in PostgreSQL & appears in GET /api/auth/me
        new_name = f"Analyst A Updated {self.run_tag}"
        r_ok = _asgi_request(
            "PATCH",
            "/api/auth/me/profile",
            json_body={"full_name": new_name},
            cookies=cookies,
            headers=hdrs,
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.json()["full_name"], new_name)
        self.assertIsNotNone(r_ok.json()["updated_at"])

        self.db.expire_all()
        reloaded = self.db.query(User).filter(User.id == self.user_a.id).first()
        self.assertEqual(reloaded.full_name, new_name)

        r_me = _asgi_request("GET", "/api/auth/me", cookies=cookies)
        self.assertEqual(r_me.status_code, 200)
        self.assertEqual(r_me.json()["full_name"], new_name)

        revoke_all_user_sessions(self.user_a.id, reason="t02_done")

    # ------------------------------------------------------------------
    # IAM.4.3 — Password Change (Current Check + Argon2id + Multi-Device Revocation)
    # ------------------------------------------------------------------
    def test_03_password_change_verifies_current_hashes_argon2id_and_revokes_all_sessions(self) -> None:
        # Open 2 concurrent device sessions for user_a
        sid1, csrf1, r1 = self._login(self.user_a.username, client_ip="10.4.3.1")
        sid2, csrf2, r2 = self._login(self.user_a.username, client_ip="10.4.3.2")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)

        c1, h1 = {SESSION_COOKIE_NAME: sid1, CSRF_COOKIE_NAME: csrf1}, {CSRF_HEADER_NAME: csrf1}
        c2 = {SESSION_COOKIE_NAME: sid2, CSRF_COOKIE_NAME: csrf2}

        # Wrong current password -> 400 (sessions remain untouched)
        bad_cur = _asgi_request(
            "POST",
            "/api/auth/change-password",
            json_body={
                "current_password": "WrongPassword!999",
                "new_password": "NewStrong!Password2026",
                "confirm_password": "NewStrong!Password2026",
            },
            cookies=c1,
            headers=h1,
        )
        self.assertEqual(bad_cur.status_code, 400)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies=c2).status_code, 200)

        # Reusing same password -> 400
        same_pw = _asgi_request(
            "POST",
            "/api/auth/change-password",
            json_body={
                "current_password": self.pw,
                "new_password": self.pw,
                "confirm_password": self.pw,
            },
            cookies=c1,
            headers=h1,
        )
        self.assertEqual(same_pw.status_code, 400)

        # Valid password change -> Argon2id hash updated, auth_version incremented, ALL sessions revoked
        new_pw = "RotatedArgon2id!2027"
        ok_chg = _asgi_request(
            "POST",
            "/api/auth/change-password",
            json_body={
                "current_password": self.pw,
                "new_password": new_pw,
                "confirm_password": new_pw,
            },
            cookies=c1,
            headers=h1,
        )
        self.assertEqual(ok_chg.status_code, 200)
        self.assertTrue(ok_chg.json()["reauth_required"])

        self.db.expire_all()
        u_db = self.db.query(User).filter(User.id == self.user_a.id).first()
        self.assertTrue(u_db.hashed_password.startswith("$argon2id$"))
        self.assertTrue(verify_password(new_pw, u_db.hashed_password))
        self.assertGreaterEqual(u_db.auth_version, 2)

        # Both device sessions MUST now fail with 401
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies=c1).status_code, 401)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies=c2).status_code, 401)
        self.assertIsNone(get_session(sid1, touch=False))
        self.assertIsNone(get_session(sid2, touch=False))

        # Old password rejected, new password succeeds
        _, _, old_login = self._login(self.user_a.username, password=self.pw, client_ip="10.4.3.3")
        self.assertEqual(old_login.status_code, 401)
        new_sid, _, new_login = self._login(self.user_a.username, password=new_pw, client_ip="10.4.3.4")
        self.assertEqual(new_login.status_code, 200)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: new_sid}).status_code, 200)

        # Restore original password for subsequent tests
        u_db.hashed_password = get_password_hash(self.pw)
        self.db.commit()
        revoke_all_user_sessions(self.user_a.id, reason="t03_done")

    # ------------------------------------------------------------------
    # IAM.4.4 — Session Revocation Survives Simulated Redis Outage via auth_version
    # ------------------------------------------------------------------
    def test_04_auth_version_invalidates_sessions_even_if_redis_revocation_fails(self) -> None:
        adm_sid, adm_csrf, _ = self._login(self.admin_1.username, client_ip="10.4.4.1")
        u_sid, u_csrf, _ = self._login(self.user_b.username, client_ip="10.4.4.2")
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid}).status_code, 200)

        # Simulate Redis revocation throwing SessionStoreUnavailableError during role change
        from core.session_store import SessionStoreUnavailableError

        with patch("routers.admin_users.revoke_all_user_sessions", side_effect=SessionStoreUnavailableError("Redis blip")):
            r_role = _asgi_request(
                "PATCH",
                f"/api/admin/users/{self.user_b.id}/role",
                json_body={"role": "admin"},
                cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
                headers={CSRF_HEADER_NAME: adm_csrf},
            )
            self.assertEqual(r_role.status_code, 200)

        # Even though the old Redis key was NOT deleted during the simulated blip,
        # the PostgreSQL auth_version + role fence MUST reject the old session immediately (401)!
        self.assertIsNotNone(get_session(u_sid, touch=False))
        r_stale = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid})
        self.assertEqual(r_stale.status_code, 401)
        # And get_current_user cleans up the stale Redis key on rejection
        self.assertIsNone(get_session(u_sid, touch=False))

        # Restore user_b back to standard user
        r_back = _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/role",
            json_body={"role": "user"},
            cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
            headers={CSRF_HEADER_NAME: adm_csrf},
        )
        self.assertEqual(r_back.status_code, 200)
        revoke_all_user_sessions(self.admin_1.id, reason="t04_done")

    # ------------------------------------------------------------------
    # IAM.4.5 — Queued Worker Refuses Disabled Owner (Logout Never Stops Scans)
    # ------------------------------------------------------------------
    def test_05_worker_blocks_queued_tasks_for_disabled_user_but_allows_logged_out_active_user(self) -> None:
        # 1. Create a queued sequential scan and standalone scan for user_b
        seq_sid = f"scan_20261222_p4_seq_{self.run_tag}"
        st_sid = f"standalone_subfinder_20261222_p4_{self.run_tag}"
        create_target_and_session(
            self.db,
            f"p4-worker-{self.run_tag}.example.com",
            seq_sid,
            owner_id=self.user_b.id,
            initial_status="queued",
            current_stage="queued",
        )
        create_target_and_session(
            self.db,
            f"p4-worker-st-{self.run_tag}.example.com",
            st_sid,
            owner_id=self.user_b.id,
            initial_status="queued",
            current_stage="queued_subfinder",
            stats_summary={"_exec_spec": {"mode": "standalone", "tool": "subfinder", "target": f"p4-worker-st-{self.run_tag}.example.com", "options": {}}},
        )

        # Confirm active user with ZERO Redis browser sessions is STILL allowed to run
        revoke_all_user_sessions(self.user_b.id, reason="simulate_browser_logout")
        with patch("core.pipeline.run_full_pipeline") as mock_pipe, patch("core.tasks.ingest_scan_from_directory"):
            res_active = celery_run_full_pipeline.run(scan_id=seq_sid)
            self.assertEqual(res_active["status"], "success")
            mock_pipe.assert_called_once()

        # 2. Now disable user_b in PostgreSQL and verify ALL worker task entrypoints refuse execution cleanly
        self.user_b.is_active = False
        self.db.commit()
        try:
            with patch("core.pipeline.run_full_pipeline") as mock_pipe:
                res_seq = celery_run_full_pipeline.run(scan_id=seq_sid)
                self.assertEqual(res_seq["status"], "stopped")
                self.assertEqual(res_seq["reason"], "owner_account_disabled")
                mock_pipe.assert_not_called()

            with patch("core.execution_engine.run_stage1_pipeline") as m1:
                self.assertEqual(celery_run_stage1.run(seq_sid)["reason"], "owner_account_disabled")
                m1.assert_not_called()
            with patch("core.execution_engine.run_stage2_pipeline") as m2:
                self.assertEqual(celery_run_stage2.run(seq_sid)["reason"], "owner_account_disabled")
                m2.assert_not_called()
            with patch("core.execution_engine.run_stage3_pipeline") as m3:
                self.assertEqual(celery_run_stage3.run(seq_sid)["reason"], "owner_account_disabled")
                m3.assert_not_called()
            with patch("core.execution_engine.run_tool_in_session") as mt:
                self.assertEqual(celery_run_tool.run(seq_sid, "httpx", {})["reason"], "owner_account_disabled")
                mt.assert_not_called()

            with patch("core.standalone_tools.subfinder_standalone.run_standalone_subfinder") as ms:
                res_st = celery_run_standalone_tool.run(st_sid)
                self.assertEqual(res_st["status"], "stopped")
                self.assertEqual(res_st["reason"], "owner_account_disabled")
                ms.assert_not_called()
        finally:
            self.user_b.is_active = True
            self.db.commit()

    # ------------------------------------------------------------------
    # IAM.4.6 — Disabling Account Cancels Active Scans + ISAE & Preserves Partial Results
    # ------------------------------------------------------------------
    def test_06_disabling_account_cancels_active_scan_and_isae_preserving_partial_results(self) -> None:
        active_sid = f"scan_20261222_p4_live_{self.run_tag}"
        other_sid = f"scan_20261222_p4_other_{self.run_tag}"
        sdir = get_session_dir(active_sid)
        self.created_dirs.append(sdir)
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump(
                {
                    "scan_id": active_sid,
                    "target_domain": f"p4-live-{self.run_tag}.example.com",
                    "owner_id": self.user_b.id,
                    "status": "running",
                    "current_stage": "stage2_probing",
                    "is_completed": False,
                },
                sf,
            )

        create_target_and_session(
            self.db,
            f"p4-live-{self.run_tag}.example.com",
            active_sid,
            owner_id=self.user_b.id,
            initial_status="running",
            current_stage="stage2_probing",
        )
        create_target_and_session(
            self.db,
            f"p4-other-{self.run_tag}.example.com",
            other_sid,
            owner_id=self.user_a.id,
            initial_status="running",
            current_stage="stage1_discovery",
        )
        # Seed partial Asset & VulnerabilityFinding for user_b's running scan (MUST be preserved!)
        partial_asset = Assets(scan_id=active_sid, url=f"https://app.p4-live-{self.run_tag}.example.com", is_api=False)
        self.db.add(partial_asset)
        self.db.flush()
        partial_finding = VulnerabilityFindings(
            scan_id=active_sid,
            affected_url=f"https://app.p4-live-{self.run_tag}.example.com/login",
            severity="high",
            source="nuclei",
            evidence="Partial Finding Before Disable",
        )
        self.db.add(partial_finding)
        self.db.commit()

        # Seed active ISAE analyses for user_b (should be cancelled) AND user_a (MUST stay active!)
        trust = build_process_runtime_trust_keys()
        store = EphemeralISAERuntimeStore(ram_ipc_dir=None, ipc_hmac_key=trust.validation_binding_key)
        now = datetime.now(timezone.utc)
        cancel_ev_b = threading.Event()
        cancel_ev_a = threading.Event()
        entry_b = _RuntimeAnalysisEntry(
            owner_id=self.user_b.id,
            scan_id=active_sid,
            analysis_id=f"an_b_{self.run_tag}",
            provider_name="gemini",
            model_name="gemini-2.5-flash",
            input_fingerprint="fp_b",
            effective_config_hash="cfg_b",
            status=ExecutionStatus.ANALYZING,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=CoverageStatus.INCOMPLETE,
            publishable=False,
            operational_production_publishable=False,
            created_at=now,
            started_at=now,
            completed_at=None,
            cancelled_at=None,
            error_message=None,
            cancel_requested=False,
            cancel_event=cancel_ev_b,
            repair_attempts_used=0,
            content_hash=None,
            versions_manifest={},
            snapshot=None,
            outcome=None,
        )
        entry_a = _RuntimeAnalysisEntry(
            owner_id=self.user_a.id,
            scan_id=other_sid,
            analysis_id=f"an_a_{self.run_tag}",
            provider_name="gemini",
            model_name="gemini-2.5-flash",
            input_fingerprint="fp_a",
            effective_config_hash="cfg_a",
            status=ExecutionStatus.ANALYZING,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=CoverageStatus.INCOMPLETE,
            publishable=False,
            operational_production_publishable=False,
            created_at=now,
            started_at=now,
            completed_at=None,
            cancelled_at=None,
            error_message=None,
            cancel_requested=False,
            cancel_event=cancel_ev_a,
            repair_attempts_used=0,
            content_hash=None,
            versions_manifest={},
            snapshot=None,
            outcome=None,
        )
        store.create_pending_analysis(entry_b)
        store.create_pending_analysis(entry_a)

        # Admin disables user_b via real API (patching singleton store to our isolated test store)
        adm_sid, adm_csrf, _ = self._login(self.admin_1.username, client_ip="10.4.6.1")
        u_sid, _, _ = self._login(self.user_b.username, client_ip="10.4.6.2")
        with patch("core.ai_analysis.integration.live_runtime._SINGLETON_STORE", store):
            r_dis = _asgi_request(
                "PATCH",
                f"/api/admin/users/{self.user_b.id}/status",
                json_body={"is_active": False},
                cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
                headers={CSRF_HEADER_NAME: adm_csrf},
            )
            self.assertEqual(r_dis.status_code, 200)
            self.assertFalse(r_dis.json()["is_active"])

        # Verify: user_b's session revoked, scan stopped, partial results preserved, ISAE cancelled
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid}).status_code, 401)
        self.db.expire_all()
        scan_b = self.db.query(ScanSessions).filter(ScanSessions.scan_id == active_sid).first()
        self.assertEqual(scan_b.status, "stopped")
        self.assertEqual(self.db.query(Assets).filter(Assets.scan_id == active_sid).count(), 1)
        self.assertEqual(self.db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == active_sid).count(), 1)
        self.assertTrue(cancel_ev_b.is_set())
        self.assertEqual(entry_b.status, ExecutionStatus.CANCELLED)

        # Verify: user_a's scan & ISAE analysis were COMPLETELY untouched!
        scan_a = self.db.query(ScanSessions).filter(ScanSessions.scan_id == other_sid).first()
        self.assertEqual(scan_a.status, "running")
        self.assertFalse(cancel_ev_a.is_set())
        self.assertEqual(entry_a.status, ExecutionStatus.ANALYZING)

        # Re-enable user_b (stopped scan MUST stay stopped — not auto-restarted!)
        r_en = _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/status",
            json_body={"is_active": True},
            cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
            headers={CSRF_HEADER_NAME: adm_csrf},
        )
        self.assertEqual(r_en.status_code, 200)
        self.db.expire_all()
        self.assertEqual(self.db.query(ScanSessions).filter(ScanSessions.scan_id == active_sid).first().status, "stopped")
        revoke_all_user_sessions(self.admin_1.id, reason="t06_done")

    # ------------------------------------------------------------------
    # IAM.4.7 — Race-Condition-Safe Last Active System Administrator Protection
    # ------------------------------------------------------------------
    def test_07_concurrent_last_admin_demotion_and_disable_race_condition_safe(self) -> None:
        # Temporarily ensure ONLY two active admins exist in yemenscan_test_db for this race test
        other_active_admins = (
            self.db.query(User)
            .filter(
                User.role == UserRole.admin.value,
                User.is_active.is_(True),
                User.id != self.admin_1.id,
            )
            .all()
        )
        saved_other_ids = [u.id for u in other_active_admins]
        for u in other_active_admins:
            u.is_active = False

        admin_2 = User(
            username=f"p4_admin2_{self.run_tag}",
            email=f"p4_adm2_{self.run_tag}@example.test",
            full_name="Secondary Admin Two",
            hashed_password=get_password_hash(self.pw),
            role=UserRole.admin.value,
            is_active=True,
            auth_version=1,
        )
        self.db.add(admin_2)
        self.db.commit()
        self.db.refresh(admin_2)
        self.created_user_ids.append(admin_2.id)

        try:
            # Fire TWO simultaneous PostgreSQL transactions:
            # Thread 1 (admin_1) attempts to demote admin_2 -> user
            # Thread 2 (admin_2) attempts to disable admin_1 -> is_active=False
            # Synchronized via threading.Barrier so both hit SELECT ... FOR UPDATE concurrently!
            barrier = threading.Barrier(2)

            def _worker_demote() -> int:
                with SessionLocal() as s:
                    actor = s.query(User).filter(User.id == self.admin_1.id).first()
                    barrier.wait(timeout=5)
                    try:
                        update_user_role(
                            user_id=admin_2.id,
                            payload=UpdateUserRoleRequest(role=UserRole.user),
                            db=s,
                            current_user=actor,
                        )
                        return 200
                    except Exception as exc:
                        return getattr(exc, "status_code", 500)

            def _worker_disable() -> int:
                with SessionLocal() as s:
                    actor = s.query(User).filter(User.id == admin_2.id).first()
                    barrier.wait(timeout=5)
                    try:
                        update_user_status(
                            user_id=self.admin_1.id,
                            payload=UpdateUserStatusRequest(is_active=False),
                            db=s,
                            current_user=actor,
                        )
                        return 200
                    except Exception as exc:
                        return getattr(exc, "status_code", 500)

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_worker_demote)
                f2 = pool.submit(_worker_disable)
                codes = sorted([f1.result(timeout=15), f2.result(timeout=15)])

            # EXACTLY one must succeed (200) and the other MUST be blocked with 409 Conflict!
            self.assertEqual(codes, [200, 409], f"Race condition guard failed! Observed status codes: {codes}")

            self.db.expire_all()
            remaining_active_admins = (
                self.db.query(User)
                .filter(User.role == UserRole.admin.value, User.is_active.is_(True))
                .count()
            )
            self.assertGreaterEqual(remaining_active_admins, 1, "Zero active admins left after concurrent race!")
        finally:
            # Restore admin_1 & any previously active test admins
            self.db.expire_all()
            a1 = self.db.query(User).filter(User.id == self.admin_1.id).first()
            if a1:
                a1.role = UserRole.admin.value
                a1.is_active = True
            for oid in saved_other_ids:
                ou = self.db.query(User).filter(User.id == oid).first()
                if ou:
                    ou.is_active = True
            self.db.commit()

    # ------------------------------------------------------------------
    # IAM.4.8 — Standardized 401/403/404/409 Contract & No Fake UI Stubs
    # ------------------------------------------------------------------
    def test_08_standardized_401_403_404_409_and_real_react_ui_wiring(self) -> None:
        adm_sid, adm_csrf, _ = self._login(self.admin_1.username, client_ip="10.4.8.1")
        u_sid, u_csrf, _ = self._login(self.user_a.username, client_ip="10.4.8.2")
        adm_c, adm_h = {SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf}, {CSRF_HEADER_NAME: adm_csrf}
        u_c, u_h = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}, {CSRF_HEADER_NAME: u_csrf}

        # 409 on self-demotion and self-disable
        self.assertEqual(
            _asgi_request("PATCH", f"/api/admin/users/{self.admin_1.id}/role", json_body={"role": "user"}, cookies=adm_c, headers=adm_h).status_code,
            409,
        )
        self.assertEqual(
            _asgi_request("PATCH", f"/api/admin/users/{self.admin_1.id}/status", json_body={"is_active": False}, cookies=adm_c, headers=adm_h).status_code,
            409,
        )

        # 409 on duplicate registration
        dup_reg = _asgi_request(
            "POST",
            "/api/auth/register",
            json_body={"username": self.user_a.username, "email": f"fresh_{self.run_tag}@example.test", "password": self.pw},
            client_ip="10.4.8.3",
        )
        self.assertEqual(dup_reg.status_code, 409)

        # 404 (NOT 403) when admin or user_b requests user_a's private scan (anti-enumeration)
        priv_sid = f"scan_20261222_p4_priv_{self.run_tag}"
        create_target_and_session(
            self.db,
            f"p4-priv-{self.run_tag}.example.com",
            priv_sid,
            owner_id=self.user_a.id,
            initial_status="completed",
            current_stage="completed",
        )
        r_admin_foreign = _asgi_request("GET", f"/api/scans/{priv_sid}/status", cookies=adm_c)
        self.assertEqual(r_admin_foreign.status_code, 404)
        r_admin_isae = _asgi_request("GET", f"/api/v2/isae/scans/{priv_sid}/analyses", cookies=adm_c)
        self.assertEqual(r_admin_isae.status_code, 404)
        r_admin_rep = _asgi_request("GET", f"/api/v2/isae/scans/{priv_sid}/reports", cookies=adm_c)
        self.assertEqual(r_admin_rep.status_code, 404)

        # 409 when resuming an already-completed scan
        sdir = get_session_dir(priv_sid)
        self.created_dirs.append(sdir)
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as fh:
            json.dump({"scan_id": priv_sid, "target_domain": f"p4-priv-{self.run_tag}.example.com", "status": "completed", "is_completed": True}, fh)
        r_resume = _asgi_request("POST", f"/api/scans/{priv_sid}/resume", cookies=u_c, headers=u_h)
        self.assertEqual(r_resume.status_code, 409)

        # Admin GET /api/admin/users search & filter query parameters
        r_search = _asgi_request("GET", f"/api/admin/users?q={self.user_a.username}&role=user&status=active", cookies=adm_c)
        self.assertEqual(r_search.status_code, 200)
        self.assertEqual(len(r_search.json()), 1)
        self.assertEqual(r_search.json()[0]["username"], self.user_a.username)

        # Static source check: React AccountSettingsPage & AdminSettingsPage have zero fake stubs
        acct_src = (ROOT / "frontend" / "src" / "pages" / "AccountSettingsPage.tsx").read_text(encoding="utf-8")
        self.assertIn("updateMyProfile", acct_src)
        self.assertIn("changeMyPassword", acct_src)
        self.assertNotIn("Password updated. Server invalidates active sessions on password change.", acct_src)

        admin_src = (ROOT / "frontend" / "src" / "pages" / "AdminPages.tsx").read_text(encoding="utf-8")
        self.assertNotIn("Allowed execution policy settings saved.", admin_src)

        revoke_all_user_sessions(self.admin_1.id, reason="t08_done")
        revoke_all_user_sessions(self.user_a.id, reason="t08_done")


if __name__ == "__main__":
    unittest.main()
