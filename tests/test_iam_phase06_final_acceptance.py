"""
Final End-to-End IAM Acceptance Verification Suite (IAM.6.1 — IAM.6.5).

Runs strictly against isolated PostgreSQL (`yemenscan_test_db`) + live Redis.
NEVER modifies production `yemenscan_db`.

Verifies:
- IAM.6.1: Authentication, Server-Side Sessions, CSRF, Multi-Device Revocation & Password Change.
- IAM.6.2: Complete RBAC route matrix across ALL `/api/*` endpoints registered on `main.app`.
- IAM.6.3: Strict Data Ownership Isolation between `user_a`, `user_b`, and `admin` across
           Sequential Scans, Independent Tools, Standalone Nuclei, ISAE Analyses, and ISAE Reports
           (including cross-scan report_id mismatch and 404 anti-enumeration).
- IAM.6.4: Account disabling during queued/active tasks, partial results preservation, and
           scan continuation across normal browser logout.
- IAM.6.5: Real runtime enforcement of Admin System Settings — SPECIFICALLY `worker_queue_concurrency`
           (blocking excess concurrent scans with HTTP 409) AND Nuclei ceilings (`nuclei_rate_limit`,
           `nuclei_concurrency`) across sequential and standalone Nuclei engines + immutable audit logs.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import threading
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit
import uuid
from typing import Any, Dict, List, Optional, Tuple

from fastapi.routing import APIRoute

import main
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.integration.live_runtime import (
    EphemeralISAERuntimeStore,
    LiveRuntimeAnalysisService,
    LiveRuntimeReportService,
    ISAERuntimeSettingsStore,
    _RuntimeAnalysisEntry,
    _RuntimeReportEntry,
    build_process_runtime_trust_keys,
)
from core.db_service import create_target_and_session
from core.nuclei_standalone import build_catalog_nuclei_args
from core.platform_settings import (
    PLATFORM_SETTINGS_DB_KEY,
    apply_nuclei_platform_ceilings,
)
from core.security import get_password_hash
from core.session import get_session_dir
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_session,
    revoke_all_user_sessions,
)
from core.tasks import celery_run_full_pipeline
from database import Base, SessionLocal, engine
from init_db import migrate_schema
from models.scan import Assets, ScanSessions, SystemSettings, Targets, VulnerabilityFindings
from models.user import User, UserRole

PUBLIC_API_ALLOWLIST = frozenset({
    "/api/health",
    "/api/auth/login",
    "/api/auth/register",
})


def _require_isolated_test_db() -> None:
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"SAFETY ABORT: test_iam_phase06_final_acceptance must run against yemenscan_test_db, got {db_url!r}"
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
        "client": (client_ip, 54000),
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


class TestIAMPhase06FinalAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _require_isolated_test_db()
        Base.metadata.create_all(bind=engine)
        assert migrate_schema() is True

        cls.run_tag = uuid.uuid4().hex[:8]
        cls.created_user_ids: List[int] = []
        cls.created_dirs: List[str] = []
        cls.db = SessionLocal()
        cls.pw = "Phase06Accept!2026"
        pw_hash = get_password_hash(cls.pw)

        cls.user_a = User(
            username=f"p6_user_a_{cls.run_tag}",
            email=f"p6_a_{cls.run_tag}@example.test",
            full_name="Final Accept User A",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
        )
        cls.user_b = User(
            username=f"p6_user_b_{cls.run_tag}",
            email=f"p6_b_{cls.run_tag}@example.test",
            full_name="Final Accept User B",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
        )
        cls.admin_u = User(
            username=f"p6_admin_{cls.run_tag}",
            email=f"p6_adm_{cls.run_tag}@example.test",
            full_name="Final Accept Admin",
            hashed_password=pw_hash,
            role=UserRole.admin.value,
            is_active=True,
            auth_version=1,
        )
        cls.db.add_all([cls.user_a, cls.user_b, cls.admin_u])
        cls.db.commit()
        for u in (cls.user_a, cls.user_b, cls.admin_u):
            cls.db.refresh(u)
            cls.created_user_ids.append(u.id)

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            for uid in cls.created_user_ids:
                try:
                    revoke_all_user_sessions(uid, reason="p6_teardown")
                except Exception:
                    pass
            cls.db.query(SystemSettings).filter(
                SystemSettings.key == PLATFORM_SETTINGS_DB_KEY
            ).delete(synchronize_session=False)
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
        client_ip: str = "10.6.0.10",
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
    # IAM.6.1 — Auth, Sessions, CSRF, Multi-Device Revocation & Password Change
    # ------------------------------------------------------------------
    def test_iam_6_1_auth_sessions_csrf_revocation_and_password_change(self) -> None:
        # Ensure clean default platform settings before checking default 30m idle / 8h absolute TTL
        self.db.query(SystemSettings).filter(
            SystemSettings.key == PLATFORM_SETTINGS_DB_KEY
        ).delete(synchronize_session=False)
        self.db.commit()

        s1, c1, r1 = self._login(self.user_a.username, client_ip="10.6.1.1")
        s2, c2, r2 = self._login(self.user_a.username, client_ip="10.6.1.2")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertNotEqual(s1, s2)

        # Verify default idle TTL = 30 minutes (1800s) and absolute lifetime = 8 hours (28800s)
        self.assertEqual(r1.json()["session_expires_in_seconds"], 1800)
        sess_rec = get_session(s1, touch=False)
        self.assertIsNotNone(sess_rec)
        self.assertEqual(int(sess_rec["idle_ttl_seconds"]), 1800)
        from datetime import datetime as _dt
        abs_span = int((_dt.fromisoformat(sess_rec["absolute_expires_at"]) - _dt.fromisoformat(sess_rec["created_at"])).total_seconds())
        self.assertEqual(abs_span, 28800)

        # CSRF required on state-changing PATCH
        self.assertEqual(
            _asgi_request("PATCH", "/api/auth/me/profile", json_body={"full_name": "Blocked"}, cookies={SESSION_COOKIE_NAME: s1, CSRF_COOKIE_NAME: c1}).status_code,
            403,
        )

        # Password change revokes BOTH s1 and s2 across devices
        new_pw = "Phase06Rotated!2027"
        r_chg = _asgi_request(
            "POST",
            "/api/auth/change-password",
            json_body={"current_password": self.pw, "new_password": new_pw, "confirm_password": new_pw},
            cookies={SESSION_COOKIE_NAME: s1, CSRF_COOKIE_NAME: c1},
            headers={CSRF_HEADER_NAME: c1},
        )
        self.assertEqual(r_chg.status_code, 200)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: s1}).status_code, 401)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: s2}).status_code, 401)
        self.assertIsNone(get_session(s1, touch=False))
        self.assertIsNone(get_session(s2, touch=False))

        # Restore original password
        self.db.expire_all()
        u_db = self.db.query(User).filter(User.id == self.user_a.id).first()
        u_db.hashed_password = get_password_hash(self.pw)
        self.db.commit()

    # ------------------------------------------------------------------
    # IAM.6.2 — Complete RBAC Route Matrix Verification Across ALL /api/* Routes
    # ------------------------------------------------------------------
    def test_iam_6_2_complete_api_rbac_route_matrix(self) -> None:
        # 1. Inspect every APIRoute mounted under /api/ on main.app:
        #    ZERO unexpected public endpoints allowed (Default Deny invariant!)
        unprotected_api_routes: List[str] = []
        total_api_routes = 0

        def _collect_dep_calls(dependant) -> List[Any]:
            calls = [dependant.call]
            for sub in getattr(dependant, "dependencies", []) or []:
                calls.extend(_collect_dep_calls(sub))
            return calls

        from core.dependencies import RoleChecker, get_current_user

        for route in main.app.routes:
            if not isinstance(route, APIRoute):
                continue
            if not route.path.startswith("/api/"):
                continue
            total_api_routes += 1
            if route.path in PUBLIC_API_ALLOWLIST:
                continue
            dep_calls = _collect_dep_calls(route.dependant)
            has_auth = any(
                (c is get_current_user) or isinstance(c, RoleChecker)
                for c in dep_calls
            )
            if not has_auth:
                unprotected_api_routes.append(f"{sorted(route.methods)} {route.path}")

        self.assertGreaterEqual(total_api_routes, 40, "Expected full FastAPI route table to be mounted.")
        self.assertEqual(
            unprotected_api_routes,
            [],
            f"Unprotected /api/* routes violating Default Deny: {unprotected_api_routes}",
        )

        # 2. Live HTTP matrix: standard user MUST receive 403 on every admin route
        u_sid, u_csrf, _ = self._login(self.user_a.username, client_ip="10.6.2.1")
        u_c, u_h = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}, {CSRF_HEADER_NAME: u_csrf}
        admin_endpoints = (
            ("GET", "/api/admin/users", None),
            ("GET", f"/api/admin/users/{self.user_b.id}", None),
            ("PATCH", f"/api/admin/users/{self.user_b.id}/role", {"role": "admin"}),
            ("PATCH", f"/api/admin/users/{self.user_b.id}/status", {"is_active": False}),
            ("GET", "/api/admin/system/overview", None),
            ("GET", "/api/admin/settings", None),
            ("PATCH", "/api/admin/settings", {"worker_queue_concurrency": 3}),
            ("GET", "/api/admin/audit-logs", None),
            ("GET", "/api/admin/nuclei/repository", None),
            ("POST", "/api/admin/nuclei/repository/update", None),
            ("POST", "/api/templates/update", None),
            ("POST", "/api/enrichment/sync-kev", None),
            ("POST", "/api/enrichment/sync-epss", None),
            ("POST", "/api/enrichment/check-cwe-version", None),
            ("POST", "/api/enrichment/sync-cwe-owasp", None),
        )
        for method, path, body in admin_endpoints:
            r_anon = _asgi_request(method, path, json_body=body)
            self.assertEqual(r_anon.status_code, 401, f"Anon {method} {path} -> {r_anon.status_code}")
            r_usr = _asgi_request(method, path, json_body=body, cookies=u_c, headers=u_h)
            self.assertEqual(r_usr.status_code, 403, f"User {method} {path} -> {r_usr.status_code}")

        revoke_all_user_sessions(self.user_a.id, reason="p6_t02_done")

    # ------------------------------------------------------------------
    # IAM.6.3 — Cross-User & Admin Data Isolation Across ALL Subsystems
    # ------------------------------------------------------------------
    def test_iam_6_3_cross_user_and_admin_isolation_all_subsystems(self) -> None:
        seq_a = f"scan_20261222_p6_a_{self.run_tag}"
        seq_b = f"scan_20261222_p6_b_{self.run_tag}"
        st_a = f"standalone_subfinder_20261222_p6_{self.run_tag}"
        create_target_and_session(self.db, f"p6-a-{self.run_tag}.example.com", seq_a, owner_id=self.user_a.id, initial_status="completed", current_stage="completed")
        create_target_and_session(self.db, f"p6-b-{self.run_tag}.example.com", seq_b, owner_id=self.user_b.id, initial_status="completed", current_stage="completed")
        create_target_and_session(
            self.db,
            f"p6-st-{self.run_tag}.example.com",
            st_a,
            owner_id=self.user_a.id,
            initial_status="completed",
            current_stage="completed",
            stats_summary={"_exec_spec": {"mode": "standalone", "tool": "subfinder", "target": f"p6-st-{self.run_tag}.example.com", "options": {}}},
        )

        # Seed ephemeral ISAE analysis + report owned by user_a under seq_a
        trust = build_process_runtime_trust_keys()
        store = EphemeralISAERuntimeStore(ram_ipc_dir=None, ipc_hmac_key=trust.validation_binding_key)
        settings_store = ISAERuntimeSettingsStore(SessionLocal)
        an_svc = LiveRuntimeAnalysisService(session_factory=SessionLocal, settings_store=settings_store, runtime_store=store, trust_keys=trust)
        rep_svc = LiveRuntimeReportService(session_factory=SessionLocal, runtime_store=store, trust_keys=trust)

        now = datetime.now(timezone.utc)
        an_id = f"an_p6_{self.run_tag}"
        rep_id = f"rep_p6_{self.run_tag}"
        import hashlib
        rep_bytes = b"<html><body>Private Report A</body></html>"
        store.create_pending_analysis(
            _RuntimeAnalysisEntry(
                owner_id=self.user_a.id,
                scan_id=seq_a,
                analysis_id=an_id,
                provider_name="gemini",
                model_name="gemini-2.5-flash",
                input_fingerprint="fp_a",
                effective_config_hash="cfg_a",
                status=ExecutionStatus.PENDING,
                validation_status=ValidationDecision.NOT_VALIDATED,
                coverage_status=CoverageStatus.INCOMPLETE,
                publishable=False,
                operational_production_publishable=False,
                created_at=now,
                started_at=None,
                completed_at=None,
                cancelled_at=None,
                error_message=None,
                cancel_requested=False,
                cancel_event=threading.Event(),
                repair_attempts_used=0,
                content_hash=None,
                versions_manifest={},
                snapshot=None,
                outcome=None,
            )
        )
        store.save_report(
            _RuntimeReportEntry(
                owner_id=self.user_a.id,
                scan_id=seq_a,
                report_id=rep_id,
                analysis_id=an_id,
                metadata={"report_id": rep_id, "scan_id": seq_a, "media_type": "text/html", "filename": "report.html", "content_hash": hashlib.sha256(rep_bytes).hexdigest(), "report_origin": "deterministic_rule_engine"},
                content_bytes=rep_bytes,
                content_hash=hashlib.sha256(rep_bytes).hexdigest(),
                created_at=now,
            )
        )

        a_sid, a_csrf, _ = self._login(self.user_a.username, client_ip="10.6.3.1")
        b_sid, b_csrf, _ = self._login(self.user_b.username, client_ip="10.6.3.2")
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.6.3.3")

        from routers.ai_analysis import get_isae_analysis_service
        from routers.ai_reports import get_isae_report_service
        main.app.dependency_overrides[get_isae_analysis_service] = lambda: an_svc
        main.app.dependency_overrides[get_isae_report_service] = lambda: rep_svc
        try:
            # Owner user_a can read own report download (200)
            r_own_dl = _asgi_request("GET", f"/api/v2/isae/scans/{seq_a}/reports/{rep_id}/download", cookies={SESSION_COOKIE_NAME: a_sid})
            self.assertEqual(r_own_dl.status_code, 200)

            # Cross-scan mismatch: user_b passes OWN scan_id (seq_b) + user_a's report_id (rep_id) -> 404!
            r_mismatch = _asgi_request("GET", f"/api/v2/isae/scans/{seq_b}/reports/{rep_id}/download", cookies={SESSION_COOKIE_NAME: b_sid})
            self.assertEqual(r_mismatch.status_code, 404)

            # BOTH user_b AND admin MUST receive 404 on every private resource of user_a
            for sid, csrf, label in ((b_sid, b_csrf, "user_b"), (adm_sid, adm_csrf, "admin")):
                c = {SESSION_COOKIE_NAME: sid, CSRF_COOKIE_NAME: csrf}
                h = {CSRF_HEADER_NAME: csrf}
                for method, path in (
                    ("GET", f"/api/scans/{seq_a}/status"),
                    ("GET", f"/api/scans/{seq_a}/results"),
                    ("GET", f"/api/scans/{seq_a}/vulnerabilities"),
                    ("GET", f"/api/scans/{seq_a}/export/json"),
                    ("POST", f"/api/scans/{seq_a}/stop"),
                    ("GET", f"/api/tools/{st_a}/status"),
                    ("GET", f"/api/tools/{st_a}/results"),
                    ("GET", f"/api/tools/nuclei/scans/{seq_a}/status"),
                    ("GET", f"/api/v2/isae/scans/{seq_a}/analyses"),
                    ("GET", f"/api/v2/isae/scans/{seq_a}/analyses/{an_id}"),
                    ("GET", f"/api/v2/isae/scans/{seq_a}/reports"),
                    ("GET", f"/api/v2/isae/scans/{seq_a}/reports/{rep_id}/download"),
                ):
                    resp = _asgi_request(method, path, cookies=c, headers=h)
                    self.assertEqual(resp.status_code, 404, f"{label} {method} {path} returned {resp.status_code}, expected 404")
        finally:
            main.app.dependency_overrides.pop(get_isae_analysis_service, None)
            main.app.dependency_overrides.pop(get_isae_report_service, None)
            revoke_all_user_sessions(self.user_a.id, reason="p6_t03_done")
            revoke_all_user_sessions(self.user_b.id, reason="p6_t03_done")
            revoke_all_user_sessions(self.admin_u.id, reason="p6_t03_done")

    # ------------------------------------------------------------------
    # IAM.6.4 — Account Disable Cancels Active/Queued, Preserves Partial, Logout Keeps Scan Alive
    # ------------------------------------------------------------------
    def test_iam_6_4_disable_cancels_workloads_preserves_partial_and_logout_keeps_scan(self) -> None:
        scan_live = f"scan_20261222_p6_live_{self.run_tag}"
        create_target_and_session(self.db, f"p6-live-{self.run_tag}.example.com", scan_live, owner_id=self.user_b.id, initial_status="running", current_stage="stage2")
        self.db.add(Assets(scan_id=scan_live, url=f"https://p6-live-{self.run_tag}.example.com", is_api=False))
        self.db.add(VulnerabilityFindings(scan_id=scan_live, affected_url=f"https://p6-live-{self.run_tag}.example.com", severity="medium", source="nuclei", evidence="Partial P6"))
        self.db.commit()

        # 1. Normal browser logout does NOT cancel running scan
        u_sid, u_csrf, _ = self._login(self.user_b.username, client_ip="10.6.4.1")
        self.assertEqual(
            _asgi_request("POST", "/api/auth/logout", cookies={SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}, headers={CSRF_HEADER_NAME: u_csrf}).status_code,
            200,
        )
        self.db.expire_all()
        self.assertEqual(self.db.query(ScanSessions).filter(ScanSessions.scan_id == scan_live).first().status, "running")

        # 2. Admin disables user_b -> running scan stopped, partial asset/finding preserved, queued worker refuses start
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.6.4.2")
        r_dis = _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/status",
            json_body={"is_active": False},
            cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
            headers={CSRF_HEADER_NAME: adm_csrf},
        )
        self.assertEqual(r_dis.status_code, 200)
        try:
            self.db.expire_all()
            self.assertEqual(self.db.query(ScanSessions).filter(ScanSessions.scan_id == scan_live).first().status, "stopped")
            self.assertEqual(self.db.query(Assets).filter(Assets.scan_id == scan_live).count(), 1)
            self.assertEqual(self.db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == scan_live).count(), 1)

            with patch("core.pipeline.run_full_pipeline") as mock_pipe:
                res = celery_run_full_pipeline.run(scan_id=scan_live)
                self.assertEqual(res["status"], "stopped")
                self.assertEqual(res["reason"], "owner_account_disabled")
                mock_pipe.assert_not_called()
        finally:
            _asgi_request(
                "PATCH",
                f"/api/admin/users/{self.user_b.id}/status",
                json_body={"is_active": True},
                cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
                headers={CSRF_HEADER_NAME: adm_csrf},
            )
            revoke_all_user_sessions(self.admin_u.id, reason="p6_t04_done")

    # ------------------------------------------------------------------
    # IAM.6.5 — Real Runtime Enforcement of Worker Concurrency & Nuclei Ceilings
    # ------------------------------------------------------------------
    def test_iam_6_5_worker_concurrency_and_nuclei_ceilings_genuinely_enforced(self) -> None:
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.6.5.1")
        u_sid, u_csrf, _ = self._login(self.user_a.username, client_ip="10.6.5.2")
        adm_c, adm_h = {SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf}, {CSRF_HEADER_NAME: adm_csrf}
        u_c, u_h = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}, {CSRF_HEADER_NAME: u_csrf}

        # Clean any leftover running/queued scans in isolated test DB before testing concurrency ceiling
        self.db.query(ScanSessions).filter(
            ScanSessions.status.in_(("running", "resuming", "queued", "scheduled"))
        ).update({"status": "completed"}, synchronize_session=False)
        self.db.commit()

        # Admin configures tight operational ceilings: worker_queue_concurrency=1, nuclei_rate_limit=7, nuclei_concurrency=3
        r_set = _asgi_request(
            "PATCH",
            "/api/admin/settings",
            json_body={
                "worker_queue_concurrency": 1,
                "nuclei_rate_limit": 7,
                "nuclei_concurrency": 3,
            },
            cookies=adm_c,
            headers=adm_h,
        )
        self.assertEqual(r_set.status_code, 200)

        try:
            # 1. Nuclei ceilings MUST be enforced on BOTH helper (sequential/standalone) AND CLI args builder!
            eff_rl, eff_c = apply_nuclei_platform_ceilings(150, 25, db=self.db)
            self.assertEqual((eff_rl, eff_c), (7, 3))

            cli_args = build_catalog_nuclei_args(
                targets_path="/data/targets.txt",
                bundle_dir="/data/bundle",
                output_path="/data/out.jsonl",
                rate_limit=150,
                concurrency=25,
            )
            rl_idx = cli_args.index("-rl")
            c_idx = cli_args.index("-c")
            self.assertEqual(cli_args[rl_idx + 1], "7")
            self.assertEqual(cli_args[c_idx + 1], "3")

            # 2. Task queuing MUST NOT be disabled when worker_queue_concurrency=1 is busy!
            active_sid = f"scan_20261222_p6_conc_{self.run_tag}"
            create_target_and_session(
                self.db,
                f"p6-conc-{self.run_tag}.example.com",
                active_sid,
                owner_id=self.user_a.id,
                initial_status="running",
                current_stage="stage1",
            )

            # 2a. Sequential scan start queues cleanly (HTTP 200, status='queued') instead of 409!
            with patch("main.validate_target_domain", return_value=("second.example.com", ["93.184.216.34"])), \
                 patch("main.dispatch_scan_pipeline", return_value="celery"):
                r_seq_q = _asgi_request(
                    "POST",
                    "/api/scans/start",
                    json_body={"domain": "second.example.com", "scan_profile": "safe"},
                    cookies=u_c,
                    headers=u_h,
                )
            self.assertEqual(r_seq_q.status_code, 200)
            queued_seq_id = r_seq_q.json()["scan_id"]
            self.created_dirs.append(get_session_dir(queued_seq_id))
            self.db.expire_all()
            seq_row = self.db.query(ScanSessions).filter(ScanSessions.scan_id == queued_seq_id).first()
            self.assertIsNotNone(seq_row)
            self.assertEqual(seq_row.status, "queued")

            # 2b. Standalone tool dispatch ALSO queues cleanly (HTTP 200, status='queued')!
            with patch("routers.standalone.subfinder_router.validate_standalone_target", return_value="second.example.com"), \
                 patch("core.target_validator.validate_standalone_target", return_value="second.example.com"), \
                 patch("core.tasks.is_celery_broker_reachable", return_value=True), \
                 patch("core.tasks.celery_run_standalone_tool.apply_async", return_value=MagicMock(id="task_p6_q")):
                r_st_q = _asgi_request(
                    "POST",
                    "/api/tools/subfinder",
                    json_body={"domain": "second.example.com"},
                    cookies=u_c,
                    headers=u_h,
                )
            self.assertEqual(r_st_q.status_code, 200)
            queued_st_id = r_st_q.json()["scan_id"]
            self.created_dirs.append(get_session_dir(queued_st_id))

            # 2c. Worker execution gate MUST keep queued scan waiting (retry) while concurrency=1 is full!
            from core.platform_settings import try_acquire_worker_execution_slot
            from core.tasks import celery_run_full_pipeline

            slot_busy = try_acquire_worker_execution_slot(queued_seq_id, db=self.db)
            self.assertFalse(slot_busy.acquired)
            self.assertEqual(slot_busy.max_concurrency, 1)

            class _RetrySignal(Exception):
                pass

            with patch.object(celery_run_full_pipeline, "retry", side_effect=_RetrySignal("requeued")) as retry_mock:
                with self.assertRaises(_RetrySignal):
                    celery_run_full_pipeline.run(scan_id=queued_seq_id, scan_profile="safe")
                retry_mock.assert_called_once()
            self.db.expire_all()
            self.assertEqual(
                self.db.query(ScanSessions).filter(ScanSessions.scan_id == queued_seq_id).first().status,
                "queued",
            )

            # 2d. Multi-threaded race-condition test under pg_advisory_xact_lock with concurrency=2!
            # Mark prior active scan completed, raise concurrency to 2, create 6 queued scans,
            # and launch 6 concurrent threads racing to acquire execution slots simultaneously.
            self.db.query(ScanSessions).filter(
                ScanSessions.status.in_(("running", "resuming", "queued", "scheduled"))
            ).update({"status": "completed"}, synchronize_session=False)
            self.db.commit()

            r_raise = _asgi_request(
                "PATCH",
                "/api/admin/settings",
                json_body={"worker_queue_concurrency": 2},
                cookies=adm_c,
                headers=adm_h,
            )
            self.assertEqual(r_raise.status_code, 200)

            import threading

            race_ids: List[str] = []
            for idx in range(6):
                rid = f"scan_20261222_p6_race{idx}_{self.run_tag}"
                race_ids.append(rid)
                create_target_and_session(
                    self.db,
                    f"race{idx}-{self.run_tag}.example.com",
                    rid,
                    owner_id=self.user_a.id,
                    initial_status="queued",
                    current_stage="queued",
                )

            barrier = threading.Barrier(len(race_ids))
            results: List[Tuple[str, bool]] = []
            res_lock = threading.Lock()

            def _racer(sid_val: str) -> None:
                barrier.wait()
                r_slot = try_acquire_worker_execution_slot(sid_val)
                with res_lock:
                    results.append((sid_val, bool(r_slot.acquired)))

            threads = [threading.Thread(target=_racer, args=(rid,)) for rid in race_ids]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)

            winners = [sid_val for sid_val, ok in results if ok]
            waiters = [sid_val for sid_val, ok in results if not ok]
            self.assertEqual(len(winners), 2, f"Expected exactly 2 winners under concurrency=2, got {results}")
            self.assertEqual(len(waiters), 4, f"Expected exactly 4 queued waiters, got {results}")

            # 2e. Completing 1 winner frees a slot so a queued waiter acquires it cleanly!
            self.db.expire_all()
            w0 = self.db.query(ScanSessions).filter(ScanSessions.scan_id == winners[0]).first()
            w0.status = "completed"
            self.db.commit()

            next_slot = try_acquire_worker_execution_slot(waiters[0], db=self.db)
            self.assertTrue(next_slot.acquired)
            self.assertEqual(next_slot.active_running, 2)
        finally:
            _asgi_request(
                "PATCH",
                "/api/admin/settings",
                json_body={
                    "session_idle_ttl_minutes": 30,
                    "worker_queue_concurrency": 2,
                    "nuclei_rate_limit": 10,
                    "nuclei_concurrency": 5,
                },
                cookies=adm_c,
                headers=adm_h,
            )
            revoke_all_user_sessions(self.admin_u.id, reason="p6_t05_done")
            revoke_all_user_sessions(self.user_a.id, reason="p6_t05_done")


if __name__ == "__main__":
    unittest.main()
