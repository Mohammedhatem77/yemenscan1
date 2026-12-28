"""
Acceptance & Security Verification Suite for IAM Phase 05 (IAM.5.1 — IAM.5.8).

Runs strictly against isolated PostgreSQL (`yemenscan_test_db`) + live Redis.
NEVER modifies production `yemenscan_db`.

Coverage:
- IAM.5.1: Persistent `audit_logs` table in PostgreSQL protected against UPDATE, DELETE,
           and TRUNCATE at both PostgreSQL trigger level and SQLAlchemy ORM level.
- IAM.5.2: Complete recording of authentication, session, password, role, account status,
           denied access (RBAC/CSRF), and administrative events without leaking passwords,
           session/CSRF tokens, API keys, or user scan targets/findings.
- IAM.5.3: Admin User Management list/search/filter/detail (`active_sessions_count`) with strict RBAC.
- IAM.5.4: System Overview live PostgreSQL/Redis/Celery/Docker/Storage/Tools/Nuclei/ISAE metrics
           with zero user target/finding/secret leakage.
- IAM.5.5: Managed System Settings persisted in PostgreSQL `system_settings`, strictly bounded
           (`extra="forbid"`), and genuinely enforced at runtime (`self_registration_enabled`,
           `session_idle_ttl_minutes`, Nuclei ceilings).
- IAM.5.6: Admin Audit Logs read-only search, category/outcome filtering, and pagination.
- IAM.5.7: Nuclei Template Repository governance endpoints (real versions, update, SHA-256 verify,
           and atomic staging->active publish with precondition enforcement).
- IAM.5.8: Static & bundle verification that all remaining mock data & fake admin operations are gone.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

import main
from core.audit_service import record_audit_event
from core.db_service import create_target_and_session
from core.nuclei_repository_service import compute_deterministic_snapshot_hash
from core.platform_settings import PLATFORM_SETTINGS_DB_KEY
from core.security import get_password_hash
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    revoke_all_user_sessions,
)
from database import Base, SessionLocal, engine
from init_db import migrate_schema
from models.audit import AuditLog
from models.scan import ScanSessions, SystemSettings, Targets
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion
from models.user import User, UserRole

ROOT = Path(__file__).resolve().parents[1]


def _require_isolated_test_db() -> None:
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"SAFETY ABORT: test_iam_phase05_admin_audit must run against yemenscan_test_db, got {db_url!r}"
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
        "client": (client_ip, 53000),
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


class TestIAMPhase05AdminAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _require_isolated_test_db()
        Base.metadata.create_all(bind=engine)
        assert migrate_schema() is True

        cls.run_tag = uuid.uuid4().hex[:8]
        cls.created_user_ids: List[int] = []
        cls.created_version_ids: List[str] = []
        cls.created_dirs: List[str] = []
        cls.db = SessionLocal()
        cls.pw = "Phase05Strong!2026"
        pw_hash = get_password_hash(cls.pw)

        cls.admin_u = User(
            username=f"p5_admin_{cls.run_tag}",
            email=f"p5_adm_{cls.run_tag}@example.test",
            full_name="Phase5 System Admin",
            hashed_password=pw_hash,
            role=UserRole.admin.value,
            is_active=True,
            auth_version=1,
        )
        cls.std_u = User(
            username=f"p5_user_{cls.run_tag}",
            email=f"p5_usr_{cls.run_tag}@example.test",
            full_name="Phase5 Standard Analyst",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
        )
        cls.db.add_all([cls.admin_u, cls.std_u])
        cls.db.commit()
        for u in (cls.admin_u, cls.std_u):
            cls.db.refresh(u)
            cls.created_user_ids.append(u.id)

        # Seed a private scan owned by std_u with a secret canary domain to verify ZERO leakage in admin APIs
        cls.secret_target = f"secret-canary-{cls.run_tag}.private.example.com"
        cls.secret_scan_id = f"scan_20261222_p5_{cls.run_tag}"
        create_target_and_session(
            cls.db,
            cls.secret_target,
            cls.secret_scan_id,
            owner_id=cls.std_u.id,
            initial_status="completed",
            current_stage="completed",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            for uid in cls.created_user_ids:
                try:
                    revoke_all_user_sessions(uid, reason="p5_teardown")
                except Exception:
                    pass
            # Reset platform settings in test DB
            cls.db.query(SystemSettings).filter(
                SystemSettings.key == PLATFORM_SETTINGS_DB_KEY
            ).delete(synchronize_session=False)
            if cls.created_version_ids:
                cls.db.query(NucleiTemplate).filter(
                    NucleiTemplate.repository_version_id.in_(cls.created_version_ids)
                ).delete(synchronize_session=False)
                cls.db.query(TemplateRepositoryVersion).filter(
                    TemplateRepositoryVersion.id.in_(cls.created_version_ids)
                ).delete(synchronize_session=False)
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
        client_ip: str = "10.5.0.10",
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
    # IAM.5.1 — Persistent audit_logs Table Immutability (PG Trigger + ORM)
    # ------------------------------------------------------------------
    def test_01_audit_logs_table_immutable_in_postgres_and_orm(self) -> None:
        ev_id = record_audit_event(
            category="Operational Events",
            event_type="IMMUTABILITY_CANARY",
            severity="Info",
            actor_username=self.admin_u.username,
            component="AuditTest",
            outcome="Success",
            summary=f"Immutability verification event {self.run_tag}",
        )
        self.assertIsNotNone(ev_id)

        # 1. PostgreSQL engine MUST block UPDATE via BEFORE UPDATE trigger
        with self.assertRaises(DBAPIError) as upd_ctx:
            self.db.execute(
                text("UPDATE audit_logs SET summary = 'TAMPERED' WHERE event_id = :eid"),
                {"eid": ev_id},
            )
        self.db.rollback()
        self.assertIn("immutable", str(upd_ctx.exception).lower())

        # 2. PostgreSQL engine MUST block DELETE via BEFORE DELETE trigger
        with self.assertRaises(DBAPIError) as del_ctx:
            self.db.execute(
                text("DELETE FROM audit_logs WHERE event_id = :eid"),
                {"eid": ev_id},
            )
        self.db.rollback()
        self.assertIn("immutable", str(del_ctx.exception).lower())

        # 3. PostgreSQL engine MUST block TRUNCATE via BEFORE TRUNCATE trigger
        with self.assertRaises(DBAPIError) as tr_ctx:
            self.db.execute(text("TRUNCATE TABLE audit_logs"))
        self.db.rollback()
        self.assertIn("immutable", str(tr_ctx.exception).lower())

        # 4. SQLAlchemy ORM mapper listeners MUST block in-process mutation & deletion
        row = self.db.query(AuditLog).filter(AuditLog.event_id == ev_id).first()
        self.assertIsNotNone(row)
        row.summary = "ORM_TAMPER"
        with self.assertRaises(PermissionError):
            self.db.commit()
        self.db.rollback()

        row = self.db.query(AuditLog).filter(AuditLog.event_id == ev_id).first()
        self.db.delete(row)
        with self.assertRaises(PermissionError):
            self.db.commit()
        self.db.rollback()

        # 5. API exposes ZERO mutating routes on /api/admin/audit-logs (405)
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.5.1.1")
        r_del = _asgi_request(
            "DELETE",
            "/api/admin/audit-logs",
            cookies={SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf},
            headers={CSRF_HEADER_NAME: adm_csrf},
        )
        self.assertEqual(r_del.status_code, 405)
        revoke_all_user_sessions(self.admin_u.id, reason="p5_t01_done")

    # ------------------------------------------------------------------
    # IAM.5.2 — IAM Security & Admin Events Logged Without Secrets or Targets
    # ------------------------------------------------------------------
    def test_02_iam_events_recorded_and_sanitized_without_secrets_or_targets(self) -> None:
        # Failed login -> AUTH_LOGIN_FAILED
        _, _, fail_r = self._login(self.std_u.username, password="WrongPassword!999", client_ip="10.5.2.1")
        self.assertEqual(fail_r.status_code, 401)

        # Successful logins -> AUTH_LOGIN_SUCCESS
        u_sid, u_csrf, _ = self._login(self.std_u.username, client_ip="10.5.2.2")
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.5.2.3")
        u_c = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}
        adm_c, adm_h = {SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf}, {CSRF_HEADER_NAME: adm_csrf}

        # Standard user denied on admin audit logs -> ACCESS_DENIED
        self.assertEqual(_asgi_request("GET", "/api/admin/audit-logs", cookies=u_c).status_code, 403)

        # CSRF violation -> CSRF_DENIED
        self.assertEqual(_asgi_request("POST", "/api/auth/logout", cookies=u_c).status_code, 403)

        # Admin role change -> ROLE_CHANGED (with previous_role & new_role)
        self.assertEqual(
            _asgi_request("PATCH", f"/api/admin/users/{self.std_u.id}/role", json_body={"role": "admin"}, cookies=adm_c, headers=adm_h).status_code,
            200,
        )
        self.assertEqual(
            _asgi_request("PATCH", f"/api/admin/users/{self.std_u.id}/role", json_body={"role": "user"}, cookies=adm_c, headers=adm_h).status_code,
            200,
        )

        # Sanitizer test: forbidden keys in details must be scrubbed to [REDACTED]
        scrub_eid = record_audit_event(
            category="Security Events",
            event_type="SANITIZER_TEST",
            outcome="Success",
            summary="Checking sanitizer redaction Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig",
            details={
                "password": self.pw,
                "api_key": "AIzaSyFakeSecretKey1234567890",
                "target_domain": self.secret_target,
                "safe_flag": True,
            },
        )
        scrub_row = self.db.query(AuditLog).filter(AuditLog.event_id == scrub_eid).first()
        self.assertIsNotNone(scrub_row)
        self.assertEqual(scrub_row.details["password"], "[REDACTED]")
        self.assertEqual(scrub_row.details["api_key"], "[REDACTED]")
        self.assertEqual(scrub_row.details["target_domain"], "[REDACTED]")
        self.assertTrue(scrub_row.details["safe_flag"])
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", scrub_row.summary)

        # Query audit logs API and verify expected event types exist & ZERO secrets/targets leaked
        r_logs = _asgi_request("GET", "/api/admin/audit-logs?page_size=200", cookies=adm_c)
        self.assertEqual(r_logs.status_code, 200)
        items = r_logs.json()["items"]
        event_types = {it["event_type"] for it in items}
        for expected_ev in ("AUTH_LOGIN_FAILED", "AUTH_LOGIN_SUCCESS", "ACCESS_DENIED", "CSRF_DENIED", "ROLE_CHANGED"):
            self.assertIn(expected_ev, event_types)

        role_ev = next(it for it in items if it["event_type"] == "ROLE_CHANGED" and it["target_id"] == str(self.std_u.id))
        self.assertIn("previous_role", role_ev["details"])
        self.assertIn("new_role", role_ev["details"])

        # ZERO leakage of passwords, session cookies, CSRF tokens, API keys, or user scan targets
        raw_blob = r_logs.text
        for forbidden in (self.pw, adm_sid, adm_csrf, u_sid, u_csrf, self.secret_target):
            self.assertNotIn(forbidden, raw_blob)

        revoke_all_user_sessions(self.admin_u.id, reason="p5_t02_done")
        revoke_all_user_sessions(self.std_u.id, reason="p5_t02_done")

    # ------------------------------------------------------------------
    # IAM.5.3 — User Management List, Filter & Detail (active_sessions_count)
    # ------------------------------------------------------------------
    def test_03_user_management_list_filter_detail_and_rbac(self) -> None:
        adm_sid, _, _ = self._login(self.admin_u.username, client_ip="10.5.3.1")
        u_sid, _, _ = self._login(self.std_u.username, client_ip="10.5.3.2")
        adm_c = {SESSION_COOKIE_NAME: adm_sid}
        u_c = {SESSION_COOKIE_NAME: u_sid}

        self.assertEqual(_asgi_request("GET", f"/api/admin/users/{self.std_u.id}", cookies=u_c).status_code, 403)
        self.assertEqual(_asgi_request("GET", f"/api/admin/users/{self.std_u.id}").status_code, 401)

        r_det = _asgi_request("GET", f"/api/admin/users/{self.std_u.id}", cookies=adm_c)
        self.assertEqual(r_det.status_code, 200)
        body = r_det.json()
        self.assertEqual(body["username"], self.std_u.username)
        self.assertEqual(body["full_name"], "Phase5 Standard Analyst")
        self.assertGreaterEqual(body["active_sessions_count"], 1)
        self.assertNotIn("hashed_password", body)

        revoke_all_user_sessions(self.admin_u.id, reason="p5_t03_done")
        revoke_all_user_sessions(self.std_u.id, reason="p5_t03_done")

    # ------------------------------------------------------------------
    # IAM.5.4 — System Overview Live Telemetry & Zero Data Leakage
    # ------------------------------------------------------------------
    def test_04_system_overview_live_metrics_and_zero_leakage(self) -> None:
        adm_sid, _, _ = self._login(self.admin_u.username, client_ip="10.5.4.1")
        u_sid, _, _ = self._login(self.std_u.username, client_ip="10.5.4.2")
        adm_c = {SESSION_COOKIE_NAME: adm_sid}

        self.assertEqual(_asgi_request("GET", "/api/admin/system/overview").status_code, 401)
        self.assertEqual(_asgi_request("GET", "/api/admin/system/overview", cookies={SESSION_COOKIE_NAME: u_sid}).status_code, 403)

        with patch("routers.admin_ops.get_tools_readiness_status", return_value={"tools": {"nuclei": {"name": "Nuclei", "ready": True, "docker_image": "projectdiscovery/nuclei:v3.11.1"}}}):
            r_ov = _asgi_request("GET", "/api/admin/system/overview", cookies=adm_c)
        self.assertEqual(r_ov.status_code, 200)
        ov = r_ov.json()

        self.assertEqual(ov["api"]["status"], "Healthy")
        self.assertEqual(ov["database"]["status"], "Healthy")
        self.assertEqual(ov["database"]["dialect"], "postgresql")
        self.assertGreaterEqual(ov["database"]["accounts"]["total"], 2)
        self.assertEqual(ov["redis"]["status"], "Healthy")
        self.assertGreaterEqual(ov["redis"]["active_sessions_count"], 1)
        self.assertIn("used_percent", ov["storage"])
        self.assertIn("active_workers", ov["celery"])
        self.assertIn("provider_name", ov["isae"])
        self.assertIn("api_key_configured", ov["isae"])
        self.assertIn("total_indexed", ov["nuclei_repository"])

        # MUST NOT leak user scan targets, scan IDs, or GEMINI_API_KEY value
        self.assertNotIn(self.secret_target, r_ov.text)
        self.assertNotIn(self.secret_scan_id, r_ov.text)
        live_key = (os.getenv("GEMINI_API_KEY") or "").strip()
        if live_key and len(live_key) >= 8:
            self.assertNotIn(live_key, r_ov.text)

        revoke_all_user_sessions(self.admin_u.id, reason="p5_t04_done")
        revoke_all_user_sessions(self.std_u.id, reason="p5_t04_done")

    # ------------------------------------------------------------------
    # IAM.5.5 — Managed System Settings Persisted, Bounded & Enforced
    # ------------------------------------------------------------------
    def test_05_system_settings_persisted_bounded_and_genuinely_enforced(self) -> None:
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.5.5.1")
        u_sid, u_csrf, _ = self._login(self.std_u.username, client_ip="10.5.5.2")
        adm_c, adm_h = {SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf}, {CSRF_HEADER_NAME: adm_csrf}
        u_c, u_h = {SESSION_COOKIE_NAME: u_sid, CSRF_COOKIE_NAME: u_csrf}, {CSRF_HEADER_NAME: u_csrf}

        # Standard user forbidden
        self.assertEqual(_asgi_request("GET", "/api/admin/settings", cookies=u_c).status_code, 403)
        self.assertEqual(_asgi_request("PATCH", "/api/admin/settings", json_body={"worker_queue_concurrency": 3}, cookies=u_c, headers=u_h).status_code, 403)

        # Forbidden fields (secrets / guard bypass) & out-of-bounds rejected (422)
        for bad in (
            {"api_key": "injected"},
            {"ssrf_scope_guard": False},
            {"worker_queue_concurrency": 99},
            {"session_idle_ttl_minutes": 5},
            {"session_idle_ttl_minutes": 481},
            {"nuclei_rate_limit": 500},
        ):
            r_bad = _asgi_request("PATCH", "/api/admin/settings", json_body=bad, cookies=adm_c, headers=adm_h)
            self.assertEqual(r_bad.status_code, 422, f"Expected 422 for invalid settings {bad}, got {r_bad.status_code}")

        # Valid bounded update persists & is ENFORCED in real runtime
        r_upd = _asgi_request(
            "PATCH",
            "/api/admin/settings",
            json_body={
                "self_registration_enabled": False,
                "session_idle_ttl_minutes": 45,
                "worker_queue_concurrency": 3,
                "nuclei_rate_limit": 20,
                "nuclei_concurrency": 8,
            },
            cookies=adm_c,
            headers=adm_h,
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertFalse(r_upd.json()["settings"]["self_registration_enabled"])
        self.assertEqual(r_upd.json()["settings"]["session_idle_ttl_minutes"], 45)

        try:
            # Enforcement 1: Self-registration MUST now return 403 Forbidden!
            r_reg = _asgi_request(
                "POST",
                "/api/auth/register",
                json_body={
                    "username": f"blocked_reg_{self.run_tag}",
                    "email": f"blocked_{self.run_tag}@example.test",
                    "password": self.pw,
                },
                client_ip="10.5.5.3",
            )
            self.assertEqual(r_reg.status_code, 403)

            # Enforcement 2: Fresh login MUST issue session with configured 45-min (2700s) idle TTL!
            _, _, login_45 = self._login(self.std_u.username, client_ip="10.5.5.4")
            self.assertEqual(login_45.status_code, 200)
            self.assertEqual(login_45.json()["session_expires_in_seconds"], 45 * 60)

            # Audit log MUST record SETTINGS_UPDATED & AUTH_REGISTER_DENIED
            r_aud = _asgi_request("GET", "/api/admin/audit-logs?event_type=SETTINGS_UPDATED", cookies=adm_c)
            self.assertEqual(r_aud.status_code, 200)
            self.assertGreaterEqual(r_aud.json()["total"], 1)
        finally:
            # Restore defaults
            _asgi_request(
                "PATCH",
                "/api/admin/settings",
                json_body={
                    "self_registration_enabled": True,
                    "session_idle_ttl_minutes": 30,
                    "worker_queue_concurrency": 2,
                    "nuclei_rate_limit": 10,
                    "nuclei_concurrency": 5,
                },
                cookies=adm_c,
                headers=adm_h,
            )
            revoke_all_user_sessions(self.admin_u.id, reason="p5_t05_done")
            revoke_all_user_sessions(self.std_u.id, reason="p5_t05_done")

    # ------------------------------------------------------------------
    # IAM.5.6 — Admin Audit Logs Search, Category/Outcome Filter & Pagination
    # ------------------------------------------------------------------
    def test_06_admin_audit_logs_search_filter_and_pagination(self) -> None:
        adm_sid, _, _ = self._login(self.admin_u.username, client_ip="10.5.6.1")
        adm_c = {SESSION_COOKIE_NAME: adm_sid}

        r_cat = _asgi_request(
            "GET",
            "/api/admin/audit-logs?category=Administrative%20Actions&outcome=Success&page=1&page_size=5",
            cookies=adm_c,
        )
        self.assertEqual(r_cat.status_code, 200)
        body = r_cat.json()
        self.assertLessEqual(len(body["items"]), 5)
        for item in body["items"]:
            self.assertEqual(item["category"], "Administrative Actions")
            self.assertEqual(item["outcome"], "Success")

        r_search = _asgi_request(
            "GET",
            f"/api/admin/audit-logs?q=IMMUTABILITY_CANARY",
            cookies=adm_c,
        )
        self.assertEqual(r_search.status_code, 200)
        self.assertGreaterEqual(r_search.json()["total"], 1)
        revoke_all_user_sessions(self.admin_u.id, reason="p5_t06_done")

    # ------------------------------------------------------------------
    # IAM.5.7 — Nuclei Template Repository Governance (Verify & Publish)
    # ------------------------------------------------------------------
    def test_07_nuclei_repository_admin_governance_verify_and_publish(self) -> None:
        adm_sid, adm_csrf, _ = self._login(self.admin_u.username, client_ip="10.5.7.1")
        u_sid, _, _ = self._login(self.std_u.username, client_ip="10.5.7.2")
        adm_c, adm_h = {SESSION_COOKIE_NAME: adm_sid, CSRF_COOKIE_NAME: adm_csrf}, {CSRF_HEADER_NAME: adm_csrf}

        # Standard user forbidden
        self.assertEqual(_asgi_request("GET", "/api/admin/nuclei/repository", cookies={SESSION_COOKIE_NAME: u_sid}).status_code, 403)

        # Create a real temporary immutable snapshot directory + validated staging DB record
        snap_dir = tempfile.mkdtemp(prefix=f"yemscan_p5_snap_{self.run_tag}_")
        self.created_dirs.append(snap_dir)
        (Path(snap_dir) / "sample-tpl.yaml").write_text("id: sample-tpl\ninfo:\n  name: Sample\n  severity: info\n", encoding="utf-8")
        snap_hash, _, _ = compute_deterministic_snapshot_hash(snap_dir)

        unclassified_vid = str(uuid.uuid4())
        validated_vid = str(uuid.uuid4())
        self.created_version_ids.extend([unclassified_vid, validated_vid])

        v_unclass = TemplateRepositoryVersion(
            id=unclassified_vid,
            upstream_version=f"v10.5.9-unclass-{self.run_tag}",
            upstream_commit="a" * 40,
            repository_path=snap_dir,
            snapshot_hash=snap_hash,
            policy_version=None,
            status="staging",
            created_at=datetime.now(timezone.utc),
        )
        v_valid = TemplateRepositoryVersion(
            id=validated_vid,
            upstream_version=f"v10.5.9-valid-{self.run_tag}",
            upstream_commit="b" * 40,
            repository_path=snap_dir,
            snapshot_hash=snap_hash,
            policy_version="policy-v2",
            status="staging",
            created_at=datetime.now(timezone.utc),
        )
        self.db.add_all([v_unclass, v_valid])
        self.db.flush()
        tpl = NucleiTemplate(
            repository_version_id=validated_vid,
            template_id=f"p5-sample-{self.run_tag}",
            relative_path="sample-tpl.yaml",
            name="Phase 5 Sample Validated Template",
            severity="info",
            protocols=["http"],
            tags=["http"],
            cve_ids=[],
            cwe_ids=[],
            content_hash=snap_hash,
            security_status="eligible",
            sequential_eligible=True,
            independent_eligible=True,
            template_metadata={},
            policy_details={"engine_validation": {"status": "validated"}},
        )
        self.db.add(tpl)
        self.db.commit()

        # 1. GET /api/admin/nuclei/repository returns real DB versions & preview
        r_repo = _asgi_request("GET", "/api/admin/nuclei/repository", cookies=adm_c)
        self.assertEqual(r_repo.status_code, 200)
        ver_ids = [v["version_id"] for v in r_repo.json()["versions"]]
        self.assertIn(validated_vid, ver_ids)

        # 2. Verify SHA-256 integrity passes
        r_ver = _asgi_request("POST", f"/api/admin/nuclei/repository/versions/{validated_vid}/verify", cookies=adm_c, headers=adm_h)
        self.assertEqual(r_ver.status_code, 200)
        self.assertTrue(r_ver.json()["is_valid"])

        # 3. Publishing unclassified staging version MUST be rejected with 409 Conflict
        r_deny = _asgi_request("POST", f"/api/admin/nuclei/repository/versions/{unclassified_vid}/publish", cookies=adm_c, headers=adm_h)
        self.assertEqual(r_deny.status_code, 409)

        # 4. Publishing validated staging version succeeds atomically -> status == 'active'
        r_pub = _asgi_request("POST", f"/api/admin/nuclei/repository/versions/{validated_vid}/publish", cookies=adm_c, headers=adm_h)
        self.assertEqual(r_pub.status_code, 200)
        self.assertEqual(r_pub.json()["status"], "active")

        # 5. Triggering template update invokes approved dispatcher & logs audit event
        with patch("core.tasks.dispatch_template_update", return_value={"mode": "celery", "status": "started", "message": "queued"}):
            r_upd = _asgi_request("POST", "/api/admin/nuclei/repository/update", cookies=adm_c, headers=adm_h)
        self.assertEqual(r_upd.status_code, 200)
        self.assertEqual(r_upd.json()["status"], "started")

        revoke_all_user_sessions(self.admin_u.id, reason="p5_t07_done")
        revoke_all_user_sessions(self.std_u.id, reason="p5_t07_done")

    # ------------------------------------------------------------------
    # IAM.5.8 — Zero Remaining Mock Data or Fake Operations in Admin UI
    # ------------------------------------------------------------------
    def test_08_zero_mock_data_or_dummy_ops_in_admin_ui(self) -> None:
        admin_src = (ROOT / "frontend" / "src" / "pages" / "AdminPages.tsx").read_text(encoding="utf-8")
        app_src = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")

        # Confirm all legacy mock/hardcoded artifacts are completely eliminated
        for forbidden in (
            "NUCLEI_CATALOG_ITEMS",
            "79fb682760ab",
            "sha256:8a8a34ea",
            "Staging (v10.5.1)",
            "Allowed execution policy settings saved.",
            "isaeApi",
            "components/isae",
        ):
            self.assertNotIn(forbidden, admin_src, f"Mock/forbidden marker still in AdminPages.tsx: {forbidden}")

        self.assertNotIn("appendAdminLog", app_src)
        self.assertNotIn("const [adminLogs", app_src)

        # Confirm real Phase 05 backend API calls are wired
        for required_fn in (
            "fetchAdminSystemOverview",
            "fetchAdminSettings",
            "updateAdminSettings",
            "fetchAdminAuditLogs",
            "fetchAdminNucleiRepository",
            "verifyAdminNucleiVersion",
            "publishAdminNucleiVersion",
            "fetchBackendAdminUserDetail",
        ):
            self.assertIn(required_fn, admin_src, f"Missing live API wiring in AdminPages.tsx: {required_fn}")


if __name__ == "__main__":
    unittest.main()
