"""
Acceptance & Security Verification Suite for IAM Phase 03 (IAM.3.1 — IAM.3.8).

Runs strictly against isolated PostgreSQL (`yemenscan_test_db`) + live Redis
(and simulated Redis outage for Fail-Closed tests) using an in-process ASGI client.
NEVER modifies production `yemenscan_db`.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import main
from core.db_service import create_target_and_session
from core.security import get_password_hash
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    SessionStoreUnavailableError,
    create_session,
    get_session,
    resolve_cookie_secure,
    revoke_all_user_sessions,
    revoke_sessions_on_password_change,
    set_redis_client_override,
)
from database import Base, SessionLocal, engine
from init_db import migrate_schema
from models.scan import ScanSessions, Targets
from models.user import User, UserRole

ROOT = Path(__file__).resolve().parents[1]


def _require_isolated_test_db() -> None:
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"SAFETY ABORT: test_iam_phase03_sessions must run against yemenscan_test_db, got {db_url!r}"
    )


class _ASGIResult:
    def __init__(self, status_code: int, raw_headers: List[Tuple[str, str]], body: bytes) -> None:
        self.status_code = status_code
        self.raw_headers = raw_headers
        self.headers: Dict[str, str] = {k.lower(): v for k, v in raw_headers}
        self.set_cookies: List[str] = [v for k, v in raw_headers if k.lower() == "set-cookie"]
        self.content = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)

    def cookie_value(self, name: str) -> Optional[str]:
        prefix = f"{name}="
        for raw in self.set_cookies:
            if raw.startswith(prefix):
                return raw.split(";", 1)[0].split("=", 1)[1]
        return None

    def cookie_header_raw(self, name: str) -> Optional[str]:
        prefix = f"{name}="
        for raw in self.set_cookies:
            if raw.startswith(prefix):
                return raw
        return None


def _asgi_request(
    method: str,
    path: str,
    *,
    json_body: Any = None,
    cookies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    client_ip: str = "127.0.0.1",
    scheme: str = "http",
    host: str = "127.0.0.1",
) -> _ASGIResult:
    parsed = urlsplit(path)
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    hdr_map: Dict[str, str] = {"host": f"{host}:8000"}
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
        "scheme": scheme,
        "path": parsed.path,
        "raw_path": parsed.path.encode("latin-1"),
        "query_string": parsed.query.encode("latin-1"),
        "headers": raw_hdrs,
        "client": (client_ip, 51234),
        "server": (host, 443 if scheme == "https" else 8000),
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


class _BrokenRedis:
    def pipeline(self):
        raise ConnectionError("Simulated Redis outage")

    def get(self, *args, **kwargs):
        raise ConnectionError("Simulated Redis outage")

    def ping(self):
        raise ConnectionError("Simulated Redis outage")


class TestIAMPhase03Sessions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _require_isolated_test_db()
        Base.metadata.create_all(bind=engine)
        assert migrate_schema() is True

        cls.run_tag = uuid.uuid4().hex[:8]
        cls.db = SessionLocal()
        cls.pw = "Phase03Strong!2026"
        pw_hash = get_password_hash(cls.pw)

        cls.user_a = User(
            username=f"p3_user_a_{cls.run_tag}",
            email=f"p3_a_{cls.run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
        )
        cls.user_b = User(
            username=f"p3_user_b_{cls.run_tag}",
            email=f"p3_b_{cls.run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
        )
        cls.admin_u = User(
            username=f"p3_admin_{cls.run_tag}",
            email=f"p3_adm_{cls.run_tag}@example.test",
            hashed_password=pw_hash,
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
        set_redis_client_override(None)
        try:
            uids = [cls.user_a.id, cls.user_b.id, cls.admin_u.id]
            for uid in uids:
                try:
                    revoke_all_user_sessions(uid, reason="test_teardown")
                except Exception:
                    pass
            cls.db.query(ScanSessions).filter(ScanSessions.owner_id.in_(uids)).delete(synchronize_session=False)
            cls.db.query(Targets).filter(Targets.owner_id.in_(uids)).delete(synchronize_session=False)
            cls.db.query(User).filter(User.id.in_(uids)).delete(synchronize_session=False)
            cls.db.commit()
        finally:
            cls.db.close()

    def _login_user(self, username: str, *, client_ip: str = "10.0.3.1", prior_sid: Optional[str] = None, scheme: str = "http", host: str = "127.0.0.1") -> Tuple[str, str, _ASGIResult]:
        cookies = {SESSION_COOKIE_NAME: prior_sid} if prior_sid else None
        res = _asgi_request(
            "POST",
            "/api/auth/login",
            json_body={"username_or_email": username, "password": self.pw},
            cookies=cookies,
            client_ip=client_ip,
            scheme=scheme,
            host=host,
        )
        return res.cookie_value(SESSION_COOKIE_NAME) or "", res.cookie_value(CSRF_COOKIE_NAME) or "", res

    # ------------------------------------------------------------------
    # IAM.3.1, IAM.3.2, IAM.3.3 — Redis Sessions, Multi-Device, Cookie Flags, Logout & Scan Independence
    # ------------------------------------------------------------------
    def test_01_login_cookie_flags_me_sessions_logout_and_scan_persistence(self) -> None:
        sid, csrf, login_res = self._login_user(self.user_a.username, client_ip="10.0.3.10")
        self.assertEqual(login_res.status_code, 200)
        body = login_res.json()
        self.assertTrue(body["authenticated"])
        self.assertEqual(body["csrf_token"], csrf)
        self.assertNotIn("access_token", body)
        self.assertNotIn("refresh_token", body)
        self.assertGreaterEqual(len(sid), 40)

        # Cookie security flags (IAM.3.3)
        raw_sess_cookie = login_res.cookie_header_raw(SESSION_COOKIE_NAME) or ""
        raw_csrf_cookie = login_res.cookie_header_raw(CSRF_COOKIE_NAME) or ""
        self.assertIn("httponly", raw_sess_cookie.lower())
        self.assertIn("samesite=lax", raw_sess_cookie.lower())
        self.assertNotIn("httponly", raw_csrf_cookie.lower())

        # HTTPS request must set Secure=True automatically
        https_req = SimpleNamespace(
            headers={"x-forwarded-proto": "https"},
            url=SimpleNamespace(scheme="https", hostname="yemscan.example.com"),
        )
        self.assertTrue(resolve_cookie_secure(https_req))

        # Session stored in Redis
        stored = get_session(sid, touch=False)
        self.assertIsNotNone(stored)
        self.assertEqual(stored["user_id"], self.user_a.id)

        # GET /api/auth/me works with cookie
        me_res = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.json()["username"], self.user_a.username)

        # GET /api/auth/sessions lists active device without exposing raw session_id or csrf_token
        sess_list_res = _asgi_request("GET", "/api/auth/sessions", cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(sess_list_res.status_code, 200)
        self.assertGreaterEqual(sess_list_res.json()["count"], 1)
        self.assertNotIn(sid, sess_list_res.text)
        self.assertNotIn(csrf, sess_list_res.text)

        # Create a running scan for user_a, then log out -> scan MUST remain running in PostgreSQL
        scan_id = f"scan_20261221_p3_{self.run_tag}"
        create_target_and_session(
            self.db,
            f"p3-{self.run_tag}.example.com",
            scan_id,
            owner_id=self.user_a.id,
            initial_status="running",
            current_stage="running",
        )

        logout_res = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: sid, CSRF_COOKIE_NAME: csrf},
            headers={CSRF_HEADER_NAME: csrf},
        )
        self.assertEqual(logout_res.status_code, 200)
        self.assertIsNone(get_session(sid, touch=False))

        # Reusing revoked cookie fails with 401
        after_res = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(after_res.status_code, 401)

        # Running scan is NOT cancelled by browser logout
        self.db.expire_all()
        scan_row = self.db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        self.assertIsNotNone(scan_row)
        self.assertEqual(scan_row.status, "running")

    # ------------------------------------------------------------------
    # IAM.3.4 — Session Rotation (Anti-Fixation), CSRF Enforcement & Strict CORS
    # ------------------------------------------------------------------
    def test_02_session_rotation_csrf_protection_and_cors_enforcement(self) -> None:
        old_sid, old_csrf, _ = self._login_user(self.user_a.username, client_ip="10.0.3.20")
        self.assertIsNotNone(get_session(old_sid, touch=False))

        # Re-login carrying old_sid must rotate to a brand new session ID and revoke old_sid
        new_sid, new_csrf, rot_res = self._login_user(
            self.user_a.username,
            client_ip="10.0.3.21",
            prior_sid=old_sid,
        )
        self.assertEqual(rot_res.status_code, 200)
        self.assertNotEqual(old_sid, new_sid)
        self.assertNotEqual(old_csrf, new_csrf)
        self.assertIsNone(get_session(old_sid, touch=False))
        self.assertIsNotNone(get_session(new_sid, touch=False))

        # CSRF: state-changing POST without X-CSRF-Token -> 403
        no_csrf = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: new_sid, CSRF_COOKIE_NAME: new_csrf},
        )
        self.assertEqual(no_csrf.status_code, 403)

        # CSRF: state-changing POST with mismatched X-CSRF-Token -> 403
        bad_csrf = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: new_sid, CSRF_COOKIE_NAME: new_csrf},
            headers={CSRF_HEADER_NAME: "wrong_csrf_token_value_1234567890"},
        )
        self.assertEqual(bad_csrf.status_code, 403)

        # Cross-origin state-changing request from untrusted Origin -> 403
        evil_origin = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: new_sid, CSRF_COOKIE_NAME: new_csrf},
            headers={CSRF_HEADER_NAME: new_csrf, "Origin": "https://evil.attacker.example"},
        )
        self.assertEqual(evil_origin.status_code, 403)

        # Valid CSRF token from allowed Origin -> 200
        good_logout = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: new_sid, CSRF_COOKIE_NAME: new_csrf},
            headers={CSRF_HEADER_NAME: new_csrf, "Origin": "http://127.0.0.1:8000"},
        )
        self.assertEqual(good_logout.status_code, 200)

    # ------------------------------------------------------------------
    # IAM.3.5 — Backend Rate Limiting on /api/auth/login
    # ------------------------------------------------------------------
    def test_03_backend_auth_rate_limiting(self) -> None:
        rate_ip = f"10.99.{int(self.run_tag[:2], 16) % 250}.5"
        rate_user = f"nonexistent_rl_{self.run_tag}"
        got_429 = False
        retry_after = None
        for _ in range(15):
            r = _asgi_request(
                "POST",
                "/api/auth/login",
                json_body={"username_or_email": rate_user, "password": "WrongPassword!123"},
                client_ip=rate_ip,
            )
            if r.status_code == 429:
                got_429 = True
                retry_after = r.headers.get("retry-after")
                break
            self.assertEqual(r.status_code, 401)
            self.assertEqual(r.json()["detail"], "Invalid credentials")
        self.assertTrue(got_429, "Expected HTTP 429 Too Many Requests from backend Redis rate limiter.")
        self.assertIsNotNone(retry_after)

    # ------------------------------------------------------------------
    # IAM.3.6 — Account-Wide Session Revocation on Role Change, Disable & Password Change Hook
    # ------------------------------------------------------------------
    def test_04_revocation_on_role_change_disable_and_password_change_hook(self) -> None:
        admin_sid, admin_csrf, _ = self._login_user(self.admin_u.username, client_ip="10.0.3.30")
        u_sid1, u_csrf1, _ = self._login_user(self.user_b.username, client_ip="10.0.3.31")
        u_sid2, u_csrf2, _ = self._login_user(self.user_b.username, client_ip="10.0.3.32")

        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid1}).status_code, 200)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid2}).status_code, 200)

        # 1. Admin changes user_b role -> ALL sessions of user_b revoked immediately
        role_res = _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/role",
            json_body={"role": "admin"},
            cookies={SESSION_COOKIE_NAME: admin_sid, CSRF_COOKIE_NAME: admin_csrf},
            headers={CSRF_HEADER_NAME: admin_csrf},
        )
        self.assertEqual(role_res.status_code, 200)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid1}).status_code, 401)
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid2}).status_code, 401)

        # Revert role back to 'user' and log user_b in again
        _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/role",
            json_body={"role": "user"},
            cookies={SESSION_COOKIE_NAME: admin_sid, CSRF_COOKIE_NAME: admin_csrf},
            headers={CSRF_HEADER_NAME: admin_csrf},
        )
        u_sid3, _, _ = self._login_user(self.user_b.username, client_ip="10.0.3.33")
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid3}).status_code, 200)

        # 2. Admin disables user_b -> ALL sessions revoked immediately
        dis_res = _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/status",
            json_body={"is_active": False},
            cookies={SESSION_COOKIE_NAME: admin_sid, CSRF_COOKIE_NAME: admin_csrf},
            headers={CSRF_HEADER_NAME: admin_csrf},
        )
        self.assertEqual(dis_res.status_code, 200)
        self.assertIsNone(get_session(u_sid3, touch=False))
        self.assertEqual(_asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: u_sid3}).status_code, 401)

        # Re-enable user_b and verify Phase 04 password-change revocation hook
        _asgi_request(
            "PATCH",
            f"/api/admin/users/{self.user_b.id}/status",
            json_body={"is_active": True},
            cookies={SESSION_COOKIE_NAME: admin_sid, CSRF_COOKIE_NAME: admin_csrf},
            headers={CSRF_HEADER_NAME: admin_csrf},
        )
        u_sid4, _, _ = self._login_user(self.user_b.username, client_ip="10.0.3.34")
        u_sid5, _, _ = self._login_user(self.user_b.username, client_ip="10.0.3.35")
        revoked_count = revoke_sessions_on_password_change(self.user_b.id)
        self.assertGreaterEqual(revoked_count, 2)
        self.assertIsNone(get_session(u_sid4, touch=False))
        self.assertIsNone(get_session(u_sid5, touch=False))

    # ------------------------------------------------------------------
    # Fail-Closed when Redis Session Store is Unavailable
    # ------------------------------------------------------------------
    def test_05_fail_closed_when_redis_unavailable(self) -> None:
        sid, _, _ = self._login_user(self.user_a.username, client_ip="10.0.3.40")
        set_redis_client_override(_BrokenRedis())
        try:
            res = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: sid})
            self.assertEqual(res.status_code, 503)
        finally:
            set_redis_client_override(None)

    # ------------------------------------------------------------------
    # IAM.3.7 & IAM.3.8 — Complete JWT & localStorage Removal + Rejection of Old Tokens
    # ------------------------------------------------------------------
    def test_06_jwt_removed_refresh_gone_old_bearer_rejected_and_frontend_clean(self) -> None:
        # 1. Retired /api/auth/refresh endpoint must not exist (404)
        ref_res = _asgi_request("POST", "/api/auth/refresh", json_body={"refresh_token": "legacy.jwt.token"})
        self.assertEqual(ref_res.status_code, 404)

        # 2. Old JWT Bearer header must be rejected with 401
        bearer_res = _asgi_request(
            "GET",
            "/api/auth/me",
            headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.sig"},
        )
        self.assertEqual(bearer_res.status_code, 401)

        # 3. Backend auth modules contain zero JWT issuance/decoding
        for rel in ("core/security.py", "core/dependencies.py", "routers/auth.py"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            for forbidden in ("create_access_token", "create_refresh_token", "decode_token", "oauth2_scheme"):
                self.assertNotIn(forbidden, src, f"{forbidden} still present in {rel}")

        # 4. Frontend services & App.tsx contain zero Bearer headers, zero /api/auth/refresh, zero localStorage.setItem tokens
        yemscan_api = (ROOT / "frontend" / "src" / "services" / "yemscanApi.ts").read_text(encoding="utf-8")
        isae_api = (ROOT / "frontend" / "src" / "services" / "isaeApi.ts").read_text(encoding="utf-8")
        app_tsx = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")

        for fname, text_src in (("yemscanApi.ts", yemscan_api), ("isaeApi.ts", isae_api), ("App.tsx", app_tsx)):
            code_only = re.sub(r"/\*[\s\S]*?\*/|//.*", "", text_src)
            self.assertNotIn("Bearer ", code_only, f"Bearer header still in {fname}")
            self.assertNotIn("/api/auth/refresh", code_only, f"/api/auth/refresh still in {fname}")
            self.assertNotIn("localStorage.setItem", code_only, f"localStorage.setItem still in {fname}")
            self.assertNotIn("refreshAuthToken", code_only, f"refreshAuthToken still in {fname}")

        self.assertIn("credentials: 'include'", yemscan_api)
        self.assertIn("credentials: 'include'", isae_api)
        self.assertIn("X-CSRF-Token", yemscan_api)


if __name__ == "__main__":
    unittest.main()
