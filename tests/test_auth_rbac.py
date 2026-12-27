"""
Comprehensive Unit & Integration Tests for YemenScan Authentication, RBAC, and Ownership Isolation.
"""

import os
import sys
from types import SimpleNamespace
from fastapi import HTTPException, Response

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from database import Base, engine, SessionLocal
from models.user import User, UserRole
from models.scan import Targets, ScanSessions
from core.security import (
    get_password_hash,
    verify_password,
    validate_password_strength,
)
from core.session_store import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    get_session,
    revoke_all_user_sessions,
)
from core.dependencies import (
    RoleChecker,
    verify_ownership,
    filter_by_ownership,
    get_current_user,
)
from routers.auth import (
    register,
    login,
    get_me,
    UserRegisterRequest,
    UserLoginRequest,
)


def _fake_request(cookies=None, headers=None, host="127.0.0.1"):
    return SimpleNamespace(
        cookies=dict(cookies or {}),
        headers=dict(headers or {}),
        client=SimpleNamespace(host=host),
        url=SimpleNamespace(scheme="http", hostname=host),
        state=SimpleNamespace(),
    )


def _extract_cookie_from_response(resp: Response, name: str) -> str:
    for raw_hdr in resp.headers.getlist("set-cookie"):
        if raw_hdr.startswith(f"{name}="):
            return raw_hdr.split(";", 1)[0].split("=", 1)[1]
    return ""


def run_all_tests():
    print("[*] Starting YemenScan Auth & RBAC Test Suite...", flush=True)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        # 1. Test Password Validation & Hashing
        print("[-] Testing Password Strength Validation...", flush=True)
        valid, _ = validate_password_strength("Short1!")
        assert not valid, "Short password should fail"
        valid, _ = validate_password_strength("alllowercase123!")
        assert not valid, "Password without uppercase should fail"
        valid, msg = validate_password_strength("ValidP@ssw0rd2026")
        assert valid, f"Valid password failed: {msg}"

        h = get_password_hash("ValidP@ssw0rd2026")
        assert verify_password("ValidP@ssw0rd2026", h) is True
        assert verify_password("WrongP@ssw0rd", h) is False
        print("  -> Password validation & Argon2id hashing: PASSED")

        # 2. Test User Registration
        print("[-] Testing User Registration Endpoint...", flush=True)
        test_username = "analyst_unit_test"
        test_email = "analyst_unit@yemenscan.ye"
        test_pwd = "P@sswordForUnitTest2026!"

        # Remove previous test user if exists
        db.query(User).filter(
            (User.username == test_username) | (User.email == test_email)
        ).delete()
        db.commit()

        reg_req = UserRegisterRequest(
            username=test_username,
            email=test_email,
            password=test_pwd
        )
        new_user = register(reg_req, request=_fake_request(host="127.0.0.11"), db=db)
        assert new_user.username == test_username
        assert new_user.email == test_email
        assert new_user.role == UserRole.user.value
        assert new_user.is_active is True
        print("  -> User registration with default 'user' role: PASSED")

        # Test duplicate registration rejection (IAM.4.8: 409 Conflict)
        try:
            register(reg_req, request=_fake_request(host="127.0.0.12"), db=db)
            assert False, "Duplicate user should have raised 409"
        except HTTPException as exc:
            assert exc.status_code == 409
        print("  -> Duplicate registration rejection: PASSED")

        # 3. Test Login & Redis Server-Side Session Issuance
        print("[-] Testing User Login Endpoint (Redis Server-Side Session)...", flush=True)
        login_resp = Response()
        login_req = UserLoginRequest(
            username_or_email=test_username,
            password=test_pwd
        )
        sess_res = login(login_req, response=login_resp, request=_fake_request(host="127.0.0.13"), db=db)
        assert sess_res.authenticated is True
        assert sess_res.csrf_token is not None
        assert sess_res.user.username == test_username
        session_cookie = _extract_cookie_from_response(login_resp, SESSION_COOKIE_NAME)
        csrf_cookie = _extract_cookie_from_response(login_resp, CSRF_COOKIE_NAME)
        assert session_cookie and len(session_cookie) >= 32
        assert csrf_cookie == sess_res.csrf_token

        # Login via email identifier
        login_resp_email = Response()
        login_by_email = UserLoginRequest(
            username_or_email=test_email,
            password=test_pwd
        )
        sess_res_email = login(login_by_email, response=login_resp_email, request=_fake_request(host="127.0.0.14"), db=db)
        assert sess_res_email.authenticated is True
        print("  -> Login and Redis server-side cookie session issuance: PASSED")

        # 4. Test Anti-Enumeration Protection
        print("[-] Testing Anti-User Enumeration Protection...", flush=True)
        try:
            login(UserLoginRequest(username_or_email=test_username, password="WrongPassword!"), response=Response(), request=_fake_request(host="127.0.0.15"), db=db)
            assert False, "Invalid password should raise 401"
        except HTTPException as exc:
            assert exc.status_code == 401
            assert exc.detail == "Invalid credentials"

        try:
            login(UserLoginRequest(username_or_email="completely_nonexistent_user", password="AnyPassword123!"), response=Response(), request=_fake_request(host="127.0.0.16"), db=db)
            assert False, "Nonexistent user should raise 401"
        except HTTPException as exc:
            assert exc.status_code == 401
            assert exc.detail == "Invalid credentials"
        print("  -> Anti-enumeration uniform 'Invalid credentials' response: PASSED")

        # 5. Test Server-Side Session Lookup & get_me Dependency (and Bearer Rejection)
        print("[-] Testing Redis Session Validation & Current User Extraction...", flush=True)
        sess_data = get_session(session_cookie, touch=False)
        assert sess_data is not None
        assert sess_data["username"] == test_username
        assert sess_data["role"] == UserRole.user.value

        req_cookie = _fake_request(cookies={SESSION_COOKIE_NAME: session_cookie})
        current_u = get_current_user(request=req_cookie, response=Response(), db=db)
        assert current_u.id == new_user.id
        assert current_u.username == test_username

        me_profile = get_me(request=req_cookie, response=Response(), current_user=current_u)
        assert me_profile.username == test_username

        # Retired JWT Bearer header without session cookie must be rejected (401)
        try:
            get_current_user(
                request=_fake_request(headers={"authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.legacy.sig"}),
                response=Response(),
                db=db,
            )
            assert False, "Retired Bearer token must be rejected with 401"
        except HTTPException as exc:
            assert exc.status_code == 401
        revoke_all_user_sessions(new_user.id, reason="unit_test_cleanup")
        print("  -> Current user profile retrieval & retired Bearer rejection: PASSED")

        # 6. Test RBAC (RoleChecker)
        print("[-] Testing Role-Based Access Control (RBAC)...", flush=True)
        admin_checker = RoleChecker(allowed_roles=["admin"])
        user_or_admin_checker = RoleChecker(allowed_roles=["admin", "user"])

        # Standard user should pass user_or_admin_checker
        assert user_or_admin_checker(current_user=current_u).id == current_u.id

        # Standard user should be denied access by admin_checker
        try:
            admin_checker(current_user=current_u)
            assert False, "User accessing admin endpoint should raise 403"
        except HTTPException as exc:
            assert exc.status_code == 403
            assert "Access denied" in exc.detail
        print("  -> RBAC RoleChecker enforcement: PASSED")

        # 7. Test Data Ownership Isolation (verify_ownership)
        print("[-] Testing Data Ownership Isolation...", flush=True)
        admin_user = User(id=1, username="superadmin", role=UserRole.admin.value)
        analyst_user1 = User(id=10, username="user_1", role=UserRole.user.value)
        analyst_user2 = User(id=20, username="user_2", role=UserRole.user.value)

        # Strict Deny-by-Default: admin role does NOT grant access to other users' private data
        for foreign_owner in (10, 20, None):
            try:
                verify_ownership(resource_owner_id=foreign_owner, current_user=admin_user)
                assert False, f"Admin must be denied for owner_id={foreign_owner}"
            except HTTPException as exc:
                assert exc.status_code == 403
        # Admin may access only resources they own
        assert verify_ownership(resource_owner_id=1, current_user=admin_user) is True

        # Analyst can only access resources they own
        assert verify_ownership(resource_owner_id=10, current_user=analyst_user1) is True

        # Analyst is denied when attempting to access another user's resource
        try:
            verify_ownership(resource_owner_id=20, current_user=analyst_user1)
            assert False, "Cross-user access without ownership should raise 403"
        except HTTPException as exc:
            assert exc.status_code == 403
            assert "Access denied" in exc.detail

        # Legacy unowned resource (owner_id IS NULL) is isolated for every role
        try:
            verify_ownership(resource_owner_id=None, current_user=analyst_user1)
            assert False, "Unowned legacy resource must be isolated (403)"
        except HTTPException as exc:
            assert exc.status_code == 403

        # verify_strict_scan_ownership: anonymous -> 401, unowned -> 403, cross-user (admin) -> 403
        from core.dependencies import verify_strict_scan_ownership
        try:
            verify_strict_scan_ownership(10, None)
            assert False, "Anonymous must be 401"
        except HTTPException as exc:
            assert exc.status_code == 401
        for who in (admin_user, analyst_user1):
            try:
                verify_strict_scan_ownership(None, who)
                assert False, "Unowned legacy scan must be 403"
            except HTTPException as exc:
                assert exc.status_code == 403
        try:
            verify_strict_scan_ownership(10, admin_user)
            assert False, "Admin must not read another user's scan"
        except HTTPException as exc:
            assert exc.status_code == 403
        assert verify_strict_scan_ownership(10, analyst_user1) is True

        # filter_by_ownership scopes strictly by owner for EVERY role (admin included, NULL excluded)
        for who in (admin_user, analyst_user1):
            compiled = str(filter_by_ownership(db.query(ScanSessions), ScanSessions, who).statement.compile(compile_kwargs={"literal_binds": True}))
            assert f"owner_id = {who.id}" in compiled, compiled

        print("  -> Strict Data Ownership Isolation (Deny-by-Default, admin NOT exempt, NULL isolated): PASSED")

        print("\n=======================================================")
        print("  ALL AUTH, RBAC, AND OWNERSHIP TESTS PASSED (100%)    ")
        print("=======================================================")

    finally:
        db.close()


if __name__ == "__main__":
    run_all_tests()
