"""
Regression & integration tests for sliding session cookie renewal (backend-only fix).

Covers:
- `core.session_store` cookie refresh tracking (`cookie_refreshed_at`, `cookie_max_age_seconds`,
  throttling, legacy session upgrade, `touch=False` safety, absolute expiry capping, header dedup).
- `core.dependencies.get_current_user` + `main.csrf_and_origin_protection_middleware` ASGI flow:
  - Throttled requests do not emit duplicate/spam `Set-Cookie` headers.
  - Requests after the refresh interval emit refreshed `yemscan_session` (HttpOnly, SameSite=lax)
    and `yemscan_csrf` (non-HttpOnly) cookies with synchronized `Max-Age`.
  - Non-2xx/3xx responses (e.g. 403) do NOT emit refreshed cookies.
  - `POST /api/auth/logout` clears cookies cleanly without emitting a refreshed session cookie.
"""

from __future__ import annotations

import asyncio
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Response, status

import main
from core.dependencies import require_authenticated_user
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_REFRESH_INTERVAL_SECONDS,
    clear_session_cookies,
    create_session,
    get_session,
    set_redis_client_override,
    set_session_cookies,
)
from database import get_db
from models.user import UserRole


class _FakePipeline:
    def __init__(self, store: "_FakeRedis") -> None:
        self._store = store
        self._ops: List[Tuple[str, Tuple[Any, ...], Dict[str, Any]]] = []

    def set(self, *args: Any, **kwargs: Any) -> "_FakePipeline":
        self._ops.append(("set", args, kwargs))
        return self

    def delete(self, *args: Any, **kwargs: Any) -> "_FakePipeline":
        self._ops.append(("delete", args, kwargs))
        return self

    def sadd(self, *args: Any, **kwargs: Any) -> "_FakePipeline":
        self._ops.append(("sadd", args, kwargs))
        return self

    def srem(self, *args: Any, **kwargs: Any) -> "_FakePipeline":
        self._ops.append(("srem", args, kwargs))
        return self

    def expire(self, *args: Any, **kwargs: Any) -> "_FakePipeline":
        self._ops.append(("expire", args, kwargs))
        return self

    def execute(self) -> List[Any]:
        results = []
        for op, args, kwargs in self._ops:
            results.append(getattr(self._store, op)(*args, **kwargs))
        self._ops.clear()
        return results


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: Dict[str, str] = {}
        self.ttls: Dict[str, Optional[int]] = {}
        self.sets: Dict[str, set] = {}

    def pipeline(self) -> _FakePipeline:
        return _FakePipeline(self)

    def get(self, key: str) -> Optional[str]:
        return self.kv.get(key)

    def set(self, key: str, value: str, ex: Optional[int] = None) -> bool:
        self.kv[key] = value
        self.ttls[key] = ex
        return True

    def delete(self, key: str) -> int:
        existed = 1 if (key in self.kv or key in self.sets) else 0
        self.kv.pop(key, None)
        self.ttls.pop(key, None)
        self.sets.pop(key, None)
        return existed

    def sadd(self, key: str, *members: str) -> int:
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        for m in members:
            bucket.add(m)
        return len(bucket) - before

    def srem(self, key: str, *members: str) -> int:
        bucket = self.sets.get(key)
        if not bucket:
            return 0
        removed = 0
        for m in members:
            if m in bucket:
                bucket.remove(m)
                removed += 1
        return removed

    def smembers(self, key: str) -> set:
        return set(self.sets.get(key, set()))

    def expire(self, key: str, seconds: int) -> bool:
        self.ttls[key] = seconds
        return True

    def ping(self) -> bool:
        return True


class _FakeQuery:
    def __init__(self, user_obj: Any) -> None:
        self._user = user_obj

    def filter(self, *args: Any, **kwargs: Any) -> "_FakeQuery":
        return self

    def first(self) -> Any:
        return self._user


class _FakeDB:
    def __init__(self, user_obj: Any) -> None:
        self._user = user_obj

    def query(self, model: Any) -> _FakeQuery:
        return _FakeQuery(self._user)


class _ASGIResult:
    def __init__(self, status_code: int, raw_headers: List[Tuple[str, str]], body: bytes) -> None:
        self.status_code = status_code
        self.raw_headers = raw_headers
        self.set_cookies: List[str] = [v for k, v in raw_headers if k.lower() == "set-cookie"]
        self.text = body.decode("utf-8", errors="replace")

    def cookie_headers(self, name: str) -> List[str]:
        prefix = f"{name}="
        return [raw for raw in self.set_cookies if raw.startswith(prefix)]

    @staticmethod
    def extract_max_age(raw_header: str) -> Optional[int]:
        m = re.search(r"(?i)max-age=(\d+)", raw_header)
        return int(m.group(1)) if m else None


def _asgi_request(
    method: str,
    path: str,
    *,
    cookies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    scheme: str = "http",
    host: str = "127.0.0.1",
) -> _ASGIResult:
    parsed = urlsplit(path)
    hdr_map: Dict[str, str] = {"host": host}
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
        "client": ("127.0.0.1", 51234),
        "server": (host, 443 if scheme == "https" else 8000),
    }

    async def _call() -> _ASGIResult:
        code = 500
        resp_hdrs: List[Tuple[str, str]] = []
        chunks: List[bytes] = []
        sent = False

        async def receive() -> Dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg: Dict[str, Any]) -> None:
            nonlocal code
            if msg["type"] == "http.response.start":
                code = msg["status"]
                for k, v in msg.get("headers", []):
                    resp_hdrs.append((k.decode("latin-1"), v.decode("latin-1")))
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await main.app(scope, receive, send)
        return _ASGIResult(code, resp_hdrs, b"".join(chunks))

    return asyncio.run(_call())


_TEST_FORBIDDEN_PATH = "/api/_test_sliding_cookie_forbidden"


def _ensure_forbidden_test_route() -> None:
    if any(getattr(r, "path", None) == _TEST_FORBIDDEN_PATH for r in main.app.routes):
        return

    @main.app.get(_TEST_FORBIDDEN_PATH, include_in_schema=False)
    def _forbidden_endpoint(_user: Any = Depends(require_authenticated_user)) -> Dict[str, str]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")


class TestSessionCookieSlidingRefresh(unittest.TestCase):
    def setUp(self) -> None:
        self.fake_redis = _FakeRedis()
        set_redis_client_override(self.fake_redis)
        self.user = SimpleNamespace(
            id=101,
            username="sliding_user",
            email="sliding@example.test",
            full_name="Sliding Test",
            role=UserRole.user.value,
            is_active=True,
            auth_version=1,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        self._orig_overrides = dict(main.app.dependency_overrides)
        main.app.dependency_overrides[get_db] = lambda: _FakeDB(self.user)
        _ensure_forbidden_test_route()

    def tearDown(self) -> None:
        set_redis_client_override(None)
        main.app.dependency_overrides.clear()
        main.app.dependency_overrides.update(self._orig_overrides)

    def _mutate_redis_session(self, sid: str, mutator: Any) -> Dict[str, Any]:
        key = f"yemscan:session:{sid}"
        rec = json.loads(self.fake_redis.kv[key])
        mutator(rec)
        self.fake_redis.kv[key] = json.dumps(rec)
        return rec

    # ------------------------------------------------------------------
    # Unit tests: core.session_store
    # ------------------------------------------------------------------
    def test_create_session_initializes_cookie_tracking(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        self.assertIn("cookie_refreshed_at", sess)
        self.assertEqual(sess["cookie_max_age_seconds"], 1800)
        self.assertEqual(sess["ttl_seconds"], 1800)
        self.assertFalse(sess["cookie_needs_refresh"])

    def test_get_session_throttles_refresh_within_interval(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        fetched = get_session(sid, touch=True)
        self.assertIsNotNone(fetched)
        self.assertFalse(fetched["cookie_needs_refresh"])
        self.assertEqual(fetched["cookie_refreshed_at"], sess["cookie_refreshed_at"])

    def test_get_session_refreshes_after_interval_and_updates_redis(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_COOKIE_REFRESH_INTERVAL_SECONDS + 5)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("cookie_refreshed_at", old_ts))

        fetched = get_session(sid, touch=True)
        self.assertIsNotNone(fetched)
        self.assertTrue(fetched["cookie_needs_refresh"])
        self.assertNotEqual(fetched["cookie_refreshed_at"], old_ts)
        self.assertEqual(fetched["cookie_max_age_seconds"], fetched["ttl_seconds"])
        self.assertEqual(self.fake_redis.ttls[f"yemscan:session:{sid}"], fetched["ttl_seconds"])

        # Subsequent immediate touch is throttled again
        fetched2 = get_session(sid, touch=True)
        self.assertFalse(fetched2["cookie_needs_refresh"])

    def test_legacy_session_without_cookie_refreshed_at_triggers_refresh(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        self._mutate_redis_session(sid, lambda r: (r.pop("cookie_refreshed_at", None), r.pop("cookie_max_age_seconds", None)))

        fetched = get_session(sid, touch=True)
        self.assertIsNotNone(fetched)
        self.assertTrue(fetched["cookie_needs_refresh"])
        self.assertIn("cookie_refreshed_at", fetched)
        self.assertEqual(fetched["cookie_max_age_seconds"], fetched["ttl_seconds"])

    def test_touch_false_never_refreshes_or_mutates_redis(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_COOKIE_REFRESH_INTERVAL_SECONDS + 30)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("cookie_refreshed_at", old_ts))
        before_raw = self.fake_redis.kv[f"yemscan:session:{sid}"]

        fetched = get_session(sid, touch=False)
        self.assertIsNotNone(fetched)
        self.assertFalse(fetched["cookie_needs_refresh"])
        self.assertEqual(self.fake_redis.kv[f"yemscan:session:{sid}"], before_raw)

    def test_absolute_expiration_caps_ttl_and_revokes_when_elapsed(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        soon_exp = (datetime.now(timezone.utc) + timedelta(seconds=240)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("absolute_expires_at", soon_exp))

        fetched = get_session(sid, touch=True)
        self.assertIsNotNone(fetched)
        self.assertTrue(fetched["cookie_needs_refresh"])
        self.assertLessEqual(fetched["ttl_seconds"], 240)
        self.assertEqual(fetched["cookie_max_age_seconds"], fetched["ttl_seconds"])

        # Expired absolute lifetime revokes session and returns None
        past_exp = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("absolute_expires_at", past_exp))
        self.assertIsNone(get_session(sid, touch=True))
        self.assertNotIn(f"yemscan:session:{sid}", self.fake_redis.kv)

    def test_clear_session_cookies_strips_existing_headers(self) -> None:
        sess = create_session(user_id=101, username="u", role="user", idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        resp = Response()
        set_session_cookies(resp, sess)
        initial_cookies = [v.decode("latin-1") for k, v in resp.raw_headers if k.lower() == b"set-cookie"]
        self.assertEqual(len(initial_cookies), 2)

        clear_session_cookies(resp)
        set_cookies = [v.decode("latin-1") for k, v in resp.raw_headers if k.lower() == b"set-cookie"]
        sess_headers = [h for h in set_cookies if h.startswith(f"{SESSION_COOKIE_NAME}=")]
        csrf_headers = [h for h in set_cookies if h.startswith(f"{CSRF_COOKIE_NAME}=")]
        self.assertEqual(len(sess_headers), 1)
        self.assertEqual(len(csrf_headers), 1)
        self.assertIn("max-age=0", sess_headers[0].lower())
        self.assertIn("max-age=0", csrf_headers[0].lower())

    # ------------------------------------------------------------------
    # Integration tests: ASGI middleware + FastAPI dependency
    # ------------------------------------------------------------------
    def test_middleware_throttles_then_refreshes_both_cookies(self) -> None:
        sess = create_session(user_id=self.user.id, username=self.user.username, role=self.user.role, idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        csrf = sess["csrf_token"]

        # 1. Immediate request within throttle window -> no Set-Cookie
        res1 = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res1.cookie_headers(SESSION_COOKIE_NAME), [])
        self.assertEqual(res1.cookie_headers(CSRF_COOKIE_NAME), [])

        # 2. After interval elapses -> emits refreshed session + csrf cookies
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_COOKIE_REFRESH_INTERVAL_SECONDS + 10)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("cookie_refreshed_at", old_ts))

        res2 = _asgi_request("GET", "/api/auth/me", cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(res2.status_code, 200)
        sess_hdrs = res2.cookie_headers(SESSION_COOKIE_NAME)
        csrf_hdrs = res2.cookie_headers(CSRF_COOKIE_NAME)
        self.assertEqual(len(sess_hdrs), 1)
        self.assertEqual(len(csrf_hdrs), 1)

        s_raw, c_raw = sess_hdrs[0], csrf_hdrs[0]
        self.assertTrue(s_raw.startswith(f"{SESSION_COOKIE_NAME}={sid}"))
        self.assertIn("httponly", s_raw.lower())
        self.assertIn("samesite=lax", s_raw.lower())
        self.assertTrue(c_raw.startswith(f"{CSRF_COOKIE_NAME}={csrf}"))
        self.assertNotIn("httponly", c_raw.lower())

        s_max_age = _ASGIResult.extract_max_age(s_raw)
        c_max_age = _ASGIResult.extract_max_age(c_raw)
        self.assertIsNotNone(s_max_age)
        self.assertEqual(s_max_age, c_max_age)
        self.assertGreater(s_max_age, 1700)

    def test_middleware_does_not_refresh_cookies_on_403_response(self) -> None:
        sess = create_session(user_id=self.user.id, username=self.user.username, role=self.user.role, idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_COOKIE_REFRESH_INTERVAL_SECONDS + 10)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("cookie_refreshed_at", old_ts))

        res = _asgi_request("GET", _TEST_FORBIDDEN_PATH, cookies={SESSION_COOKIE_NAME: sid})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.cookie_headers(SESSION_COOKIE_NAME), [])
        self.assertEqual(res.cookie_headers(CSRF_COOKIE_NAME), [])

    def test_logout_clears_cookies_without_emitting_refreshed_session(self) -> None:
        sess = create_session(user_id=self.user.id, username=self.user.username, role=self.user.role, idle_ttl_seconds=1800, absolute_ttl_seconds=7200)
        sid = sess["session_id"]
        csrf = sess["csrf_token"]
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=SESSION_COOKIE_REFRESH_INTERVAL_SECONDS + 10)).isoformat()
        self._mutate_redis_session(sid, lambda r: r.__setitem__("cookie_refreshed_at", old_ts))

        res = _asgi_request(
            "POST",
            "/api/auth/logout",
            cookies={SESSION_COOKIE_NAME: sid, CSRF_COOKIE_NAME: csrf},
            headers={CSRF_HEADER_NAME: csrf},
        )
        self.assertEqual(res.status_code, 200)
        sess_hdrs = res.cookie_headers(SESSION_COOKIE_NAME)
        csrf_hdrs = res.cookie_headers(CSRF_COOKIE_NAME)
        self.assertEqual(len(sess_hdrs), 1)
        self.assertEqual(len(csrf_hdrs), 1)
        self.assertIn("max-age=0", sess_hdrs[0].lower())
        self.assertIn("max-age=0", csrf_hdrs[0].lower())
        self.assertIsNone(get_session(sid, touch=False))


if __name__ == "__main__":
    unittest.main()
