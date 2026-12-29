"""
Phase 5 Unit & Isolation Tests for `core.standalone_tools.kiterunner_standalone`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.runner import ScanCancelledException
from core.standalone_tools.common import KITERUNNER_DOCKER_IMAGE
from core.standalone_tools.kiterunner_standalone import (
    _NoRedirectHandler,
    _check_origin_negative_canary_baseline,
    classify_api_endpoint,
    filter_spurious_api_endpoints,
    normalize_endpoint_url,
    normalize_kiterunner_input,
    parse_kiterunner_output,
    run_standalone_kiterunner,
)


class TestStandaloneKiterunner(unittest.TestCase):
    def test_01_normalize_input_and_endpoint_urls(self):
        inp = normalize_kiterunner_input("HTTPS://API.Example.COM:443/v1/test")
        self.assertEqual(inp, ("https://api.example.com", ("https", "api.example.com", 443)))

        inp_custom = normalize_kiterunner_input("http://example.com:8080/app")
        self.assertEqual(inp_custom, ("http://example.com:8080", ("http", "example.com", 8080)))
        self.assertIsNone(normalize_kiterunner_input("ftp://example.com"))

        ep = normalize_endpoint_url("https://api.example.com:443//api//v1/users?active=1")
        self.assertEqual(
            ep,
            (
                "https://api.example.com/api/v1/users?active=1",
                "/api/v1/users",
                ("https", "api.example.com", 443),
            ),
        )

    def test_02_parse_kiterunner_output_enforces_provenance_dedup_and_length_field(self):
        raw_lines = [
            json.dumps({
                "method": "get",
                "target": "https://api.example.com",
                "responses": [
                    {"uri": "https://api.example.com/api/v1/users", "sc": 200, "len": 1420},
                    {"uri": "https://api.example.com/api/v1/users", "sc": 200, "len": 1420},
                    {"uri": "https://evil.other.org/api/v1/users", "sc": 200, "len": 500},
                    {"uri": "https://api.example.com/bad-status", "sc": 999, "len": 100},
                ],
            }),
            "not-json-line",
        ]
        parsed = parse_kiterunner_output(raw_lines, {("https", "api.example.com", 443)})

        self.assertEqual(parsed["raw_event_count"], 2)
        self.assertEqual(parsed["parsed_event_count"], 1)
        self.assertEqual(parsed["invalid_event_count"], 1)
        self.assertEqual(parsed["valid_count"], 1)
        self.assertEqual(parsed["duplicate_count"], 1)
        self.assertEqual(parsed["invalid_response_count"], 2)

        ep = parsed["valid_endpoints"][0]
        self.assertEqual(ep["method"], "GET")
        self.assertEqual(ep["path"], "/api/v1/users")
        self.assertEqual(ep["status_code"], 200)
        self.assertEqual(ep["content_length"], 1420)
        self.assertEqual(ep["length"], 1420)

    def test_03_filter_spurious_endpoints_handles_root_spa_and_preserves_real_apis(self):
        # Root-only cPanel default case
        kept_root, reason_root, stats_root = filter_spurious_api_endpoints([
            {
                "url": "https://example.com/",
                "origin": "https://example.com",
                "method": "GET",
                "path": "/",
                "status_code": 200,
                "content_length": 512,
                "length": 512,
            }
        ])
        self.assertEqual(kept_root, [])
        self.assertEqual(stats_root["root_path_filtered"], 1)
        self.assertIn("cPanel", reason_root)

        # SPA exact wildcard cluster (9 identical 4096-byte 200s) + 1 distinct real API
        spa_candidates = [
            {
                "url": f"https://example.com/fake-route-{i}",
                "origin": "https://example.com",
                "method": "GET",
                "path": f"/fake-route-{i}",
                "status_code": 200,
                "content_length": 4096,
                "length": 4096,
            }
            for i in range(9)
        ]
        real_api = {
            "url": "https://example.com/api/v1/health",
            "origin": "https://example.com",
            "method": "GET",
            "path": "/api/v1/health",
            "status_code": 200,
            "content_length": 95,
            "length": 95,
        }
        kept_spa, _, stats_spa = filter_spurious_api_endpoints(spa_candidates + [real_api])
        self.assertEqual(len(kept_spa), 1)
        self.assertEqual(kept_spa[0]["path"], "/api/v1/health")
        self.assertEqual(stats_spa["wildcard_filtered"], 9)

        # Fuzzy Anti-Bot cluster with slightly jittering lengths preserves /graphql
        fuzzy_candidates = [
            {
                "url": f"https://example.com/random-path-{i}",
                "origin": "https://example.com",
                "method": "GET",
                "path": f"/random-path-{i}",
                "status_code": 403,
                "content_length": 2000 + (i * 5),
                "length": 2000 + (i * 5),
            }
            for i in range(9)
        ]
        fuzzy_candidates.append({
            "url": "https://example.com/graphql",
            "origin": "https://example.com",
            "method": "POST",
            "path": "/graphql",
            "status_code": 403,
            "content_length": 2010,
            "length": 2010,
        })
        kept_fuzzy, _, stats_fuzzy = filter_spurious_api_endpoints(fuzzy_candidates)
        self.assertEqual([e["path"] for e in kept_fuzzy], ["/graphql"])
        self.assertGreaterEqual(stats_fuzzy["fuzzy_wildcard_filtered"], 8)

    @patch("core.standalone_tools.kiterunner_standalone._check_origin_negative_canary_baseline")
    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool")
    def test_04_run_standalone_kiterunner_success_writes_artifacts_and_isolated_stage(
        self,
        mock_docker,
        mock_status,
        mock_canary,
    ):
        mock_canary.return_value = {"confirmed_spurious": False}

        sample_jsonl = "\n".join([
            json.dumps({
                "method": "GET",
                "target": "https://api.example.com",
                "responses": [
                    {"uri": "https://api.example.com/api/v1/status", "sc": 200, "len": 128},
                    {"uri": "https://api.example.com/swagger.json", "sc": 200, "len": 9500},
                ],
            }),
        ])

        def fake_docker(*, image, args, volume_dir, timeout, scan_id, retries=0):
            self.assertEqual(image, KITERUNNER_DOCKER_IMAGE)
            self.assertEqual(args[0], "scan")
            self.assertEqual(args[1], "/data/kiterunner_input.txt")
            with open(os.path.join(volume_dir, "kiterunner_input.txt"), "r", encoding="utf-8") as inf:
                self.assertEqual(inf.read().strip(), "https://api.example.com")
            return True, sample_jsonl

        mock_docker.side_effect = fake_docker

        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp,
                scan_id="standalone_kiterunner_test04",
            )

            self.assertEqual(res["tool"], "kiterunner")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["target_url"], "https://api.example.com")
            self.assertEqual(res["total_api_endpoints"], 2)
            self.assertEqual(res["raw_event_count"], 1)
            self.assertEqual({e["path"] for e in res["api_endpoints"]}, {"/api/v1/status", "/swagger.json"})
            self.assertTrue(all("length" in e for e in res["api_endpoints"]))

            with open(os.path.join(tmp, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["candidate_count"], 2)

            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "kiterunner")
                self.assertNotEqual(call.kwargs.get("stage"), "phase2_web_probing")

    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool", return_value=(False, "kr exit 1"))
    def test_05_run_standalone_kiterunner_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp,
                scan_id="standalone_kiterunner_fail05",
            )
            self.assertEqual(res["tool"], "kiterunner")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["total_api_endpoints"], 0)
            self.assertEqual(res["api_endpoints"], [])
            self.assertIn("kr exit 1", res["error"])

            with open(os.path.join(tmp, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "failed")

    def test_06_run_standalone_kiterunner_rejects_invalid_target_url(self):
        with self.assertRaises(ValueError):
            run_standalone_kiterunner(target_url="ftp://invalid.example.com")

    def test_07_kiterunner_module_imports_zero_sequential_or_stage_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.kiterunner_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.scope_classifier', "
            "'core.security_scan_planner', "
            "'core.waf_evasion', "
            "'core.origin_recon', "
            "'core.pipeline', "
            "'core.sequential_execution_planner', "
            "'core.execution_engine'"
            "]; "
            "loaded = [m for m in forbidden if m in sys.modules]; "
            "print(json.dumps(loaded))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "[]", f"Forbidden imports loaded: {proc.stdout}")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_08_api_kiterunner_blocks_ssrf_userinfo_whitespace_bad_ports_and_schemes(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987671, username="kr_sec_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            bad_urls = [
                "http://127.0.0.1",
                "http://192.168.1.1",
                "http://169.254.169.254/latest/meta-data/",
                "http://localhost:8000",
                "http://example.com@127.0.0.1",
                "https://user:pass@example.com",
                "ftp://example.com",
                "file:///etc/passwd",
                "-flag https://example.com",
                "https://example.com\nhttp://127.0.0.1",
                "https://example.com:99999",
                "https://foo..bar;id",
            ]
            for bad_u in bad_urls:
                resp = client.post("/api/tools/kiterunner", json={"target_url": bad_u})
                self.assertEqual(resp.status_code, 400, f"Expected 400 for target_url='{bad_u}'")
            mock_apply_async.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_09_api_kiterunner_accepts_valid_https_and_ipv6_urls(
        self,
        mock_apply_async,
        _mock_reachable,
        _mock_safe,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987672, username="kr_ok_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            mock_task = MagicMock()
            mock_task.id = "task_kr_ok_09"
            mock_apply_async.return_value = mock_task

            for ok_url in (
                "https://api.example.com/v1",
                "https://[2606:2800:220:1:248:1893:25c8:1946]:8443",
            ):
                resp = client.post("/api/tools/kiterunner", json={"target_url": ok_url})
                self.assertEqual(resp.status_code, 200, resp.text)
                self.assertEqual(resp.json()["status"], "scheduled")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_10_negative_canary_blocks_redirect_ssrf(self):
        import urllib.error
        import io

        # 1. _NoRedirectHandler must strictly refuse every redirect hop
        handler = _NoRedirectHandler()
        self.assertIsNone(
            handler.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/")
        )

        # 2. _check_origin_negative_canary_baseline builds custom opener with _NoRedirectHandler
        mock_opener = MagicMock()
        mock_opener.open.side_effect = urllib.error.HTTPError(
            url="https://example.com/__canary__",
            code=302,
            msg="Found",
            hdrs={"Location": "http://169.254.169.254/latest/meta-data/", "Content-Length": "420"},
            fp=io.BytesIO(b"Redirecting..."),
        )
        with patch("core.standalone_tools.kiterunner_standalone.is_safe_host_or_ip", return_value=(True, "")), \
             patch("urllib.request.build_opener", return_value=mock_opener) as mock_build:
            res = _check_origin_negative_canary_baseline(
                "https://example.com",
                {302},
                {302: (400, 440)},
            )
            self.assertTrue(mock_build.called)
            handlers = mock_build.call_args.args
            self.assertTrue(any(isinstance(h, _NoRedirectHandler) for h in handlers))
            self.assertTrue(res["confirmed_spurious"])
            self.assertEqual(res["status_code"], 302)

    def test_11_classify_api_endpoint_flags_swagger_actuator_auth_and_critical_routes(self):
        env_c = classify_api_endpoint("/.env", "GET", 200)
        self.assertEqual(env_c["risk_level"], "critical")

        act_env = classify_api_endpoint("/actuator/env", "GET", 200)
        self.assertEqual(act_env["risk_level"], "critical")
        self.assertTrue(act_env["is_actuator"])

        swag = classify_api_endpoint("/v3/api-docs", "GET", 200)
        self.assertEqual(swag["risk_level"], "high")
        self.assertTrue(swag["is_swagger_or_doc"])

        auth = classify_api_endpoint("/api/v1/auth/login", "POST", 401)
        self.assertTrue(auth["is_auth_endpoint"])
        self.assertEqual(auth["risk_level"], "medium")

        mut = classify_api_endpoint("/api/v1/orders/5", "DELETE", 200)
        self.assertEqual(mut["risk_level"], "high")

        health = classify_api_endpoint("/health", "GET", 200)
        self.assertEqual(health["risk_level"], "low")

    def test_12_filter_mass_redirect_triggers_at_5_to_7_and_covers_302_307(self):
        # 6 generic 302 redirects + 1 real 200 API (total = 7 < 8)
        redir_302 = [
            {
                "url": f"https://example.com/r{i}",
                "origin": "https://example.com",
                "method": "GET",
                "path": f"/r{i}",
                "status_code": 302,
                "content_length": 120,
                "length": 120,
            }
            for i in range(6)
        ]
        real_ep = {
            "url": "https://example.com/api/v1/status",
            "origin": "https://example.com",
            "method": "GET",
            "path": "/api/v1/status",
            "status_code": 200,
            "content_length": 88,
            "length": 88,
        }
        kept, _, stats = filter_spurious_api_endpoints(redir_302 + [real_ep])
        self.assertEqual([e["path"] for e in kept], ["/api/v1/status"])
        self.assertEqual(stats["redirect_filtered"], 6)

        # 5 generic 307 redirects -> all filtered cleanly
        redir_307 = [
            {
                "url": f"https://example.com/t{i}",
                "origin": "https://example.com",
                "method": "GET",
                "path": f"/t{i}",
                "status_code": 307,
                "content_length": 0,
                "length": 0,
            }
            for i in range(5)
        ]
        kept_307, reason_307, stats_307 = filter_spurious_api_endpoints(redir_307)
        self.assertEqual(kept_307, [])
        self.assertEqual(stats_307["redirect_filtered"], 5)
        self.assertTrue(bool(reason_307))

    @patch("core.standalone_tools.kiterunner_standalone._check_origin_negative_canary_baseline")
    @patch("core.standalone_tools.kiterunner_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool")
    def test_13_run_kiterunner_sorts_by_risk_and_returns_enriched_counts(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
        mock_canary,
    ):
        mock_canary.return_value = {"confirmed_spurious": False}
        sample_jsonl = "\n".join([
            json.dumps({
                "method": "GET",
                "target": "https://api.example.com",
                "responses": [
                    {"uri": "https://api.example.com/health", "sc": 200, "len": 12},
                    {"uri": "https://api.example.com/swagger.json", "sc": 200, "len": 8000},
                    {"uri": "https://api.example.com/actuator/heapdump", "sc": 200, "len": 40960},
                ],
            }),
            json.dumps({
                "method": "POST",
                "target": "https://api.example.com",
                "responses": [
                    {"uri": "https://api.example.com/api/v1/auth/login", "sc": 401, "len": 0},
                ],
            }),
        ])

        captured_retries = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id, retries=0):
            captured_retries.append(retries)
            return True, sample_jsonl

        mock_docker.side_effect = fake_docker
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp,
                scan_id="standalone_kr_sort13",
            )
            self.assertEqual(captured_retries, [0])
            self.assertEqual(res["total_api_endpoints"], 4)
            self.assertEqual(res["sensitive_endpoints_count"], 2)
            self.assertEqual(res["swagger_count"], 1)
            self.assertEqual(res["actuator_count"], 1)
            self.assertEqual(res["auth_count"], 1)
            self.assertEqual(res["protected_401_403_count"], 1)
            self.assertEqual(res["diagnosis_status"], "endpoints_found")
            self.assertEqual(res["wordlist"], "routes-small.kite")
            self.assertEqual(res["methods"], {"GET": 3, "POST": 1})

            paths_ordered = [ep["path"] for ep in res["api_endpoints"]]
            self.assertEqual(paths_ordered[0], "/actuator/heapdump")  # critical
            self.assertEqual(paths_ordered[1], "/swagger.json")       # high
            self.assertEqual(paths_ordered[2], "/api/v1/auth/login")  # medium
            self.assertEqual(paths_ordered[3], "/health")             # low

    @patch("core.standalone_tools.kiterunner_standalone.is_scan_cancelled")
    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool")
    def test_14_failure_sets_error_message_and_cancellation_returns_stopped(
        self,
        mock_docker,
        mock_status,
        mock_cancelled,
    ):
        # 1. Failure sets both error and error_message + failed status flags
        mock_cancelled.return_value = False
        mock_docker.return_value = (False, "kr container error")
        with tempfile.TemporaryDirectory() as tmp1:
            fail_res = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp1,
                scan_id="standalone_kr_fail14",
            )
            self.assertEqual(fail_res["status"], "failed")
            self.assertEqual(fail_res["error"], "kr container error")
            self.assertEqual(fail_res["error_message"], "kr container error")
            last_call = mock_status.call_args_list[-1]
            self.assertEqual(last_call.kwargs.get("status"), "failed")
            self.assertTrue(last_call.kwargs.get("has_error"))
            self.assertEqual(last_call.kwargs.get("error"), "kr container error")

        # 2. Pre-run cancellation returns clean 'stopped' (does NOT raise ScanCancelledException)
        mock_docker.reset_mock()
        mock_cancelled.return_value = True
        with tempfile.TemporaryDirectory() as tmp2:
            stop_pre = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp2,
                scan_id="standalone_kr_stop_pre14",
            )
            self.assertEqual(stop_pre["status"], "stopped")
            self.assertEqual(stop_pre["diagnosis_status"], "stopped")
            mock_docker.assert_not_called()

        # 3. Mid-run ScanCancelledException returns clean 'stopped'
        mock_cancelled.return_value = False
        mock_docker.side_effect = ScanCancelledException("cancelled mid run")
        with tempfile.TemporaryDirectory() as tmp3:
            stop_mid = run_standalone_kiterunner(
                target_url="https://api.example.com",
                session_dir=tmp3,
                scan_id="standalone_kr_stop_mid14",
            )
            self.assertEqual(stop_mid["status"], "stopped")
            self.assertEqual(stop_mid["diagnosis_status"], "stopped")

    def test_15_normalize_rejects_userinfo_and_newlines(self):
        self.assertIsNone(normalize_kiterunner_input("https://user:pass@example.com"))
        self.assertIsNone(normalize_kiterunner_input("https://example.com\nhttp://127.0.0.1"))
        self.assertIsNone(normalize_kiterunner_input("-flag"))
        self.assertIsNone(normalize_endpoint_url("https://example.com@127.0.0.1/api"))
        self.assertIsNone(normalize_endpoint_url("https://example.com/api\r\nX: 1"))

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_16_save_to_db_persists_api_flags_extra_stats_and_zero_route_audit(
        self,
        mock_create,
        mock_save_assets,
        mock_complete,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987673, username="kr_db_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            client = TestClient(app)

            # 1. Enriched API endpoints persistence with Swagger & Actuator flags + 0B length
            resp = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "kiterunner",
                    "target": "https://api.example.com",
                    "results": {
                        "target_url": "https://api.example.com",
                        "raw_event_count": 25,
                        "total_api_endpoints": 2,
                        "sensitive_endpoints_count": 2,
                        "swagger_count": 1,
                        "actuator_count": 1,
                        "methods": {"GET": 2},
                        "wordlist": "routes-small.kite",
                        "api_endpoints": [
                            {
                                "url": "https://api.example.com/swagger.json",
                                "path": "/swagger.json",
                                "method": "GET",
                                "status_code": 200,
                                "content_length": 4200,
                                "is_swagger_or_doc": True,
                                "is_auth_endpoint": False,
                                "is_actuator": False,
                            },
                            {
                                "url": "https://api.example.com/actuator/metrics",
                                "path": "/actuator/metrics",
                                "method": "GET",
                                "status_code": 401,
                                "content_length": 0,
                                "is_swagger_or_doc": False,
                                "is_auth_endpoint": False,
                                "is_actuator": True,
                            },
                        ],
                    },
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(mock_create.call_args.args[1], "api.example.com")
            saved_apis = mock_save_assets.call_args.args[3]
            self.assertEqual(len(saved_apis), 2)
            self.assertTrue(saved_apis[0]["is_swagger_or_doc"])
            self.assertTrue(saved_apis[1]["is_actuator"])
            self.assertEqual(saved_apis[1]["content_length"], 0)

            stats = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(stats["total_assets"], 2)
            self.assertEqual(stats["swagger_count"], 1)
            self.assertEqual(stats["actuator_count"], 1)

            # 2. Zero endpoints persists 1 kiterunner_audit asset
            mock_save_assets.reset_mock()
            resp_zero = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "kiterunner",
                    "target": "https://spa.example.com",
                    "results": {
                        "target_url": "https://spa.example.com",
                        "raw_event_count": 120,
                        "total_api_endpoints": 0,
                        "api_endpoints": [],
                        "diagnostic_reason": "SPA Fallback filtered",
                        "filter_stats": {"wildcard_filtered": 120},
                    },
                },
            )
            self.assertEqual(resp_zero.status_code, 200, resp_zero.text)
            audit_assets = mock_save_assets.call_args.args[2]
            self.assertEqual(len(audit_assets), 1)
            self.assertEqual(audit_assets[0]["hosting_type"], "kiterunner_audit")
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    def test_17_filter_distinguishes_rate_limit_429_and_waf_403_from_spa_200(self):
        # 1. HTTP 429 uniform + jittering-length responses (e.g. 173B + 174B + 169B) -> rate_limited (NOT SPA)
        rl_eps = [
            {
                "url": f"https://httpbin.org/v2/r{i}",
                "origin": "https://httpbin.org",
                "method": "GET",
                "path": f"/v2/r{i}",
                "status_code": 429,
                "content_length": 173,
                "length": 173,
            }
            for i in range(10)
        ] + [
            {
                "url": "https://httpbin.org/post",
                "origin": "https://httpbin.org",
                "method": "POST",
                "path": "/post",
                "status_code": 429,
                "content_length": 174,
                "length": 174,
            },
            {
                "url": "https://httpbin.org/stream/42",
                "origin": "https://httpbin.org",
                "method": "DELETE",
                "path": "/stream/42",
                "status_code": 429,
                "content_length": 169,
                "length": 169,
            },
        ]
        kept_rl, reason_rl, stats_rl = filter_spurious_api_endpoints(rl_eps)
        self.assertEqual(kept_rl, [])
        self.assertEqual(stats_rl["diagnosis_category"], "rate_limited")
        self.assertEqual(stats_rl["rate_limit_filtered"], 12)
        self.assertEqual(stats_rl["wildcard_filtered"], 12)
        self.assertIn("429", reason_rl)
        self.assertNotIn("Single Page Application", reason_rl)

        # 2. HTTP 403 uniform responses -> waf_blocked (NOT SPA)
        waf_eps = [
            {
                "url": f"https://petstore.example.com/v2/r{i}",
                "origin": "https://petstore.example.com",
                "method": "GET",
                "path": f"/v2/r{i}",
                "status_code": 403,
                "content_length": 520,
                "length": 520,
            }
            for i in range(10)
        ]
        kept_waf, reason_waf, stats_waf = filter_spurious_api_endpoints(waf_eps)
        self.assertEqual(kept_waf, [])
        self.assertEqual(stats_waf["diagnosis_category"], "waf_blocked")
        self.assertEqual(stats_waf["waf_block_filtered"], 10)
        self.assertIn("WAF", reason_waf)
        self.assertNotIn("Single Page Application", reason_waf)

        # 3. HTTP 200 uniform responses -> genuine spa_fallback
        spa_eps = [
            {
                "url": f"https://spa.example.com/r{i}",
                "origin": "https://spa.example.com",
                "method": "GET",
                "path": f"/r{i}",
                "status_code": 200,
                "content_length": 2052,
                "length": 2052,
            }
            for i in range(10)
        ]
        kept_spa, reason_spa, stats_spa = filter_spurious_api_endpoints(spa_eps)
        self.assertEqual(kept_spa, [])
        self.assertEqual(stats_spa["diagnosis_category"], "spa_fallback")
        self.assertEqual(stats_spa["waf_block_filtered"], 0)
        self.assertEqual(stats_spa["rate_limit_filtered"], 0)
        self.assertIn("Single Page Application", reason_spa)

    @patch("core.standalone_tools.kiterunner_standalone._check_origin_negative_canary_baseline")
    @patch("core.standalone_tools.kiterunner_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool")
    def test_18_canary_length_band_preserves_real_small_api_on_spa_origin(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
        mock_canary,
    ):
        # 4 fake SPA 200 responses (2052B) + 1 genuine tiny API (/api/v1/health = 25B)
        # Note: /api/v1/health (< 300B) is excluded from canary cluster input, so canary
        # triggers on the 4 SPA routes; length-band filtering must drop the 4 SPA routes
        # while strictly preserving /api/v1/health (25B)!
        sample_jsonl = "\n".join([
            json.dumps({
                "method": "GET",
                "target": "https://spa.example.com",
                "responses": [
                    {"uri": "https://spa.example.com/fake-a", "sc": 200, "len": 2052},
                    {"uri": "https://spa.example.com/fake-b", "sc": 200, "len": 2052},
                    {"uri": "https://spa.example.com/fake-c", "sc": 200, "len": 2052},
                    {"uri": "https://spa.example.com/fake-d", "sc": 200, "len": 2052},
                    {"uri": "https://spa.example.com/api/v1/health", "sc": 200, "len": 25},
                ],
            }),
        ])
        mock_docker.return_value = (True, sample_jsonl)
        mock_canary.return_value = {
            "confirmed_spurious": True,
            "is_challenge": False,
            "is_wildcard": True,
            "status_code": 200,
            "body_length": 2052,
            "matched_status_codes": {200},
        }
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_kiterunner(
                target_url="https://spa.example.com",
                session_dir=tmp,
                scan_id="standalone_kr_canary18",
            )
            self.assertEqual([e["path"] for e in res["api_endpoints"]], ["/api/v1/health"])
            self.assertEqual(res["filter_stats"]["canary_filtered"], 4)
            self.assertEqual(res["total_api_endpoints"], 1)

    def test_19_classify_api_endpoint_segment_aware_me_prevents_metrics_media_false_positives(self):
        # Genuine /me segments -> Auth
        for auth_path in ("/me", "/users/me", "/api/v1/me/profile"):
            res = classify_api_endpoint(auth_path, "GET", 200)
            self.assertTrue(res["is_auth_endpoint"], f"Expected is_auth_endpoint=True for {auth_path}")

        # Non-auth paths merely starting with 'me...' -> must NOT be falsely tagged Auth
        for non_auth in ("/metrics", "/media/logo.png", "/messages", "/menu", "/members", "/metadata"):
            res = classify_api_endpoint(non_auth, "GET", 200)
            self.assertFalse(res["is_auth_endpoint"], f"False positive is_auth_endpoint on {non_auth}")

        # /metrics must still be tagged Actuator/Ops
        self.assertTrue(classify_api_endpoint("/metrics", "GET", 200)["is_actuator"])

    @patch("core.standalone_tools.kiterunner_standalone._resolve_host_dns_bounded", return_value=(False, []))
    @patch("core.standalone_tools.kiterunner_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.kiterunner_standalone.update_standalone_status")
    @patch("core.standalone_tools.kiterunner_standalone.run_docker_tool")
    def test_20_run_kiterunner_enforces_direct_ssrf_guard_dns_unresolved_and_flags(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
        _mock_dns,
    ):
        # 1. Direct SSRF call must raise ValueError before touching Docker
        with self.assertRaises(ValueError):
            run_standalone_kiterunner(target_url="http://127.0.0.1")
        with self.assertRaises(ValueError):
            run_standalone_kiterunner(target_url="http://169.254.169.254/latest/meta-data/")
        mock_docker.assert_not_called()

        # 2. Empty output + unresolved DNS -> dns_unresolved diagnosis + tuned flags
        captured_args = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id, retries=0):
            captured_args.extend(args)
            return True, ""

        mock_docker.side_effect = fake_docker
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_kiterunner(
                target_url="https://nxdomain-nonexistent.example.com",
                session_dir=tmp,
                scan_id="standalone_kr_dns20",
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["filter_diagnosis_category"], "dns_unresolved")
            self.assertFalse(res["dns_resolved"])
            self.assertIn("DNS", res["diagnostic_reason"])
            self.assertEqual(res["duplicate_count"], 0)
            self.assertIn("--progress=false", captured_args)
            x_idx = captured_args.index("-x")
            self.assertEqual(captured_args[x_idx + 1], "5")

    def test_21_validator_and_normalizer_block_backslash_and_control_chars(self):
        from core.target_validator import TargetValidationError, validate_standalone_target

        self.assertIsNone(normalize_kiterunner_input("https://example.com\\path"))
        self.assertIsNone(normalize_kiterunner_input("https://example.com/\x07"))
        self.assertIsNone(normalize_endpoint_url("https://example.com\\api"))
        self.assertIsNone(normalize_endpoint_url("https://example.com/\x1f"))

        for bad in ("https://example.com\\evil", "https://example.com/\x00", "https://example.com/\x07"):
            with self.assertRaises(TargetValidationError):
                validate_standalone_target("kiterunner", bad)

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_22_save_to_db_aggregates_multi_method_urls_guards_bools_and_caps_500(
        self,
        _mock_create,
        mock_save_assets,
        mock_complete,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987674, username="kr_agg_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            client = TestClient(app)

            # 1. Two methods on same URL merge cleanly + bool status_code guarded
            resp = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "kiterunner",
                    "target": "https://api.example.com",
                    "results": {
                        "target_url": "https://api.example.com",
                        "raw_event_count": 12,
                        "duplicate_count": 3,
                        "total_api_endpoints": 2,
                        "filter_diagnosis_category": "endpoints_found",
                        "filter_stats": {"waf_block_filtered": 0, "rate_limit_filtered": 0},
                        "api_endpoints": [
                            {
                                "url": "https://api.example.com/api/v1/users",
                                "path": "/api/v1/users",
                                "method": "GET",
                                "status_code": 200,
                                "content_length": 512,
                                "is_auth_endpoint": True,
                            },
                            {
                                "url": "https://api.example.com/api/v1/users",
                                "path": "/api/v1/users",
                                "method": "DELETE",
                                "status_code": True,
                                "content_length": False,
                                "is_actuator": True,
                            },
                        ],
                    },
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            saved_apis = mock_save_assets.call_args.args[3]
            self.assertEqual(len(saved_apis), 1)
            self.assertIn("GET, DELETE", saved_apis[0]["content_type"])
            self.assertEqual(saved_apis[0]["status_code"], 200)
            self.assertEqual(saved_apis[0]["content_length"], 512)
            self.assertTrue(saved_apis[0]["is_auth_endpoint"])
            self.assertTrue(saved_apis[0]["is_actuator"])
            stats = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(stats["unique_saved_urls"], 1)
            self.assertEqual(stats["total_api_endpoints"], 2)
            self.assertEqual(stats["duplicate_count"], 3)
            self.assertFalse(stats["assets_capped"])

            # 2. > 500 unique URLs are safely capped to 500
            mock_save_assets.reset_mock()
            many_eps = [
                {
                    "url": f"https://api.example.com/v1/r{i}",
                    "path": f"/v1/r{i}",
                    "method": "GET",
                    "status_code": 200,
                    "content_length": 64,
                }
                for i in range(550)
            ]
            resp_cap = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "kiterunner",
                    "target": "https://api.example.com",
                    "results": {"target_url": "https://api.example.com", "api_endpoints": many_eps},
                },
            )
            self.assertEqual(resp_cap.status_code, 200, resp_cap.text)
            capped_apis = mock_save_assets.call_args.args[3]
            self.assertEqual(len(capped_apis), 500)
            self.assertTrue(mock_complete.call_args.kwargs["stats_summary"]["assets_capped"])
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)


if __name__ == "__main__":
    unittest.main()
