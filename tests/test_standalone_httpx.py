"""
Phase 4 Unit & Isolation Tests for `core.standalone_tools.httpx_standalone`.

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
from core.standalone_tools.common import HTTPX_DOCKER_IMAGE
from core.standalone_tools.httpx_standalone import (
    analyze_security_headers,
    normalize_httpx_targets,
    normalize_web_url,
    parse_httpx_output,
    run_standalone_httpx,
    summarize_tls_info,
)


class TestStandaloneHttpx(unittest.TestCase):
    def test_01_normalize_web_url_strips_default_ports_and_preserves_paths(self):
        self.assertEqual(normalize_web_url("HTTPS://Example.COM:443/"), "https://example.com")
        self.assertEqual(normalize_web_url("http://example.com:80/login/"), "http://example.com/login")
        self.assertEqual(
            normalize_web_url("https://api.example.com:8443/v1?x=1"),
            "https://api.example.com:8443/v1?x=1",
        )
        self.assertIsNone(normalize_web_url("ftp://example.com"))
        self.assertIsNone(normalize_web_url("not-a-url"))

    def test_02_normalize_httpx_targets_handles_urls_hostports_and_bare_hosts(self):
        probes, endpoints, hosts, primary = normalize_httpx_targets([
            "https://example.com",
            "http://example.com/admin",
            "api.example.com:8443",
            "blog.example.com",
            "example.com:80",
            "example.com:443",
        ])

        self.assertEqual(primary, "example.com")
        self.assertIn("https://example.com", probes)
        self.assertIn("http://example.com/admin", probes)
        self.assertIn("https://api.example.com:8443", probes)
        self.assertIn("http://api.example.com:8443", probes)
        self.assertIn("https://blog.example.com", probes)
        self.assertIn("http://blog.example.com", probes)
        self.assertIn("http://example.com", probes)

        self.assertIn(("example.com", 443), endpoints)
        self.assertIn(("example.com", 80), endpoints)
        self.assertIn(("api.example.com", 8443), endpoints)
        self.assertEqual(hosts, {"example.com", "api.example.com", "blog.example.com"})

    def test_03_parse_httpx_output_filters_protocol_mismatch_and_out_of_scope(self):
        raw_lines = [
            json.dumps({
                "url": "https://example.com:443/",
                "input": "https://example.com",
                "status_code": 200,
                "title": "Example Home",
                "webserver": "nginx",
                "tech": ["Nginx", "Cloudflare"],
                "content_length": 1256,
                "cdn": True,
                "cdn_name": "cloudflare",
            }),
            json.dumps({
                "url": "https://example.com",
                "input": "https://example.com",
                "status_code": 200,
                "title": "Duplicate",
            }),
            json.dumps({
                "url": "http://example.com:8443",
                "input": "http://example.com:8443",
                "status_code": 400,
                "title": "400 The plain HTTP request was sent to HTTPS port",
            }),
            json.dumps({
                "url": "https://unrequested-evil.org",
                "input": "https://unrequested-evil.org",
                "status_code": 200,
                "title": "Out of scope",
            }),
            "malformed-non-json",
        ]

        parsed = parse_httpx_output(
            raw_lines=raw_lines,
            allowed_endpoints={("example.com", 443), ("example.com", 8443)},
            allowed_hosts={"example.com"},
            primary_domain="example.com",
        )

        self.assertEqual(parsed["valid_count"], 1)
        self.assertEqual(parsed["duplicate_count"], 1)
        self.assertEqual(parsed["protocol_mismatch_count"], 1)
        self.assertEqual(parsed["invalid_count"], 2)
        self.assertEqual(parsed["active_urls"], ["https://example.com"])
        self.assertEqual(parsed["web_targets"][0]["title"], "Example Home")
        self.assertEqual(parsed["web_targets"][0]["tech"], ["Nginx", "Cloudflare"])
        self.assertEqual(parsed["web_targets"][0]["webserver"], "nginx")

    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool")
    def test_04_run_standalone_httpx_probes_direct_urls_without_fake_ports_txt(
        self,
        mock_docker,
        mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_docker(*, image, args, volume_dir, timeout, scan_id):
                self.assertEqual(image, HTTPX_DOCKER_IMAGE)
                self.assertIn("-l", args)
                self.assertIn("/data/httpx_targets.txt", args)
                # Verify fake ports.txt was NEVER created!
                self.assertFalse(os.path.exists(os.path.join(volume_dir, "ports.txt")))
                targets_path = os.path.join(volume_dir, "httpx_targets.txt")
                self.assertTrue(os.path.exists(targets_path))
                with open(targets_path, "r", encoding="utf-8") as tf:
                    written = [l.strip() for l in tf if l.strip()]
                self.assertEqual(written, ["https://example.com", "http://example.com/login"])

                raw_path = os.path.join(volume_dir, "httpx_raw.jsonl")
                with open(raw_path, "w", encoding="utf-8") as rf:
                    rf.write(json.dumps({
                        "url": "https://example.com",
                        "input": "https://example.com",
                        "status_code": 200,
                        "title": "Main Site",
                        "webserver": "nginx",
                        "tech": ["Nginx"],
                    }) + "\n")
                    rf.write(json.dumps({
                        "url": "http://example.com/login",
                        "input": "http://example.com/login",
                        "status_code": 302,
                        "title": "Login",
                        "location": "https://example.com/login",
                    }) + "\n")
                return True, ""

            mock_docker.side_effect = fake_docker

            res = run_standalone_httpx(
                targets=["https://example.com", "http://example.com/login"],
                session_dir=tmp,
                scan_id="standalone_httpx_test04",
            )

            self.assertEqual(res["tool"], "httpx")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["total_active_urls"], 2)
            self.assertEqual(len(res["web_targets"]), 2)
            self.assertIn("https://example.com", res["active_urls"])
            self.assertIn("http://example.com/login", res["active_urls"])

            with open(os.path.join(tmp, "httpx_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["live_service_count"], 2)

            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "httpx")
                self.assertNotEqual(call.kwargs.get("stage"), "phase2_web_probing")

    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool", return_value=(False, "httpx docker error"))
    def test_05_run_standalone_httpx_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_httpx(
                targets=["https://example.com"],
                session_dir=tmp,
                scan_id="standalone_httpx_fail05",
            )

            self.assertEqual(res["tool"], "httpx")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["total_active_urls"], 0)
            self.assertEqual(res["active_urls"], [])
            self.assertEqual(res["web_targets"], [])
            self.assertIn("httpx docker error", res["error"])

    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool")
    def test_06_run_standalone_httpx_handles_empty_target_list_safely(
        self,
        mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_httpx(
                targets=["", "   "],
                session_dir=tmp,
                scan_id="standalone_httpx_empty06",
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["total_active_urls"], 0)
            mock_docker.assert_not_called()

    def test_07_httpx_module_imports_zero_sequential_or_stage_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.httpx_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.origin_recon', "
            "'core.waf_evasion', "
            "'core.scope_classifier', "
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
    def test_08_api_httpx_blocks_ssrf_userinfo_protocols_injection_and_dos(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987661, username="httpx_sec_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            bad_targets = [
                "127.0.0.1",
                "192.168.1.1",
                "169.254.169.254",
                "localhost",
                "http://example.com@127.0.0.1",      # SSRF userinfo bypass attempt
                "https://user:pass@example.com",
                "file:///etc/passwd",
                "ftp://example.com",
                "gopher://example.com",
                "-config /etc/passwd",
                "example.com\n127.0.0.1",
                "example.com:99999",
                "foo..bar;id",
            ]
            for bad_t in bad_targets:
                resp = client.post("/api/tools/httpx", json={"targets": [bad_t]})
                self.assertEqual(resp.status_code, 400, f"Expected 400 for target='{bad_t}'")

            # DoS guard: > 100 unique targets must return HTTP 400
            flood = [f"sub{i}.example.com" for i in range(105)]
            with patch("core.target_validator.is_safe_host_or_ip", return_value=(True, "")):
                flood_resp = client.post("/api/tools/httpx", json={"targets": flood})
                self.assertEqual(flood_resp.status_code, 400)

            mock_apply_async.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_09_api_httpx_accepts_ipv6_urls_and_deduplicates_targets(
        self,
        mock_apply_async,
        _mock_reachable,
        _mock_safe,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987662, username="httpx_v6_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            mock_task = MagicMock()
            mock_task.id = "task_httpx_v6_09"
            mock_apply_async.return_value = mock_task

            resp = client.post(
                "/api/tools/httpx",
                json={
                    "targets": [
                        "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/api",
                        "https://example.com",
                        "https://example.com",
                    ]
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            dispatched = mock_apply_async.call_args.kwargs["args"][2]
            self.assertEqual(len(dispatched), 2)
            self.assertEqual(dispatched[0], "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/api")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_10_normalize_httpx_targets_handles_ipv6_with_path_and_caps_volume(self):
        probes, endpoints, hosts, _ = normalize_httpx_targets([
            "2606:2800:220:1::/admin?x=1",
            "http://example.com@127.0.0.1",
            "-flag-injection",
            "bad host with space",
        ])
        self.assertIn("https://[2606:2800:220:1::]/admin?x=1", probes)
        self.assertIn("http://[2606:2800:220:1::]/admin?x=1", probes)
        self.assertEqual(hosts, {"2606:2800:220:1::"})
        self.assertIn(("2606:2800:220:1::", 443), endpoints)

        # Defense-in-depth cap
        many = [f"https://s{i}.example.com" for i in range(15)]
        capped_probes, _, _, _ = normalize_httpx_targets(many, max_targets=5)
        self.assertEqual(len(capped_probes), 5)

    def test_11_security_headers_and_tls_summary_evaluation(self):
        # Underscored keys (ProjectDiscovery httpx -irh JSON style)
        full_headers = {
            "strict_transport_security": "max-age=31536000; includeSubDomains",
            "content_security_policy": "default-src 'self'",
            "x_frame_options": "DENY",
            "x_content_type_options": "nosniff",
            "referrer_policy": "strict-origin-when-cross-origin",
            "permissions_policy": "geolocation=()",
            "x_powered_by": "Express",
        }
        res_a = analyze_security_headers(full_headers, scheme="https")
        self.assertTrue(res_a["evaluated"])
        self.assertEqual(res_a["grade"], "A")
        self.assertEqual(res_a["score"], 100)
        self.assertEqual(res_a["missing_count"], 0)
        self.assertEqual(res_a["powered_by"], "Express")

        # HTTP (non-HTTPS) should not penalize missing HSTS (5 applicable headers)
        res_http = analyze_security_headers({"x-frame-options": "SAMEORIGIN"}, scheme="http")
        self.assertTrue(res_http["evaluated"])
        self.assertNotIn("HSTS", res_http["missing"])
        self.assertEqual(res_http["missing_count"], 4)
        self.assertEqual(res_http["grade"], "F")

        # TLS summary warnings
        tls_sum = summarize_tls_info({
            "tls_version": "tls10",
            "subject_cn": "old.example.com",
            "issuer_org": ["Self Inc"],
            "expired": True,
            "self_signed": True,
            "mismatched": False,
        })
        self.assertTrue(tls_sum["has_warning"])
        self.assertEqual(len(tls_sum["warnings"]), 3)

    def test_12_parse_httpx_extracts_ip_headers_tls_redirects_and_filters_apache_400(self):
        raw_lines = [
            json.dumps({
                "url": "http://example.com",
                "input": "http://example.com",
                "host": "93.184.216.34",
                "a": ["93.184.216.34"],
                "status_code": 200,
                "chain_status_codes": [308, 200],
                "final_url": "https://example.com/",
                "title": "<script>alert(1)</script>",
                "webserver": "Vercel",
                "tech": [],
                "cdn": True,
                "cdn_name": "vercel",
                "header": {"x_content_type_options": "nosniff"},
                "tls": {"tls_version": "tls13", "issuer_org": ["Let's Encrypt"]},
            }),
            json.dumps({
                "url": "http://example.com:8443",
                "input": "http://example.com:8443",
                "host": "93.184.216.34",
                "status_code": 400,
                "title": "400 Bad Request - speaking plain HTTP to an SSL-enabled server port",
            }),
        ]
        parsed = parse_httpx_output(
            raw_lines=raw_lines,
            allowed_endpoints={("example.com", 80), ("example.com", 8443)},
            allowed_hosts={"example.com"},
            primary_domain="example.com",
            allow_private_ips=False,
        )
        self.assertEqual(parsed["valid_count"], 1)
        self.assertEqual(parsed["protocol_mismatch_count"], 1)
        self.assertEqual(parsed["cdn_detected_count"], 1)
        self.assertEqual(parsed["missing_security_headers_count"], 1)

        wt = parsed["web_targets"][0]
        self.assertEqual(wt["host_ip"], "93.184.216.34")
        self.assertTrue(wt["has_redirect"])
        self.assertEqual(wt["redirect_url"], "https://example.com")
        self.assertEqual(wt["chain_status_codes"], [308, 200])
        self.assertEqual(wt["tls_summary"]["tls_version"], "tls13")
        self.assertFalse(wt["tls_summary"]["has_warning"])
        self.assertTrue(wt["security_headers"]["evaluated"])

    @patch("core.standalone_tools.httpx_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool")
    def test_13_dns_rebinding_guard_and_hardened_docker_flags(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        captured_args = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            captured_args.append(list(args))
            return True, (
                '{"url":"https://rebind.example.com","input":"https://rebind.example.com","host":"127.0.0.1","status_code":200}\n'
                '{"url":"http://rebind.example.com","input":"http://rebind.example.com","a":["169.254.169.254"],"status_code":200}\n'
            )

        mock_docker.side_effect = fake_docker
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_httpx(
                targets=["rebind.example.com"],
                session_dir=tmp,
                scan_id="standalone_httpx_rebind13",
            )
            self.assertEqual(res["total_active_urls"], 0)
            self.assertEqual(res["filtered_unsafe_ips"], 2)
            self.assertEqual(res["diagnosis_status"], "blocked_private_ip")

            args = captured_args[0]
            self.assertIn("-ip", args)
            self.assertIn("-irh", args)
            self.assertIn("-nfs", args)
            self.assertIn("-rl", args)
            self.assertEqual(args[args.index("-rl") + 1], "50")
            self.assertIn("-e", args)
            self.assertEqual(args[args.index("-e") + 1], "private-ips")

        # Authorized local mode allows private IP cleanly
        local_parsed = parse_httpx_output(
            ['{"url":"http://juice-shop:3000","input":"http://juice-shop:3000","host":"172.18.0.5","status_code":200}'],
            allowed_endpoints={("juice-shop", 3000)},
            allowed_hosts={"juice-shop"},
            allow_private_ips=True,
        )
        self.assertEqual(local_parsed["valid_count"], 1)
        self.assertEqual(local_parsed["filtered_unsafe_ips"], 0)

    @patch("core.standalone_tools.httpx_standalone.is_scan_cancelled")
    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool")
    def test_14_failure_sets_error_message_and_cancellation_stops_cleanly(
        self,
        mock_docker,
        mock_status,
        mock_cancelled,
    ):
        # 1. Failure propagates error_message & failed status flags
        mock_cancelled.return_value = False
        mock_docker.return_value = (False, "httpx container failed")
        with tempfile.TemporaryDirectory() as tmp1:
            fail_res = run_standalone_httpx(
                targets=["https://example.com"],
                session_dir=tmp1,
                scan_id="standalone_httpx_fail14",
            )
            self.assertEqual(fail_res["status"], "failed")
            self.assertEqual(fail_res["error"], "httpx container failed")
            self.assertEqual(fail_res["error_message"], "httpx container failed")
            last_call = mock_status.call_args_list[-1]
            self.assertEqual(last_call.kwargs.get("status"), "failed")
            self.assertTrue(last_call.kwargs.get("has_error"))
            self.assertEqual(last_call.kwargs.get("error"), "httpx container failed")

        # 2. Pre-run cancellation aborts without invoking Docker
        mock_docker.reset_mock()
        mock_cancelled.return_value = True
        with tempfile.TemporaryDirectory() as tmp2:
            stop_pre = run_standalone_httpx(
                targets=["https://example.com"],
                session_dir=tmp2,
                scan_id="standalone_httpx_stop_pre14",
            )
            self.assertEqual(stop_pre["status"], "stopped")
            self.assertEqual(stop_pre["diagnosis_status"], "stopped")
            mock_docker.assert_not_called()

        # 3. Mid-run ScanCancelledException aborts cleanly
        mock_cancelled.return_value = False
        mock_docker.side_effect = ScanCancelledException("cancelled")
        with tempfile.TemporaryDirectory() as tmp3:
            stop_mid = run_standalone_httpx(
                targets=["https://example.com"],
                session_dir=tmp3,
                scan_id="standalone_httpx_stop_mid14",
            )
            self.assertEqual(stop_mid["status"], "stopped")
            self.assertEqual(stop_mid["diagnosis_status"], "stopped")

    @patch("core.standalone_tools.httpx_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool", return_value=(True, ""))
    def test_15_zero_live_services_returns_audit_diagnosis_and_summary(
        self,
        _mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_httpx(
                targets=["offline.example.com"],
                session_dir=tmp,
                scan_id="standalone_httpx_zero15",
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["input_targets_count"], 2)  # https + http
            self.assertEqual(res["total_active_urls"], 0)
            self.assertEqual(res["diagnosis_status"], "no_live_services")
            self.assertIn("0 خدمات", res["summary"])

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_16_save_to_db_handles_multi_target_list_and_zero_service_audit(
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

        owner = _User(id=987663, username="httpx_db_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            client = TestClient(app)

            # 1. Multi-target comma-separated string -> clean single primary domain (no commas!)
            resp = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "httpx",
                    "target": "http://alixye.com, https://alixye.com, https://blog.alixye.com",
                    "results": {
                        "input_targets_count": 3,
                        "total_active_urls": 1,
                        "unique_host_count": 1,
                        "scheme_counts": {"https": 1, "http": 0},
                        "status_code_counts": {"200": 1},
                        "cdn_detected_count": 1,
                        "missing_security_headers_count": 1,
                        "diagnosis_status": "live_services_found",
                        "web_targets": [
                            {
                                "url": "https://alixye.com",
                                "host_ip": "216.198.79.1",
                                "port": 443,
                                "status_code": 200,
                                "title": "Alixye",
                                "webserver": "Vercel",
                                "tech": ["Next.js"],
                                "cdn": True,
                                "cdn_name": "vercel",
                                "has_redirect": False,
                                "security_headers": {"evaluated": True, "grade": "B", "score": 67, "missing_count": 2},
                                "tls_summary": {"tls_version": "tls13"},
                            }
                        ],
                    },
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(mock_create.call_args.args[1], "alixye.com")
            saved_items = mock_save_assets.call_args.args[2]
            self.assertEqual(len(saved_items), 1)
            self.assertEqual(saved_items[0]["port"], "443")
            self.assertIn("SecHeaders:B(67%)", saved_items[0]["scope_badge"])
            self.assertIn("IP:216.198.79.1", saved_items[0]["scope_badge"])

            stats = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(stats["total_assets"], 1)
            self.assertEqual(stats["cdn_detected_count"], 1)
            self.assertEqual(stats["missing_security_headers_count"], 1)

            # 2. Zero live services persists 1 httpx_audit asset
            mock_save_assets.reset_mock()
            resp_zero = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "httpx",
                    "target": "offline.example.com",
                    "results": {
                        "input_targets_count": 2,
                        "total_active_urls": 0,
                        "web_targets": [],
                        "active_urls": [],
                        "diagnosis_status": "no_live_services",
                        "summary": "اكتمل الفحص دون خدمات نشطة",
                    },
                },
            )
            self.assertEqual(resp_zero.status_code, 200, resp_zero.text)
            audit_items = mock_save_assets.call_args.args[2]
            self.assertEqual(len(audit_items), 1)
            self.assertEqual(audit_items[0]["hosting_type"], "httpx_audit")
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_17_api_httpx_deduplicates_case_and_trailing_slash(
        self,
        mock_apply_async,
        _mock_reachable,
        _mock_safe,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987664, username="httpx_dedup_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            mock_task = MagicMock()
            mock_task.id = "task_httpx_dedup_17"
            mock_apply_async.return_value = mock_task

            resp = client.post(
                "/api/tools/httpx",
                json={
                    "targets": [
                        "https://Example.COM/",
                        "https://example.com",
                        "HTTPS://EXAMPLE.COM///",
                    ]
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            dispatched = mock_apply_async.call_args.kwargs["args"][2]
            self.assertEqual(len(dispatched), 1)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_18_tls_compaction_redirect_effective_scheme_and_location_sanitization(self):
        huge_sans = [f"san{i}.cdn.example.com" for i in range(200)]
        raw_lines = [
            json.dumps({
                "url": "http://alixye.com",
                "input": "http://alixye.com",
                "host": "216.198.79.1",
                "status_code": 308,
                "chain_status_codes": [308, 308],
                "final_url": "https://alixye.com/",
                "location": "javascript:alert(1)",
                "header": {"strict_transport_security": "max-age=63072000"},
                "tls": {
                    "tls_version": "tls13",
                    "issuer_org": ["Let's Encrypt"],
                    "subject_cn": "alixye.com",
                    "subject_an": huge_sans,
                    "raw_cert_blob": "X" * 50000,
                },
            }),
            json.dumps({
                "url": "https://alixye.com",
                "input": "https://alixye.com",
                "host": "216.198.79.1",
                "status_code": 302,
                "location": "/dashboard",
                "header": {"x_frame_options": "DENY"},
            }),
        ]
        parsed = parse_httpx_output(
            raw_lines=raw_lines,
            allowed_endpoints={("alixye.com", 80), ("alixye.com", 443)},
            allowed_hosts={"alixye.com"},
            primary_domain="alixye.com",
        )
        self.assertEqual(parsed["valid_count"], 2)
        by_url = {w["url"]: w for w in parsed["web_targets"]}

        # 1. HTTP -> HTTPS redirect evaluates HSTS via effective_scheme="https", flags redirect stub,
        #    sanitizes javascript: location, and compacts 200 SANs to 5 + san_count=200
        http_row = by_url["http://alixye.com"]
        self.assertIsNone(http_row["location"])  # javascript: stripped!
        self.assertTrue(http_row["is_redirect_response"])
        self.assertTrue(http_row["security_headers"]["is_redirect_response"])
        self.assertIn("HSTS", http_row["security_headers"]["present"])
        self.assertEqual(http_row["tls"]["san_count"], 200)
        self.assertEqual(len(http_row["tls"]["subject_an"]), 5)
        self.assertNotIn("raw_cert_blob", http_row["tls"])

        # 2. Safe relative location `/dashboard` is preserved
        https_row = by_url["https://alixye.com"]
        self.assertEqual(https_row["location"], "/dashboard")
        self.assertEqual(https_row["redirect_url"], "/dashboard")

    @patch("core.standalone_tools.httpx_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.httpx_standalone.update_standalone_status")
    @patch("core.standalone_tools.httpx_standalone.run_docker_tool")
    def test_19_slow_target_timeout_10s_and_retries_2_flags(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        captured = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            captured.append(list(args))
            return True, ""

        mock_docker.side_effect = fake_docker
        with tempfile.TemporaryDirectory() as tmp:
            run_standalone_httpx(
                targets=["https://example.com"],
                session_dir=tmp,
                scan_id="standalone_httpx_timeout19",
            )
        args = captured[0]
        self.assertEqual(args[args.index("-timeout") + 1], "10")
        self.assertEqual(args[args.index("-retries") + 1], "2")


if __name__ == "__main__":
    unittest.main()
