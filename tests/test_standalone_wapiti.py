"""
Phase 6 Unit, API Security, and Isolation Tests for
`core.standalone_tools.wapiti_standalone`.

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
from core.standalone_tools.common import WAPITI_DOCKER_IMAGE
from core.standalone_tools.wapiti_standalone import (
    ALLOWED_WAPITI_MODULES,
    STANDALONE_WAPITI_PROFILES,
    WapitiImageIdentityError,
    _classify_wapiti_category,
    deduplicate_wapiti_findings,
    normalize_wapiti_target,
    parse_wapiti_json_output,
    run_standalone_wapiti,
    validate_and_normalize_wapiti_modules,
)


class TestStandaloneWapiti(unittest.TestCase):
    def test_01_validate_modules_accepts_defaults_and_official_allowlist(self):
        prof, mods, csv_str = validate_and_normalize_wapiti_modules(None, profile="safe")
        self.assertEqual(prof, "safe")
        self.assertIn("http_headers", mods)
        self.assertIn("csp", mods)
        self.assertEqual(csv_str, ",".join(mods))

        prof_deep, mods_deep, _ = validate_and_normalize_wapiti_modules("", profile="deep")
        self.assertEqual(prof_deep, "deep")
        self.assertIn("xss", mods_deep)
        self.assertIn("sql", mods_deep)

        # Custom UI options with spaces & duplicates
        prof_c, mods_c, csv_c = validate_and_normalize_wapiti_modules(
            " HTTP_HEADERS , csp , csp ",
            profile="safe",
        )
        self.assertEqual(prof_c, "safe")
        self.assertEqual(mods_c, ["http_headers", "csp"])
        self.assertEqual(csv_c, "http_headers,csp")

    def test_02_validate_modules_rejects_injection_and_unknown_modules(self):
        bad_inputs = [
            "-u http://evil.com",
            "xss;id",
            "sql | cat /etc/passwd",
            "http_headers,,csp",
            "totally_fake_module",
            "xss -S aggressive",
            "a," * 200,
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for modules='{bad}'"):
                validate_and_normalize_wapiti_modules(bad, profile="safe")

    def test_03_parse_wapiti_json_output_and_dedup_keeps_highest_severity_and_ui_fields(self):
        sample_report = {
            "classifications": {
                "Content Security Policy Configuration": {
                    "ref": {"OWASP": "https://owasp.org/csp"}
                },
                "Cross Site Scripting": {
                    "ref": {"CWE-79": "https://cwe.mitre.org/data/definitions/79.html"}
                },
            },
            "vulnerabilities": {
                "Content Security Policy Configuration": [
                    {
                        "method": "GET",
                        "path": "/",
                        "parameter": "",
                        "level": 1,
                        "module": "csp",
                        "wstg": ["WSTG-CONF-12"],
                        "info": 'CSP attribute "default-src" is missing',
                        "http_request": "GET / HTTP/1.1",
                        "curl_command": "curl https://example.com/",
                        "detail": {"response": {"status_code": 200, "headers": {"Server": "nginx"}}},
                    },
                    {
                        "method": "GET",
                        "path": "/",
                        "parameter": "",
                        "level": 2,
                        "module": "csp",
                        "wstg": ["WSTG-CONF-12"],
                        "info": 'CSP attribute "default-src" is missing',
                        "http_request": "GET / HTTP/1.1",
                    },
                ],
                "Cross Site Scripting": [
                    {
                        "method": "POST",
                        "path": "/search",
                        "parameter": "q",
                        "level": 3,
                        "module": "xss",
                        "wstg": ["WSTG-INPV-01"],
                        "info": "Reflected XSS via parameter q",
                    }
                ],
            },
        }

        with tempfile.TemporaryDirectory() as tmp:
            raw_path = os.path.join(tmp, "wapiti_raw.json")
            with open(raw_path, "w", encoding="utf-8") as fh:
                json.dump(sample_report, fh)

            findings, counts = parse_wapiti_json_output(raw_path, "https://example.com")
            self.assertEqual(counts["raw_count"], 3)
            self.assertEqual(counts["finding_count"], 2)

            # Highest severity first (XSS level 3 -> HIGH, CSP merged level 1+2 -> MEDIUM)
            xss = next(f for f in findings if f["coverage_family"] == "cross_site_scripting")
            csp = next(f for f in findings if f["coverage_family"] == "csp_posture")

            self.assertEqual(xss["parameter"], "q")
            self.assertEqual(xss["method"], "POST")
            self.assertEqual(xss["affected_url"], "https://example.com/search")
            self.assertEqual(xss["wapiti_level"], 3)

            self.assertEqual(csp["wapiti_level"], 2)
            self.assertEqual(csp["wapiti_levels_observed"], [1, 2])
            self.assertEqual(csp["affected_url"], "https://example.com/")
            self.assertIn("remediation", csp)

            # Reversing input order produces identical deduplicated output
            rev = deduplicate_wapiti_findings(list(reversed(findings)))
            self.assertEqual([f["finding_id"] for f in rev], [f["finding_id"] for f in findings])

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True)
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool")
    def test_04_run_standalone_wapiti_safe_profile_and_isolated_progress(
        self,
        mock_docker,
        mock_status,
        _mock_verify,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_docker(*, image, args, volume_dir, timeout, scan_id, retries=0):
                self.assertEqual(image, WAPITI_DOCKER_IMAGE)
                self.assertEqual(retries, 0)
                self.assertIn("--no-form-submission", args)
                idx_s = args.index("--scope")
                self.assertEqual(args[idx_s + 1], "subdomain")
                idx_m = args.index("-m")
                self.assertEqual(args[idx_m + 1], "http_headers,csp")

                raw_path = os.path.join(volume_dir, "wapiti_raw.json")
                with open(raw_path, "w", encoding="utf-8") as fh:
                    json.dump({
                        "vulnerabilities": {
                            "HTTP Secure Headers": [
                                {
                                    "method": "GET",
                                    "path": "/",
                                    "parameter": "",
                                    "level": 1,
                                    "module": "http_headers",
                                    "info": "X-Frame-Options is not set",
                                }
                            ]
                        }
                    }, fh)
                return True, ""

            mock_docker.side_effect = fake_docker

            res = run_standalone_wapiti(
                target_url="https://example.com",
                modules="http_headers,csp",
                profile="safe",
                session_dir=tmp,
                scan_id="standalone_wapiti_test04",
            )

            self.assertEqual(res["tool"], "wapiti")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["profile"], "safe")
            self.assertEqual(res["modules_executed"], ["http_headers", "csp"])
            self.assertEqual(res["total_findings"], 1)

            with open(os.path.join(tmp, "wapiti_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["crawl_policy"], "read_only")

            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "wapiti")
                self.assertNotEqual(call.kwargs.get("stage"), "phase3_vulnerabilities")
                self.assertNotEqual(call.kwargs.get("progress"), 88)

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True)
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool", return_value=(False, "wapiti crashed"))
    def test_05_run_standalone_wapiti_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
        _mock_verify,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_wapiti(
                target_url="https://example.com",
                modules="http_headers",
                profile="safe",
                session_dir=tmp,
                scan_id="standalone_wapiti_fail05",
            )
            self.assertEqual(res["tool"], "wapiti")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["total_findings"], 0)
            self.assertIn("wapiti crashed", res["error"])
            self.assertIn("wapiti crashed", res["error_message"])

            with open(os.path.join(tmp, "wapiti_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "failed")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_06_api_wapiti_endpoint_rejects_unsafe_modules_with_400(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987656, username="wapiti_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)

            for bad_mods in ("-u http://evil", "sql;id", "nonexistent_mod"):
                resp = client.post(
                    "/api/tools/wapiti",
                    json={"target_url": "https://example.com", "modules": bad_mods, "profile": "safe"},
                )
                self.assertEqual(resp.status_code, 400, f"Expected 400 for modules='{bad_mods}'")
            mock_apply_async.assert_not_called()

            mock_task = MagicMock()
            mock_task.id = "task_wapiti_valid_06"
            mock_apply_async.return_value = mock_task

            ok_resp = client.post(
                "/api/tools/wapiti",
                json={"target_url": "https://example.com", "modules": " http_headers , csp ", "profile": "safe"},
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertEqual(ok_resp.json()["status"], "scheduled")
            mock_apply_async.assert_called_once()
            dispatched_opts = mock_apply_async.call_args.kwargs["args"][3]
            self.assertEqual(dispatched_opts["modules"], "http_headers,csp")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_07_wapiti_module_imports_zero_sequential_or_planner_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.wapiti_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.security_scan_planner', "
            "'core.sequential_execution_planner', "
            "'core.origin_recon', "
            "'core.waf_evasion', "
            "'core.pipeline', "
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

    def test_08_module_allowlist_matches_official_wapiti_332_and_blocks_phantom_modules(self):
        # Phantom modules that crash Wapiti 3.3.2 must NOT be allowed
        for phantom in ("blindsql", "cors", "ssti"):
            self.assertNotIn(phantom, ALLOWED_WAPITI_MODULES)
            with self.assertRaises(ValueError):
                validate_and_normalize_wapiti_modules(phantom, profile="safe")

        # Real Wapiti 3.3.2 modules present + deep default uses timesql (not blindsql)
        for real_mod in ("timesql", "network_device", "printer", "http_headers", "cookieflags"):
            self.assertIn(real_mod, ALLOWED_WAPITI_MODULES)
        deep_mods = STANDALONE_WAPITI_PROFILES["deep"]["modules"]
        self.assertIn("timesql", deep_mods)
        self.assertNotIn("blindsql", deep_mods)
        self.assertTrue(set(deep_mods).issubset(ALLOWED_WAPITI_MODULES))

        # Arabic comma support
        _, mods_ar, csv_ar = validate_and_normalize_wapiti_modules("http_headers،csp،cookieflags", profile="safe")
        self.assertEqual(mods_ar, ["http_headers", "csp", "cookieflags"])
        self.assertEqual(csv_ar, "http_headers,csp,cookieflags")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_09_normalize_and_api_block_ssrf_userinfo_backslash_control_chars_and_bad_profile(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        # Direct normalize_wapiti_target rejections
        for bad_u in (
            "http://example.com@127.0.0.1",
            "https://user:pass@example.com",
            "https://example.com\\evil",
            "https://example.com/\x1f",
            "https://example.com\nhttp://127.0.0.1",
            "-flag",
            "https://example.com:99999",
            "ftp://example.com",
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for '{bad_u}'"):
                normalize_wapiti_target(bad_u)

        # Direct run_standalone_wapiti SSRF guard (before Docker)
        with patch("core.standalone_tools.wapiti_standalone.run_docker_tool") as mock_dk:
            for ssrf_u in ("http://127.0.0.1", "http://169.254.169.254/latest/meta-data/"):
                with self.assertRaises(ValueError):
                    run_standalone_wapiti(target_url=ssrf_u)
            mock_dk.assert_not_called()

        # API router rejects invalid profile + SSRF/malformed URLs with 400
        owner = _User(id=987681, username="wapiti_sec_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            resp_bad_prof = client.post(
                "/api/tools/wapiti",
                json={"target_url": "https://example.com", "profile": "ultra_invalid"},
            )
            self.assertEqual(resp_bad_prof.status_code, 400)

            for bad_api_url in (
                "http://example.com@127.0.0.1",
                "https://example.com\\evil",
                "https://example.com:99999",
                "ftp://example.com",
            ):
                r = client.post("/api/tools/wapiti", json={"target_url": bad_api_url, "profile": "safe"})
                self.assertEqual(r.status_code, 400, f"Expected 400 for '{bad_api_url}'")
            mock_apply_async.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity")
    @patch("core.standalone_tools.wapiti_standalone.is_scan_cancelled")
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool")
    def test_10_cancellation_returns_stopped_and_image_identity_error_returns_failed(
        self,
        mock_docker,
        _mock_status,
        mock_cancelled,
        mock_verify,
    ):
        # 1. Pre-run cancellation -> clean 'stopped' (no unhandled ScanCancelledException)
        mock_verify.return_value = True
        mock_cancelled.return_value = True
        with tempfile.TemporaryDirectory() as tmp1:
            res_pre = run_standalone_wapiti(
                target_url="https://example.com",
                profile="safe",
                session_dir=tmp1,
                scan_id="standalone_wp_pre10",
            )
            self.assertEqual(res_pre["status"], "stopped")
            self.assertEqual(res_pre["diagnosis_status"], "stopped")
            mock_docker.assert_not_called()

        # 2. Mid-run ScanCancelledException -> clean 'stopped'
        mock_cancelled.return_value = False
        mock_docker.side_effect = ScanCancelledException("cancelled mid wapiti")
        with tempfile.TemporaryDirectory() as tmp2:
            res_mid = run_standalone_wapiti(
                target_url="https://example.com",
                profile="safe",
                session_dir=tmp2,
                scan_id="standalone_wp_mid10",
            )
            self.assertEqual(res_mid["status"], "stopped")
            self.assertEqual(res_mid["diagnosis_status"], "stopped")

        # 3. WapitiImageIdentityError -> structured 'failed' dict (no unhandled crash)
        mock_docker.side_effect = None
        mock_docker.reset_mock()
        mock_verify.side_effect = WapitiImageIdentityError("Image ID mismatch")
        with tempfile.TemporaryDirectory() as tmp3:
            res_img = run_standalone_wapiti(
                target_url="https://example.com",
                profile="safe",
                session_dir=tmp3,
                scan_id="standalone_wp_img10",
            )
            self.assertEqual(res_img["status"], "failed")
            self.assertIn("Image ID mismatch", res_img["error_message"])
            mock_docker.assert_not_called()

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True)
    @patch("core.standalone_tools.wapiti_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool")
    def test_11_partial_results_preserved_when_docker_fails_with_raw_json(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
        _mock_verify,
    ):
        def fake_timeout_docker(*, image, args, volume_dir, timeout, scan_id, retries=0):
            with open(os.path.join(volume_dir, "wapiti_raw.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "infos": {"crawled_pages_nbr": 7},
                    "vulnerabilities": {
                        "SQL Injection": [
                            {
                                "method": "GET",
                                "path": "/item?id=1",
                                "parameter": "id",
                                "level": 3,
                                "module": "sql",
                                "info": "SQL injection in id",
                            }
                        ]
                    },
                }, fh)
            return False, "Docker container timed out"

        mock_docker.side_effect = fake_timeout_docker
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_wapiti(
                target_url="https://example.com",
                modules="sql",
                profile="dast_light",
                session_dir=tmp,
                scan_id="standalone_wp_partial11",
            )
            self.assertEqual(res["status"], "partial")
            self.assertEqual(res["diagnosis_status"], "partial")
            self.assertEqual(res["total_findings"], 1)
            self.assertEqual(res["severity_counts"]["high"], 1)
            self.assertEqual(res["crawled_pages"], 7)
            self.assertIn("timed out", res["error_message"])

    def test_12_parse_infos_anomalies_additionals_and_absolute_path_urls(self):
        report = {
            "infos": {"crawled_pages_nbr": 14, "scope": "subdomain", "version": "3.3.2"},
            "vulnerabilities": {
                "Subdomain takeover": [
                    {
                        "method": "GET",
                        "path": "https://dangling.example.com/login",
                        "parameter": "",
                        "level": 3,
                        "module": "takeover",
                        "info": "Dangling CNAME detected",
                    }
                ]
            },
            "anomalies": {
                "Internal Server Error": [
                    {
                        "method": "POST",
                        "path": "/submit",
                        "parameter": "name",
                        "level": 1,
                        "module": "sql",
                        "info": "HTTP 500 returned",
                    }
                ]
            },
            "additionals": {
                "Fingerprint web technology": [
                    {
                        "method": "GET",
                        "path": "/",
                        "module": "wapp",
                        "info": "Nginx 1.24",
                    }
                ]
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            raw_p = os.path.join(tmp, "wapiti_raw.json")
            with open(raw_p, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            findings, counts = parse_wapiti_json_output(raw_p, "https://example.com")
            self.assertEqual(counts["crawled_pages"], 14)
            self.assertEqual(counts["anomalies_count"], 1)
            self.assertEqual(counts["additionals_count"], 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["affected_url"], "https://dangling.example.com/login")
            self.assertEqual(findings[0]["coverage_family"], "subdomain_takeover")

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True)
    @patch("core.standalone_tools.wapiti_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool")
    def test_13_zero_findings_distinguishes_dns_unresolved_zero_pages_and_clean_crawl(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
        _mock_verify,
    ):
        def make_writer(crawled_nbr):
            def _run(*, image, args, volume_dir, timeout, scan_id, retries=0):
                with open(os.path.join(volume_dir, "wapiti_raw.json"), "w", encoding="utf-8") as fh:
                    json.dump({"infos": {"crawled_pages_nbr": crawled_nbr}, "vulnerabilities": {}}, fh)
                return True, ""
            return _run

        # 1. 0 crawled pages + DNS fails -> dns_unresolved
        mock_docker.side_effect = make_writer(0)
        with patch("core.standalone_tools.wapiti_standalone._resolve_host_dns_bounded", return_value=(False, [])), \
             tempfile.TemporaryDirectory() as tmp1:
            r1 = run_standalone_wapiti(target_url="https://nx.example.com", session_dir=tmp1, scan_id="wp_dns13")
            self.assertEqual(r1["diagnosis_status"], "dns_unresolved")
            self.assertFalse(r1["dns_resolved"])

        # 2. 0 crawled pages + DNS resolves -> crawl_failed_zero_pages
        with patch("core.standalone_tools.wapiti_standalone._resolve_host_dns_bounded", return_value=(True, ["93.184.216.34"])), \
             tempfile.TemporaryDirectory() as tmp2:
            r2 = run_standalone_wapiti(target_url="https://blocked.example.com", session_dir=tmp2, scan_id="wp_zero13")
            self.assertEqual(r2["diagnosis_status"], "crawl_failed_zero_pages")
            self.assertEqual(r2["crawled_pages"], 0)

        # 3. 12 crawled pages + 0 findings -> no_findings_crawled
        mock_docker.side_effect = make_writer(12)
        with tempfile.TemporaryDirectory() as tmp3:
            r3 = run_standalone_wapiti(target_url="https://clean.example.com", session_dir=tmp3, scan_id="wp_clean13")
            self.assertEqual(r3["diagnosis_status"], "no_findings_crawled")
            self.assertEqual(r3["crawled_pages"], 12)

    def test_14_classify_wapiti_category_covers_rce_upload_takeover_ssl_methods_and_general(self):
        self.assertEqual(_classify_wapiti_category("Log4Shell")[0], "log4shell_rce")
        self.assertEqual(_classify_wapiti_category("Spring4Shell")[0], "spring4shell_rce")
        self.assertEqual(_classify_wapiti_category("ShellShock")[0], "shellshock_rce")
        self.assertEqual(_classify_wapiti_category("Unrestricted File Upload")[0], "unrestricted_file_upload")
        self.assertEqual(_classify_wapiti_category("Subdomain takeover")[0], "subdomain_takeover")
        self.assertEqual(_classify_wapiti_category("TLS/SSL Certificate Issue")[0], "tls_ssl_misconfiguration")
        self.assertEqual(_classify_wapiti_category("Potentially dangerous HTTP methods")[0], "http_methods")
        self.assertEqual(_classify_wapiti_category("Weak credentials brute force")[0], "weak_authentication")
        self.assertEqual(_classify_wapiti_category("Clickjacking Protection")[0], "web_headers")
        self.assertIn("X-Frame-Options", _classify_wapiti_category("Clickjacking Protection")[2])
        self.assertEqual(_classify_wapiti_category("Custom Unknown DAST Check")[0], "dast_general")

    @patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True)
    @patch("core.standalone_tools.wapiti_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.wapiti_standalone.update_standalone_status")
    @patch("core.standalone_tools.wapiti_standalone.run_docker_tool", return_value=(False, "SSLError: CERTIFICATE_VERIFY_FAILED"))
    def test_15_failure_sets_failed_status_flags_and_detects_ssl_errors(
        self,
        _mock_docker,
        mock_status,
        _mock_cancelled,
        _mock_verify,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_wapiti(
                target_url="https://selfsigned.example.com",
                profile="safe",
                session_dir=tmp,
                scan_id="standalone_wp_ssl15",
            )
            self.assertEqual(res["status"], "failed")
            self.assertTrue(res["ssl_error_detected"])
            self.assertIn("TLS/SSL", res["error_message"])
            last_call = mock_status.call_args_list[-1]
            self.assertEqual(last_call.kwargs.get("status"), "failed")
            self.assertTrue(last_call.kwargs.get("has_error"))
            self.assertIn("TLS/SSL", last_call.kwargs.get("error") or "")

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.ingest_vulnerabilities")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_16_save_to_db_persists_wapiti_audit_findings_extra_stats_and_500_cap(
        self,
        _mock_create,
        mock_save_assets,
        mock_ingest,
        mock_complete,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987682, username="wapiti_db_tester", role="analyst", is_active=True)
        fake_db = MagicMock()
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: fake_db
        try:
            client = TestClient(app)

            # 1. Zero findings saves 1 wapiti_dast_audit asset + rich extra_stats
            r_zero = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "wapiti",
                    "target": "https://clean.example.com",
                    "results": {
                        "target_url": "https://clean.example.com",
                        "profile": "safe",
                        "modules_executed": ["http_headers", "csp"],
                        "diagnosis_status": "no_findings_crawled",
                        "crawled_pages": 9,
                        "findings": [],
                        "summary": "Clean crawl",
                    },
                },
            )
            self.assertEqual(r_zero.status_code, 200, r_zero.text)
            audit_assets = mock_save_assets.call_args.args[2]
            self.assertEqual(audit_assets[0]["hosting_type"], "wapiti_dast_audit")
            mock_ingest.assert_not_called()
            st_zero = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(st_zero["crawled_pages"], 9)
            self.assertEqual(st_zero["profile"], "safe")

            # 2. > 500 findings capped cleanly at 500
            mock_ingest.reset_mock()
            many_findings = [
                {"title": f"Finding {i}", "severity": "LOW", "affected_url": f"https://example.com/p{i}"}
                for i in range(530)
            ]
            r_cap = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "wapiti",
                    "target": "https://example.com",
                    "results": {
                        "target_url": "https://example.com",
                        "profile": "deep",
                        "findings": many_findings,
                    },
                },
            )
            self.assertEqual(r_cap.status_code, 200, r_cap.text)
            self.assertEqual(len(mock_ingest.call_args.args[2]), 500)
            self.assertTrue(mock_complete.call_args.kwargs["stats_summary"]["findings_capped"])

            # 3. Graceful fallback if ingest_vulnerabilities raises (e.g. pending teammate DB migration)
            mock_ingest.side_effect = RuntimeError("missing column scanner_severity")
            r_warn = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "wapiti",
                    "target": "https://example.com",
                    "results": {
                        "target_url": "https://example.com",
                        "profile": "safe",
                        "findings": [{"title": "XSS", "severity": "HIGH"}],
                    },
                },
            )
            self.assertEqual(r_warn.status_code, 200, r_warn.text)
            self.assertIn("scanner_severity", mock_complete.call_args.kwargs["stats_summary"].get("vuln_ingest_warning", ""))

            # 4. Malformed non-numeric anomalies_count / additionals_count / crawled_pages must not crash
            mock_ingest.side_effect = None
            r_mal = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "wapiti",
                    "target": "https://example.com",
                    "results": {
                        "target_url": "https://example.com",
                        "profile": "safe",
                        "crawled_pages": "bad_int",
                        "anomalies_count": "abc",
                        "additionals_count": "xyz",
                        "findings": [],
                    },
                },
            )
            self.assertEqual(r_mal.status_code, 200, r_mal.text)
            st_mal = mock_complete.call_args.kwargs["stats_summary"]
            self.assertIsNone(st_mal["crawled_pages"])
            self.assertEqual(st_mal["anomalies_count"], 0)
            self.assertEqual(st_mal["additionals_count"], 0)
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    def test_17_parser_handles_non_dict_vulnerabilities_and_backfills_curl_on_merge(self):
        # 1. Corrupt non-dict 'vulnerabilities' list does not raise AttributeError
        with tempfile.TemporaryDirectory() as tmp1:
            bad_p = os.path.join(tmp1, "wapiti_raw.json")
            with open(bad_p, "w", encoding="utf-8") as fh:
                json.dump({"vulnerabilities": ["corrupt"], "infos": {"crawled_pages_nbr": 2}}, fh)
            f_bad, c_bad = parse_wapiti_json_output(bad_p, "https://example.com")
            self.assertEqual(f_bad, [])
            self.assertEqual(c_bad["crawled_pages"], 2)

        # 2. Higher-severity occurrence missing curl_command inherits curl_command from lower-severity duplicate
        report = {
            "vulnerabilities": {
                "Content Security Policy Configuration": [
                    {
                        "method": "GET",
                        "path": "/",
                        "parameter": "",
                        "level": 1,
                        "module": "csp",
                        "info": 'CSP attribute "default-src" is missing',
                        "curl_command": 'curl "https://example.com/"',
                        "http_request": "GET / HTTP/1.1",
                    },
                    {
                        "method": "GET",
                        "path": "/",
                        "parameter": "",
                        "level": 2,
                        "module": "csp",
                        "info": 'CSP attribute "default-src" is missing',
                        "curl_command": "",
                        "http_request": "",
                    },
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp2:
            rp = os.path.join(tmp2, "wapiti_raw.json")
            with open(rp, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            findings, _ = parse_wapiti_json_output(rp, "https://example.com")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["wapiti_level"], 2)
            self.assertEqual(findings[0]["source_evidence"]["curl_command"], 'curl "https://example.com/"')
            self.assertEqual(findings[0]["source_evidence"]["http_request"], "GET / HTTP/1.1")


if __name__ == "__main__":
    unittest.main()
