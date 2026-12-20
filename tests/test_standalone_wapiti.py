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

from core.standalone_tools.common import WAPITI_DOCKER_IMAGE
from core.standalone_tools.wapiti_standalone import (
    deduplicate_wapiti_findings,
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
            def fake_docker(*, image, args, volume_dir, timeout, scan_id):
                self.assertEqual(image, WAPITI_DOCKER_IMAGE)
                self.assertIn("--no-form-submission", args)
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


if __name__ == "__main__":
    unittest.main()
