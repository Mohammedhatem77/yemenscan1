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
from unittest.mock import patch

from core.standalone_tools.common import HTTPX_DOCKER_IMAGE
from core.standalone_tools.httpx_standalone import (
    normalize_httpx_targets,
    normalize_web_url,
    parse_httpx_output,
    run_standalone_httpx,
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


if __name__ == "__main__":
    unittest.main()
