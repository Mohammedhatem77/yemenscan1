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
from unittest.mock import patch

from core.standalone_tools.common import KITERUNNER_DOCKER_IMAGE
from core.standalone_tools.kiterunner_standalone import (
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


if __name__ == "__main__":
    unittest.main()
