"""
Phase 2 Unit & Isolation Tests for `core.standalone_tools.subfinder_standalone`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from core.standalone_tools.common import SUBFINDER_DOCKER_IMAGE
from core.standalone_tools.subfinder_standalone import (
    normalize_and_validate_subdomain,
    parse_subfinder_output,
    run_standalone_subfinder,
)


class TestStandaloneSubfinder(unittest.TestCase):
    def test_01_normalize_and_validate_subdomain_rules(self):
        # Valid cases
        self.assertEqual(
            normalize_and_validate_subdomain("API.Example.COM.", "example.com"),
            "api.example.com",
        )
        self.assertEqual(
            normalize_and_validate_subdomain("  dev-01.sub.example.com ", "https://EXAMPLE.COM/path"),
            "dev-01.sub.example.com",
        )

        # Invalid / rejected cases
        rejected = [
            "",
            "example.com",                  # root domain excluded
            "*.example.com",                # wildcard rejected
            "192.168.1.1",                  # IPv4 rejected
            "https://api.example.com",      # URL rejected
            "api.example.com:443",          # port rejected
            "api.example.com/login",        # path rejected
            "evil-example.com",             # outside target root
            "sub.otherdomain.com",          # foreign domain
            "-badlabel.example.com",        # invalid RFC 1123 label
            "bad..example.com",             # empty label
        ]
        for raw in rejected:
            self.assertIsNone(
                normalize_and_validate_subdomain(raw, "example.com"),
                f"Expected '{raw}' to be rejected",
            )

    def test_02_parse_subfinder_output_dedup_and_sources(self):
        raw_lines = [
            '{"host": "api.example.com", "sources": ["crtsh", "virustotal"]}',
            '{"host": "API.EXAMPLE.COM.", "sources": ["crtsh"]}',
            '{"host": "example.com", "sources": ["crtsh"]}',
            '{"host": "*.wildcard.example.com", "sources": ["alienvault"]}',
            "admin.example.com",
            "not-valid.other.org",
        ]
        parsed = parse_subfinder_output(raw_lines, "example.com")

        self.assertEqual(parsed["raw_count"], 6)
        self.assertEqual(parsed["valid_count"], 2)
        self.assertEqual(set(parsed["subdomains"]), {"api.example.com", "admin.example.com"})
        self.assertEqual(parsed["duplicate_count"], 1)
        self.assertEqual(parsed["invalid_count"], 3)
        self.assertEqual(parsed["sources_summary"]["crtsh"], 3)
        self.assertEqual(parsed["sources_summary"]["virustotal"], 1)

    @patch("core.standalone_tools.subfinder_standalone.update_standalone_status")
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool")
    def test_03_run_standalone_subfinder_success_writes_artifacts_and_isolated_stage(
        self,
        mock_docker,
        mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_docker(*, image, args, volume_dir, timeout, scan_id):
                self.assertEqual(image, SUBFINDER_DOCKER_IMAGE)
                self.assertIn("-d", args)
                self.assertIn("example.com", args)
                self.assertIn("-json", args)
                with open(os.path.join(volume_dir, "subfinder_raw.jsonl"), "w", encoding="utf-8") as fh:
                    fh.write('{"host":"www.example.com","sources":["crtsh"]}\n')
                    fh.write('{"host":"api.example.com","sources":["hackertarget"]}\n')
                    fh.write('{"host":"example.com","sources":["crtsh"]}\n')
                return True, ""

            mock_docker.side_effect = fake_docker

            res = run_standalone_subfinder(
                domain="https://Example.COM/",
                session_dir=tmp,
                scan_id="standalone_subfinder_test03",
            )

            self.assertEqual(res["tool"], "subfinder")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["scan_id"], "standalone_subfinder_test03")
            self.assertEqual(res["target_domain"], "example.com")
            self.assertEqual(res["subdomains_count"], 2)
            self.assertEqual(set(res["subdomains"]), {"www.example.com", "api.example.com"})
            self.assertEqual(res["sources_summary"]["crtsh"], 2)
            self.assertEqual(res["sources_summary"]["hackertarget"], 1)

            # Verify files persisted inside isolated session directory
            with open(os.path.join(tmp, "subdomains.txt"), "r", encoding="utf-8") as sf:
                lines = [l.strip() for l in sf if l.strip()]
            self.assertEqual(set(lines), {"www.example.com", "api.example.com"})

            with open(os.path.join(tmp, "subfinder_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["valid_count"], 2)

            # Verify standalone status updates never used sequential stage names
            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "subfinder")
                self.assertNotEqual(call.kwargs.get("stage"), "phase1_discovery")

    @patch("core.standalone_tools.subfinder_standalone.update_standalone_status")
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool", return_value=(False, "container timeout"))
    def test_04_run_standalone_subfinder_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_subfinder(
                domain="example.com",
                session_dir=tmp,
                scan_id="standalone_subfinder_fail04",
            )

            self.assertEqual(res["tool"], "subfinder")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["subdomains_count"], 0)
            self.assertEqual(res["subdomains"], [])
            self.assertIn("container timeout", res["error"])

            with open(os.path.join(tmp, "subfinder_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["error"], "container timeout")

    def test_05_subfinder_module_imports_zero_sequential_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.subfinder_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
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
