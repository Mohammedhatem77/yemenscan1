"""
Phase 3 Unit, API Security, and Isolation Tests for
`core.standalone_tools.naabu_standalone`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.standalone_tools.common import NAABU_DOCKER_IMAGE
from core.standalone_tools.naabu_standalone import (
    DEFAULT_STANDALONE_NAABU_PORTS,
    parse_naabu_output,
    run_standalone_naabu,
    validate_and_normalize_ports,
)


class TestStandaloneNaabu(unittest.TestCase):
    def test_01_validate_ports_accepts_default_custom_ranges_and_top_presets(self):
        # Empty / None -> curated 34 defaults
        flags, mode, spec = validate_and_normalize_ports(None)
        self.assertEqual(flags, ["-p", DEFAULT_STANDALONE_NAABU_PORTS])
        self.assertEqual(mode, "curated-34")
        self.assertEqual(spec, DEFAULT_STANDALONE_NAABU_PORTS)

        flags_empty, mode_empty, _ = validate_and_normalize_ports("   ")
        self.assertEqual(flags_empty, ["-p", DEFAULT_STANDALONE_NAABU_PORTS])
        self.assertEqual(mode_empty, "curated-34")

        # Top ports presets
        flags_100, mode_100, spec_100 = validate_and_normalize_ports("TOP-100")
        self.assertEqual(flags_100, ["-tp", "100"])
        self.assertEqual(mode_100, "top-100")
        self.assertEqual(spec_100, "top-100")

        flags_1000, mode_1000, spec_1000 = validate_and_normalize_ports("top-1000")
        self.assertEqual(flags_1000, ["-tp", "1000"])
        self.assertEqual(mode_1000, "top-1000")
        self.assertEqual(spec_1000, "top-1000")

        # Custom ports & ranges with deduplication and spacing normalization
        flags_custom, mode_custom, spec_custom = validate_and_normalize_ports(
            " 80 , 443 , 8000-8005 , 443 , 8080-8080 "
        )
        self.assertEqual(flags_custom, ["-p", "80,443,8000-8005,8080"])
        self.assertEqual(mode_custom, "custom")
        self.assertEqual(spec_custom, "80,443,8000-8005,8080")

    def test_02_validate_ports_rejects_injection_invalid_ranges_and_dos_flood(self):
        bad_inputs = [
            "-config /etc/passwd",     # CLI flag injection
            "-p 80",                   # leading dash
            "80;id",                   # shell separator
            "80 | cat /etc/passwd",    # pipe injection
            "80 -proxy http://evil",   # extra flag injection
            "0",                       # port 0 invalid
            "65536",                   # > 65535
            "99999",                   # out of range
            "443-80",                  # inverted range
            "1-65535",                 # DoS full-range flood (> 2000)
            "1-1500,2000-2600",        # cumulative > 2000 ports
            "abc",                     # non-numeric
            "top-5000",                # unapproved preset
            "80,,443",                 # empty token
            "80," * 200,               # exceeds max spec length
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for '{bad}'"):
                validate_and_normalize_ports(bad)

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_03_run_standalone_naabu_forwards_custom_ports_and_top_presets_to_docker(
        self,
        mock_docker,
        _mock_status,
    ):
        captured_args = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            self.assertEqual(image, NAABU_DOCKER_IMAGE)
            captured_args.append(list(args))
            return True, '{"host":"example.com","ip":"93.184.216.34","port":443}\n'

        mock_docker.side_effect = fake_docker

        with tempfile.TemporaryDirectory() as tmp1:
            res_custom = run_standalone_naabu(
                target="example.com",
                ports="80, 443, 8443",
                session_dir=tmp1,
                scan_id="standalone_naabu_custom03",
            )
            self.assertEqual(res_custom["status"], "success")
            self.assertEqual(res_custom["ports_scanned"], "80,443,8443")
            self.assertEqual(res_custom["ports_mode"], "custom")
            idx_p = captured_args[0].index("-p")
            self.assertEqual(captured_args[0][idx_p + 1], "80,443,8443")

        with tempfile.TemporaryDirectory() as tmp2:
            res_top = run_standalone_naabu(
                target="example.com",
                ports="top-100",
                session_dir=tmp2,
                scan_id="standalone_naabu_top03",
            )
            self.assertEqual(res_top["status"], "success")
            self.assertEqual(res_top["ports_scanned"], "top-100")
            self.assertEqual(res_top["ports_mode"], "top-100")
            idx_tp = captured_args[1].index("-tp")
            self.assertEqual(captured_args[1][idx_tp + 1], "100")

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_04_run_standalone_naabu_parses_jsonl_dedups_and_uses_isolated_stage(
        self,
        mock_docker,
        mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_docker(*, image, args, volume_dir, timeout, scan_id):
                raw_path = os.path.join(volume_dir, "naabu_raw.jsonl")
                with open(raw_path, "w", encoding="utf-8") as fh:
                    fh.write('{"host":"example.com","ip":"93.184.216.34","port":443}\n')
                    fh.write('{"host":"EXAMPLE.COM.","ip":"93.184.216.34","port":443}\n')
                    fh.write('{"host":"example.com","ip":"93.184.216.34","port":80}\n')
                    fh.write('{"host":"","ip":"93.184.216.34","port":8080}\n')
                    fh.write('{"host":"example.com","port":99999}\n')
                    fh.write("not-json-banner\n")
                return True, ""

            mock_docker.side_effect = fake_docker

            res = run_standalone_naabu(
                target="https://Example.COM/path",
                ports="80,443,8080",
                session_dir=tmp,
                scan_id="standalone_naabu_test04",
            )

            self.assertEqual(res["tool"], "naabu")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["target"], "example.com")
            self.assertEqual(res["open_ports_count"], 3)
            self.assertEqual(res["unique_port_count"], 3)
            self.assertEqual(
                set(res["open_ports"]),
                {"example.com:80", "example.com:443", "93.184.216.34:8080"},
            )

            with open(os.path.join(tmp, "ports.txt"), "r", encoding="utf-8") as pf:
                saved_ports = [line.strip() for line in pf if line.strip()]
            self.assertEqual(len(saved_ports), 3)

            with open(os.path.join(tmp, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["ports_spec"], "80,443,8080")
            self.assertEqual(meta["duplicate_count"], 1)
            self.assertEqual(meta["invalid_count"], 2)

            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "naabu")
                self.assertNotEqual(call.kwargs.get("stage"), "phase1_discovery")

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool", return_value=(False, "naabu exited 1"))
    def test_05_run_standalone_naabu_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_naabu(
                target="example.com",
                ports="80,443",
                session_dir=tmp,
                scan_id="standalone_naabu_fail05",
            )

            self.assertEqual(res["tool"], "naabu")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["open_ports_count"], 0)
            self.assertEqual(res["open_ports"], [])
            self.assertIn("naabu exited 1", res["error"])

            with open(os.path.join(tmp, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "failed")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_06_api_naabu_endpoint_rejects_unsafe_ports_with_400_without_celery(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987655, username="naabu_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)

            for bad_ports in ("-config /etc/passwd", "99999", "1-65535", "abc"):
                resp = client.post(
                    "/api/tools/naabu",
                    json={"target": "93.184.216.34", "ports": bad_ports},
                )
                self.assertEqual(resp.status_code, 400, f"Expected 400 for ports='{bad_ports}'")
            mock_apply_async.assert_not_called()

            # Valid custom ports should normalize and dispatch cleanly
            mock_task = MagicMock()
            mock_task.id = "task_naabu_valid_06"
            mock_apply_async.return_value = mock_task

            ok_resp = client.post(
                "/api/tools/naabu",
                json={"target": "93.184.216.34", "ports": " 80 , 443 "},
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertEqual(ok_resp.json()["status"], "scheduled")
            mock_apply_async.assert_called_once()
            dispatched_args = mock_apply_async.call_args.kwargs["args"]
            self.assertEqual(dispatched_args[3], {"ports": "80,443"})
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_07_naabu_module_imports_zero_sequential_or_origin_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.naabu_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.origin_recon', "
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
