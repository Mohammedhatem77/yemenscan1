"""
Phase 8 Decoupling Tests:
Verifies that `core.tasks` and standalone Nuclei execution are completely
decoupled from `core.execution_engine`, `core.pipeline`, and `stage1/2/3`,
and that `core.execution_engine` now exclusively serves sequential scans.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from core.session import get_status
from core.tasks import celery_run_standalone_tool, dispatch_standalone_tool


class TestStandaloneTasksDecoupling(unittest.TestCase):
    def test_01_importing_core_tasks_loads_zero_sequential_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.tasks; "
            "forbidden = ["
            "'core.pipeline', "
            "'core.execution_engine', "
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.sequential_execution_planner'"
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
        self.assertEqual(proc.stdout.strip(), "[]", f"Forbidden imports loaded by core.tasks: {proc.stdout}")

    def test_02_importing_standalone_tools_package_loads_zero_sequential_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools; "
            "forbidden = ["
            "'core.pipeline', "
            "'core.execution_engine', "
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.origin_recon', "
            "'core.scope_classifier', "
            "'core.security_scan_planner', "
            "'core.sequential_execution_planner'"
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
        self.assertEqual(
            proc.stdout.strip(),
            "[]",
            f"Forbidden imports loaded by core.standalone_tools: {proc.stdout}",
        )

    @patch("core.nuclei_standalone.run_catalog_nuclei_scan")
    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    def test_03_celery_standalone_nuclei_catalog_calls_nuclei_standalone_directly(
        self,
        _mock_safe,
        mock_catalog_scan,
    ):
        mock_catalog_scan.return_value = {
            "tool": "nuclei",
            "status": "success",
            "scan_id": "placeholder",
            "target_url": "https://example.com",
            "total_findings": 0,
            "findings": [],
        }

        with patch("core.tasks.is_celery_broker_reachable", return_value=True), \
             patch("core.tasks.celery_run_standalone_tool.apply_async"):
            disp = dispatch_standalone_tool(
                "nuclei",
                "https://example.com",
                options={"profile": "independent_catalog"},
            )
            scan_id = disp["scan_id"]

        res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            options={"profile": "independent_catalog"},
        )
        self.assertEqual(res["status"], "success")
        mock_catalog_scan.assert_called_once()
        self.assertEqual(mock_catalog_scan.call_args.kwargs["scan_id"], scan_id)

        status = get_status(scan_id)
        self.assertEqual(status["status"], "completed")
        self.assertTrue(status["is_completed"])

    @patch("core.nuclei_standalone.run_standalone_nuclei", return_value=[])
    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    def test_04_celery_standalone_nuclei_legacy_calls_nuclei_standalone_directly(
        self,
        _mock_safe,
        mock_legacy_nuclei,
    ):
        with patch("core.tasks.is_celery_broker_reachable", return_value=True), \
             patch("core.tasks.celery_run_standalone_tool.apply_async"):
            disp = dispatch_standalone_tool(
                "nuclei",
                "https://example.com",
                options={"severity": "high", "category": "cves"},
            )
            scan_id = disp["scan_id"]

        res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            options={"severity": "high", "category": "cves"},
        )
        self.assertEqual(res["tool"], "nuclei")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["total_findings"], 0)
        mock_legacy_nuclei.assert_called_once_with(
            target_url="https://example.com",
            category="cves",
            severity="high",
            tags=None,
        )

    def test_05_execution_engine_is_exclusively_sequential(self):
        import core.execution_engine as ee

        # Sequential pipeline functions MUST remain intact
        for seq_fn in (
            "run_stage1_pipeline",
            "run_stage2_pipeline",
            "run_stage3_pipeline",
            "run_tool_in_session",
        ):
            self.assertTrue(hasattr(ee, seq_fn), f"Missing sequential function {seq_fn}")

        # Legacy standalone wrappers & readiness duplicate MUST be removed
        for removed_fn in (
            "run_standalone_subfinder",
            "run_standalone_naabu",
            "run_standalone_httpx",
            "run_standalone_kiterunner",
            "run_standalone_nuclei",
            "run_standalone_wapiti",
            "get_tools_readiness_status",
        ):
            self.assertFalse(
                hasattr(ee, removed_fn),
                f"Legacy standalone wrapper '{removed_fn}' still exists in core.execution_engine",
            )


if __name__ == "__main__":
    unittest.main()
