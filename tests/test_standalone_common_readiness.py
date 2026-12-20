"""
Phase 1 Unit & Isolation Tests for `core.standalone_tools.common`
and `GET /api/tools/status` real Docker image readiness inspection.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.standalone_tools import (
    HTTPX_DOCKER_IMAGE,
    KITERUNNER_DOCKER_IMAGE,
    NAABU_DOCKER_IMAGE,
    NUCLEI_DOCKER_IMAGE,
    SUBFINDER_DOCKER_IMAGE,
    WAPITI_DOCKER_IMAGE,
    clear_readiness_cache,
    get_tools_readiness_status,
    resolve_standalone_work_dir,
    update_standalone_status,
)


class TestStandaloneCommonReadiness(unittest.TestCase):
    def setUp(self):
        clear_readiness_cache()

    def tearDown(self):
        clear_readiness_cache()

    @patch("core.standalone_tools.common.is_docker_available", return_value=True)
    @patch("core.standalone_tools.common.subprocess.run")
    def test_01_all_six_images_present_returns_healthy(self, mock_run, _mock_docker):
        mock_run.return_value = MagicMock(returncode=0)

        res = get_tools_readiness_status()

        self.assertEqual(res["status"], "healthy")
        self.assertTrue(res["docker_available"])
        self.assertEqual(res["tools_count"], 6)
        self.assertEqual(res["ready_tools_count"], 6)
        self.assertEqual(res["missing_images"], [])
        self.assertEqual(res["engine"], "Docker Engine (yemenscan_prod)")

        expected_images = {
            "subfinder": SUBFINDER_DOCKER_IMAGE,
            "naabu": NAABU_DOCKER_IMAGE,
            "httpx": HTTPX_DOCKER_IMAGE,
            "kiterunner": KITERUNNER_DOCKER_IMAGE,
            "nuclei": NUCLEI_DOCKER_IMAGE,
            "wapiti": WAPITI_DOCKER_IMAGE,
        }
        self.assertEqual(set(res["tools"].keys()), set(expected_images.keys()))
        for key, image in expected_images.items():
            tool = res["tools"][key]
            self.assertEqual(tool["docker_image"], image)
            self.assertTrue(tool["image_present"])
            self.assertTrue(tool["ready"])
            self.assertIn("name", tool)
            self.assertIn("type", tool)

        self.assertEqual(mock_run.call_count, 6)

    @patch("core.standalone_tools.common.is_docker_available", return_value=True)
    @patch("core.standalone_tools.common.subprocess.run")
    def test_02_missing_single_image_marks_degraded_accurately(self, mock_run, _mock_docker):
        def fake_inspect(cmd, **_kwargs):
            image_arg = cmd[-1]
            return MagicMock(returncode=1 if image_arg == WAPITI_DOCKER_IMAGE else 0)

        mock_run.side_effect = fake_inspect

        res = get_tools_readiness_status()

        self.assertEqual(res["status"], "degraded")
        self.assertTrue(res["docker_available"])
        self.assertEqual(res["tools_count"], 6)
        self.assertEqual(res["ready_tools_count"], 5)
        self.assertEqual(res["missing_images"], [WAPITI_DOCKER_IMAGE])
        self.assertFalse(res["tools"]["wapiti"]["image_present"])
        self.assertFalse(res["tools"]["wapiti"]["ready"])
        for other in ("subfinder", "naabu", "httpx", "kiterunner", "nuclei"):
            self.assertTrue(res["tools"][other]["image_present"])
            self.assertTrue(res["tools"][other]["ready"])

    @patch("core.standalone_tools.common.is_docker_available", return_value=False)
    @patch("core.standalone_tools.common.subprocess.run")
    def test_03_docker_unavailable_marks_all_tools_not_ready(self, mock_run, _mock_docker):
        res = get_tools_readiness_status()

        self.assertEqual(res["status"], "degraded")
        self.assertFalse(res["docker_available"])
        self.assertEqual(res["tools_count"], 6)
        self.assertEqual(res["ready_tools_count"], 0)
        self.assertEqual(len(res["missing_images"]), 6)
        self.assertEqual(res["engine"], "Host Process Fallback")
        mock_run.assert_not_called()
        for tool in res["tools"].values():
            self.assertFalse(tool["image_present"])
            self.assertFalse(tool["ready"])

    @patch("core.standalone_tools.common.is_docker_available", return_value=True)
    @patch("core.standalone_tools.common.subprocess.run")
    def test_04_readiness_cache_prevents_repeated_docker_inspect(self, mock_run, _mock_docker):
        mock_run.return_value = MagicMock(returncode=0)

        first = get_tools_readiness_status()
        second = get_tools_readiness_status()
        self.assertEqual(first["status"], "healthy")
        self.assertEqual(second["status"], "healthy")
        self.assertEqual(mock_run.call_count, 6)

        third = get_tools_readiness_status(force_refresh=True)
        self.assertEqual(third["status"], "healthy")
        self.assertEqual(mock_run.call_count, 12)

    @patch("core.standalone_tools.common.update_status")
    def test_05_update_standalone_status_blocks_sequential_stage_names(self, mock_update):
        update_standalone_status(
            "standalone_subfinder_test1",
            "subfinder",
            status="running",
            progress=40,
            log_message="Running standalone subfinder",
        )
        mock_update.assert_called_once()
        kwargs = mock_update.call_args.kwargs
        self.assertEqual(kwargs["stage"], "running_subfinder")
        self.assertEqual(kwargs["tool"], "subfinder")

        mock_update.reset_mock()
        update_standalone_status(
            "standalone_wapiti_test2",
            "wapiti",
            status="running",
            stage="phase3_vulnerabilities",
            progress=55,
        )
        self.assertEqual(mock_update.call_args.kwargs["stage"], "running_wapiti")

        mock_update.reset_mock()
        update_standalone_status(None, "subfinder", status="running")
        mock_update.assert_not_called()

    def test_06_resolve_standalone_work_dir_creates_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            target_dir = os.path.join(tmp, "custom_run")
            run_id, work_dir = resolve_standalone_work_dir(
                "Subfinder",
                session_dir=target_dir,
                scan_id="scan_test_123",
            )
            self.assertEqual(run_id, "scan_test_123")
            self.assertEqual(work_dir, target_dir)
            self.assertTrue(os.path.isdir(work_dir))

    def test_07_common_module_imports_zero_sequential_modules(self):
        """
        Verifies in a clean Python subprocess that importing `core.standalone_tools`
        never pulls in any sequential pipeline or hybrid execution_engine module.
        """
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools; "
            "import core.standalone_tools.common; "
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
        self.assertEqual(proc.stdout.strip(), "[]", f"Forbidden imports pulled in: {proc.stdout}")

    @patch("routers.standalone.hub_router.get_tools_readiness_status")
    def test_08_api_tools_status_uses_isolated_readiness_function(self, mock_readiness):
        from fastapi.testclient import TestClient
        from main import app

        mock_readiness.return_value = {
            "status": "degraded",
            "docker_available": True,
            "tools_count": 6,
            "ready_tools_count": 5,
            "missing_images": [WAPITI_DOCKER_IMAGE],
            "tools": {"wapiti": {"ready": False, "image_present": False}},
            "engine": "Docker Engine (yemenscan_prod)",
        }

        client = TestClient(app)
        resp = client.get("/api/tools/status")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "degraded")
        self.assertEqual(body["ready_tools_count"], 5)
        self.assertEqual(body["missing_images"], [WAPITI_DOCKER_IMAGE])
        mock_readiness.assert_called_once()


if __name__ == "__main__":
    unittest.main()
