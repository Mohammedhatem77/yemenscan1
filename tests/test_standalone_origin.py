"""
Phase 7 Unit, SSRF Security, Celery Async, and Isolation Tests for
`core.standalone_tools.origin_standalone` and `POST /api/tools/origin-ip`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import MagicMock, patch

from core.session import get_status
from core.standalone_tools.origin_standalone import (
    detect_waf_presence,
    is_ip_in_cdn,
    run_standalone_origin_recon,
    verify_origin_ip,
)
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import ALLOWED_STANDALONE_TOOLS, celery_run_standalone_tool, dispatch_standalone_tool


class TestStandaloneOriginRecon(unittest.TestCase):
    def test_01_target_validator_supports_origin_and_blocks_ssrf_and_ips(self):
        self.assertIn("origin", ALLOWED_STANDALONE_TOOLS)

        with patch("core.target_validator.is_safe_host_or_ip", return_value=(True, "")):
            self.assertEqual(validate_standalone_target("origin", "https://Example.COM/path"), "example.com")

        # Direct IPs, loopback, private ranges, cloud metadata, and internal pseudo-TLDs must be rejected
        for bad in (
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "93.184.216.34",
            "service.internal",
            "printer.local",
        ):
            with self.assertRaises(TargetValidationError, msg=f"Expected rejection for '{bad}'"):
                validate_standalone_target("origin", bad)

    def test_02_is_ip_in_cdn_and_verify_origin_ip_ssrf_guard(self):
        in_cf, prov_cf = is_ip_in_cdn("104.16.10.5")
        self.assertTrue(in_cf)
        self.assertEqual(prov_cf, "Cloudflare")

        in_pub, prov_pub = is_ip_in_cdn("93.184.216.34")
        self.assertFalse(in_pub)
        self.assertIsNone(prov_pub)

        # SSRF guard inside verify_origin_ip must reject private/metadata IPs without making HTTP calls
        with patch("core.standalone_tools.origin_standalone.requests.get") as mock_get:
            ok_loop, msg_loop = verify_origin_ip("127.0.0.1", "example.com")
            ok_meta, msg_meta = verify_origin_ip("169.254.169.254", "example.com")
            self.assertFalse(ok_loop)
            self.assertFalse(ok_meta)
            self.assertIn("SSRF", msg_loop)
            self.assertIn("SSRF", msg_meta)
            mock_get.assert_not_called()

    @patch("core.standalone_tools.origin_standalone.update_standalone_status")
    @patch("core.standalone_tools.origin_standalone.verify_origin_ip")
    @patch("core.standalone_tools.origin_standalone.find_candidate_origin_ips")
    @patch("core.standalone_tools.origin_standalone.detect_waf_presence")
    @patch("core.standalone_tools.origin_standalone.requests.get")
    @patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, ""))
    def test_03_run_standalone_origin_recon_writes_artifacts_and_isolated_stage(
        self,
        _mock_safe,
        mock_http_get,
        mock_detect_waf,
        mock_find_cands,
        mock_verify_ip,
        mock_status,
    ):
        mock_http_get.return_value = MagicMock(text="<html><title>Example Portal</title></html>")
        mock_detect_waf.return_value = {
            "domain": "example.com",
            "is_behind_waf": True,
            "waf_provider": "Cloudflare",
            "current_ips": ["104.16.10.5"],
            "headers_sample": {"server": "cloudflare"},
        }
        mock_find_cands.return_value = ["93.184.216.34"]
        mock_verify_ip.return_value = (
            True,
            "Server at 93.184.216.34 rendered matching title 'Example Portal'.",
        )

        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_origin_recon(
                domain="Example.COM",
                session_dir=tmp,
                scan_id="standalone_origin_test03",
            )

            self.assertEqual(res["tool"], "origin")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["domain"], "example.com")
            self.assertTrue(res["is_behind_waf"])
            self.assertEqual(res["waf_provider"], "Cloudflare")
            self.assertTrue(res["origin_discovered"])
            self.assertTrue(res["waf_bypassed"])
            self.assertEqual(len(res["verified_origins"]), 1)
            self.assertEqual(res["verified_origins"][0]["origin_ip"], "93.184.216.34")

            with open(os.path.join(tmp, "origin_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertTrue(meta["waf_bypassed"])

            self.assertTrue(os.path.exists(os.path.join(tmp, "origin_recon.json")))
            self.assertGreaterEqual(mock_status.call_count, 3)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "origin")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_04_api_origin_endpoint_dispatches_to_celery_and_blocks_ssrf(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from core.security import get_password_hash
        from database import SessionLocal
        from main import app
        from models.scan import ScanSessions, Targets
        from models.user import User as _User

        db = SessionLocal()
        owner = _User(
            username=f"origin_tester_{uuid.uuid4().hex[:8]}",
            email=f"origin_tester_{uuid.uuid4().hex[:8]}@example.test",
            hashed_password=get_password_hash("OriginTest!2026"),
            role="user",
            is_active=True,
        )
        db.add(owner)
        db.commit()
        db.refresh(owner)
        app.dependency_overrides[get_current_user] = lambda: owner
        created_scan_id = None
        try:
            client = TestClient(app)

            # SSRF / loopback / private targets rejected immediately with HTTP 400
            for bad_dom in ("127.0.0.1", "localhost", "169.254.169.254", "internal.local"):
                resp = client.post("/api/tools/origin-ip", json={"domain": bad_dom})
                self.assertEqual(resp.status_code, 400, f"Expected 400 for domain='{bad_dom}'")
            mock_apply_async.assert_not_called()

            # Valid public domain schedules asynchronously in Celery
            mock_task = MagicMock()
            mock_task.id = "task_origin_04"
            mock_apply_async.return_value = mock_task

            with patch("core.target_validator.is_safe_host_or_ip", return_value=(True, "")):
                ok_resp = client.post("/api/tools/origin-ip", json={"domain": "example.com"})
            self.assertEqual(ok_resp.status_code, 200)
            data = ok_resp.json()
            created_scan_id = data.get("scan_id")
            self.assertEqual(data["status"], "scheduled")
            self.assertEqual(data["tool"], "origin")
            self.assertTrue(data["scan_id"].startswith("standalone_origin_"))
            mock_apply_async.assert_called_once()
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            if created_scan_id:
                import shutil
                from core.session import get_session_dir
                shutil.rmtree(get_session_dir(created_scan_id), ignore_errors=True)
            try:
                db.query(ScanSessions).filter(ScanSessions.owner_id == owner.id).delete(synchronize_session=False)
                db.query(Targets).filter(Targets.owner_id == owner.id).delete(synchronize_session=False)
                db.query(_User).filter(_User.id == owner.id).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    @patch("core.tasks.is_celery_broker_reachable", return_value=False)
    @patch("core.standalone_tools.origin_standalone.run_standalone_origin_recon")
    def test_05_api_origin_returns_503_when_broker_down_and_never_runs_in_fastapi(
        self,
        mock_run_origin,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from core.security import get_password_hash
        from database import SessionLocal
        from main import app
        from models.scan import ScanSessions, Targets
        from models.user import User as _User

        db = SessionLocal()
        owner = _User(
            username=f"origin_503_{uuid.uuid4().hex[:8]}",
            email=f"origin_503_{uuid.uuid4().hex[:8]}@example.test",
            hashed_password=get_password_hash("OriginTest!2026"),
            role="user",
            is_active=True,
        )
        db.add(owner)
        db.commit()
        db.refresh(owner)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            with patch("core.target_validator.is_safe_host_or_ip", return_value=(True, "")):
                resp = client.post("/api/tools/origin-ip", json={"domain": "example.com"})
            self.assertEqual(resp.status_code, 503)
            mock_run_origin.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            try:
                import shutil
                from core.session import get_session_dir
                for srow in db.query(ScanSessions.scan_id).filter(ScanSessions.owner_id == owner.id).all():
                    shutil.rmtree(get_session_dir(srow[0]), ignore_errors=True)
                db.query(ScanSessions).filter(ScanSessions.owner_id == owner.id).delete(synchronize_session=False)
                db.query(Targets).filter(Targets.owner_id == owner.id).delete(synchronize_session=False)
                db.query(_User).filter(_User.id == owner.id).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    @patch("core.standalone_tools.origin_standalone.verify_origin_ip", return_value=(False, "no match"))
    @patch("core.standalone_tools.origin_standalone.find_candidate_origin_ips", return_value=[])
    @patch("core.standalone_tools.origin_standalone.detect_waf_presence")
    @patch("core.standalone_tools.origin_standalone.requests.get")
    @patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, ""))
    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    def test_06_celery_task_executes_isolated_origin_and_completes_status(
        self,
        _mock_tv_safe,
        _mock_orig_safe,
        mock_get,
        mock_detect_waf,
        _mock_cands,
        _mock_verify,
    ):
        mock_get.return_value = MagicMock(text="<html><title>Direct</title></html>")
        mock_detect_waf.return_value = {
            "domain": "example.com",
            "is_behind_waf": False,
            "waf_provider": "None detected",
            "current_ips": ["93.184.216.34"],
            "headers_sample": {},
        }

        from core.security import get_password_hash
        from database import SessionLocal
        from models.scan import ScanSessions, Targets
        from models.user import User as _User

        db = SessionLocal()
        owner = _User(
            username=f"origin_06_{uuid.uuid4().hex[:8]}",
            email=f"origin_06_{uuid.uuid4().hex[:8]}@example.test",
            hashed_password=get_password_hash("OriginTest!2026"),
            role="user",
            is_active=True,
        )
        db.add(owner)
        db.commit()
        db.refresh(owner)
        scan_id = None
        try:
            with patch("core.tasks.is_celery_broker_reachable", return_value=True), \
                 patch("core.tasks.celery_run_standalone_tool.apply_async"):
                disp = dispatch_standalone_tool("origin", "example.com", owner_id=owner.id)
                scan_id = disp["scan_id"]

            result = celery_run_standalone_tool(scan_id, "origin", "example.com")
            self.assertEqual(result["tool"], "origin")
            self.assertEqual(result["status"], "success")

            status = get_status(scan_id)
            self.assertEqual(status["status"], "completed")
            self.assertEqual(status["current_stage"], "completed")
            self.assertTrue(status["is_completed"])
            self.assertEqual(status["results"]["domain"], "example.com")
        finally:
            if scan_id:
                import shutil
                from core.session import get_session_dir
                shutil.rmtree(get_session_dir(scan_id), ignore_errors=True)
            try:
                db.query(ScanSessions).filter(ScanSessions.owner_id == owner.id).delete(synchronize_session=False)
                db.query(Targets).filter(Targets.owner_id == owner.id).delete(synchronize_session=False)
                db.query(_User).filter(_User.id == owner.id).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    def test_07_origin_module_imports_zero_sequential_or_legacy_origin_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.origin_standalone; "
            "forbidden = ["
            "'core.origin_recon', "
            "'core.scope_classifier', "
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

    def test_08_expanded_passive_waf_detection_and_hardened_verify(self):
        in_cf6, prov_cf6 = is_ip_in_cdn("2606:4700:4700::1111")
        self.assertTrue(in_cf6)
        self.assertEqual(prov_cf6, "Cloudflare")

        with patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, "")), \
             patch("core.standalone_tools.origin_standalone.resolve_domain_ips", return_value=["203.0.113.10"]), \
             patch("socket.gethostbyname_ex", side_effect=OSError("no dns")), \
             patch("core.standalone_tools.origin_standalone.requests.get") as mock_get:
            mock_get.return_value = MagicMock(headers={"x-azure-ref": "0xyz", "server": "Microsoft-Azure"})
            res_az = detect_waf_presence("example.com")
            self.assertTrue(res_az["is_behind_waf"])
            self.assertTrue(res_az["waf_detected"])
            self.assertEqual(res_az["waf_provider"], "Azure Front Door / WAF")

            mock_get.return_value = MagicMock(headers={"server": "Apache mod_security"})
            res_mod = detect_waf_presence("example.com")
            self.assertTrue(res_mod["waf_detected"])
            self.assertEqual(res_mod["waf_provider"], "ModSecurity")

        with patch("core.standalone_tools.origin_standalone.requests.get") as mock_get:
            mock_get.return_value = MagicMock(
                status_code=200,
                text="<html><title>Welcome to nginx!</title><body>" + ("x" * 300) + "</body></html>",
            )
            ok_gen, _ = verify_origin_ip("93.184.216.34", "example.com", baseline_title="Example Portal")
            self.assertFalse(ok_gen)


if __name__ == "__main__":
    unittest.main()
