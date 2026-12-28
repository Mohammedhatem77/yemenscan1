"""
Phase 7 Unit, SSRF Security, Celery Async, and Isolation Tests for
`core.standalone_tools.origin_standalone` and `POST /api/tools/origin-ip`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import MagicMock, patch

from core.session import get_status
from core.standalone_tools.origin_standalone import (
    COMMON_DIRECT_SUBDOMAINS,
    _CANARY_HOST_HEADER,
    _classify_subdomain_cname,
    _parse_dns_answer_packet,
    _safe_http_get_domain,
    detect_waf_presence,
    find_candidate_origin_ips,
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

    @patch("core.standalone_tools.origin_standalone.update_standalone_status")
    @patch("core.standalone_tools.origin_standalone.requests.get")
    @patch("core.standalone_tools.origin_standalone.resolve_domain_ips")
    @patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, ""))
    def test_08_waf_protected_zero_origins_returns_full_audit_evidence(
        self,
        _mock_safe,
        mock_resolve,
        mock_http_get,
        _mock_status,
    ):
        def fake_resolve(host):
            if host == "protected.example.com":
                return ["104.16.10.5"]
            if host == "staging.protected.example.com":
                return ["108.162.209.98"]
            return []

        mock_resolve.side_effect = fake_resolve
        mock_http_get.return_value = MagicMock(
            text="<html><title>Protected</title></html>",
            headers={"server": "cloudflare"},
        )

        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_origin_recon(
                domain="protected.example.com",
                session_dir=tmp,
                scan_id="standalone_origin_test08",
            )

            self.assertEqual(res["diagnosis_status"], "waf_protected_no_leak")
            self.assertTrue(res["is_behind_waf"])
            self.assertEqual(res["waf_provider"], "Cloudflare")
            self.assertEqual(res["waf_detection_method"], "dns_cidr")
            self.assertIn("104.16.10.5", res["waf_detection_evidence"])
            self.assertIn("Cloudflare", res["waf_detection_evidence"])
            self.assertEqual(res["checked_subdomains_count"], len(COMMON_DIRECT_SUBDOMAINS))
            self.assertEqual(res["candidates"], [])
            self.assertEqual(res["verified_origins"], [])
            self.assertEqual(
                res["filtered_cdn_ips"],
                [
                    {
                        "subdomain": "staging.protected.example.com",
                        "ip": "108.162.209.98",
                        "provider": "Cloudflare",
                    }
                ],
            )

            with open(os.path.join(tmp, "origin_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["diagnosis_status"], "waf_protected_no_leak")
            self.assertEqual(meta["filtered_cdn_ips_count"], 1)
            self.assertEqual(meta["checked_subdomains_count"], len(COMMON_DIRECT_SUBDOMAINS))

    @patch("core.standalone_tools.origin_standalone.update_standalone_status")
    @patch("core.standalone_tools.origin_standalone.requests.get")
    @patch("core.standalone_tools.origin_standalone.resolve_domain_ips")
    @patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, ""))
    def test_09_direct_server_zero_subdomains_returns_direct_diagnosis(
        self,
        _mock_safe,
        mock_resolve,
        mock_http_get,
        _mock_status,
    ):
        mock_resolve.side_effect = lambda host: ["93.184.216.34"] if host == "direct.example.com" else []
        mock_http_get.return_value = MagicMock(
            text="<html><title>Direct App</title></html>",
            headers={"server": "nginx"},
        )

        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_origin_recon(
                domain="direct.example.com",
                session_dir=tmp,
                scan_id="standalone_origin_test09",
            )

            self.assertEqual(res["diagnosis_status"], "direct_no_exposed_subdomains")
            self.assertFalse(res["is_behind_waf"])
            self.assertEqual(res["waf_detection_method"], "none")
            self.assertIn("93.184.216.34", res["waf_detection_evidence"])
            self.assertEqual(res["current_ips"], ["93.184.216.34"])
            self.assertEqual(res["checked_subdomains_count"], len(COMMON_DIRECT_SUBDOMAINS))
            self.assertEqual(res["filtered_cdn_ips"], [])
            self.assertEqual(res["verified_origins"], [])

    @patch("core.standalone_tools.origin_standalone.requests.get")
    def test_10_verify_origin_ip_disables_redirects_and_blocks_catchall_and_reflection_fps(
        self,
        mock_get,
    ):
        # 1. Generic default Nginx welcome page (>200 bytes, 200 OK) -> MUST be rejected
        default_nginx_html = "<html><head><title>Welcome to nginx!</title></head>" + ("x" * 300) + "</html>"
        mock_get.return_value = MagicMock(status_code=200, text=default_nginx_html)
        ok_def, _ = verify_origin_ip("93.184.216.34", "example.com")
        self.assertFalse(ok_def)
        for call in mock_get.call_args_list:
            self.assertFalse(call.kwargs.get("allow_redirects", True))

        # 2. Catch-all shared webmail/panel returning identical 200 OK (>200 bytes) for target AND canary -> REJECTED
        mock_get.reset_mock()
        generic_panel = "<html><head><title>Webmail Login</title></head><body>" + ("a" * 300) + "</body></html>"
        mock_get.return_value = MagicMock(status_code=200, text=generic_panel)
        ok_catchall, _ = verify_origin_ip("93.184.216.34", "example.com", baseline_title="Official Bank Portal")
        self.assertFalse(ok_catchall)

        # 3. Host-header reflection (server echoes whatever Host header was sent) -> REJECTED
        mock_get.reset_mock()

        def echo_host_side_effect(_url, **kwargs):
            sent_host = (kwargs.get("headers") or {}).get("Host", "")
            return MagicMock(
                status_code=200,
                text=f"<html><body>Unknown virtual host: {sent_host} " + ("z" * 240) + "</body></html>",
            )

        mock_get.side_effect = echo_host_side_effect
        ok_reflect, _ = verify_origin_ip("93.184.216.34", "example.com")
        self.assertFalse(ok_reflect)

        # 4. Genuine VirtualHost routing: 200 OK for example.com vs 404 for negative canary -> CONFIRMED
        mock_get.reset_mock()

        def vhost_routed_side_effect(_url, **kwargs):
            sent_host = (kwargs.get("headers") or {}).get("Host", "")
            if sent_host == _CANARY_HOST_HEADER:
                return MagicMock(status_code=404, text="Not Found")
            return MagicMock(
                status_code=200,
                text="<html><body>SPA App Shell " + ("s" * 260) + "</body></html>",
            )

        mock_get.side_effect = vhost_routed_side_effect
        ok_vhost, evidence = verify_origin_ip("93.184.216.34", "example.com")
        self.assertTrue(ok_vhost)
        self.assertIn("VirtualHost", evidence)

    @patch("core.standalone_tools.origin_standalone.requests.get")
    def test_11_safe_http_get_domain_blocks_redirect_to_internal_metadata_ssrf(self, mock_get):
        # First hop returns a malicious 302 redirect to AWS/Cloud metadata IP
        mock_get.return_value = MagicMock(
            status_code=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            text="",
        )
        with patch(
            "core.standalone_tools.origin_standalone.is_safe_host_or_ip",
            side_effect=lambda h: (False, "SSRF blocked") if h == "169.254.169.254" else (True, ""),
        ):
            resp = _safe_http_get_domain("https://example.com")

        self.assertIsNone(resp)
        # Must NEVER perform a second request to 169.254.169.254
        self.assertEqual(mock_get.call_count, 1)
        self.assertFalse(mock_get.call_args.kwargs.get("allow_redirects", True))

    @patch("core.standalone_tools.origin_standalone._is_ip_associated_with_cloud_saas", return_value=False)
    @patch("core.standalone_tools.origin_standalone._query_dns_records")
    @patch("core.standalone_tools.origin_standalone.resolve_domain_ips")
    @patch("core.standalone_tools.origin_standalone.socket.gethostbyname_ex")
    def test_12_cloud_vm_cname_preserved_and_spf_leak_sources_attributed(
        self,
        mock_gethost_ex,
        mock_resolve,
        mock_dns_query,
        _mock_saas_ptr,
    ):
        # Expanded CDN CIDR checks: Vercel Edge & Sucuri
        self.assertEqual(is_ip_in_cdn("216.198.79.65"), (True, "Vercel Edge"))
        self.assertEqual(is_ip_in_cdn("192.88.134.10"), (True, "Sucuri"))

        def fake_cname(fqdn):
            if fqdn == "origin.company.com":
                # AWS EC2 dedicated compute VM -> MUST stay in_scope!
                return ("ec2-65-61-137-117.compute-1.amazonaws.com", ["origin.company.com"], ["65.61.137.117"])
            if fqdn == "admin.company.com":
                return ("cname.vercel-dns.com", ["admin.company.com"], ["76.76.21.21"])
            if fqdn == "dev.company.com":
                return ("shops.myshopify.com", ["dev.company.com"], ["23.227.38.65"])
            raise OSError("NXDOMAIN")

        mock_gethost_ex.side_effect = fake_cname
        self.assertEqual(_classify_subdomain_cname("origin.company.com")[0], "in_scope")
        self.assertEqual(_classify_subdomain_cname("admin.company.com")[0], "cdn")
        self.assertEqual(_classify_subdomain_cname("dev.company.com")[0], "saas")

        def fake_resolve(host):
            if host == "origin.company.com":
                return ["65.61.137.117"]
            if host == "admin.company.com":
                return ["76.76.21.21"]
            if host == "dev.company.com":
                return ["23.227.38.65"]
            return []

        mock_resolve.side_effect = fake_resolve
        mock_dns_query.side_effect = lambda _dom, qtype, **_kw: (
            ["v=spf1 ip4:93.184.216.34 include:_spf.google.com ~all"] if qtype == 16 else []
        )

        diag = {}
        cands = find_candidate_origin_ips("company.com", diagnostics=diag)
        self.assertEqual(cands, ["65.61.137.117", "93.184.216.34"])
        self.assertEqual(diag["candidate_sources"]["65.61.137.117"], ["origin.company.com"])
        self.assertEqual(
            diag["candidate_sources"]["93.184.216.34"],
            ["SPF TXT (ip4:93.184.216.34)"],
        )
        self.assertTrue(any(item["subdomain"] == "admin.company.com" for item in diag["filtered_cdn_ips"]))
        self.assertTrue(any(item["subdomain"] == "dev.company.com" for item in diag["filtered_saas_ips"]))

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.ingest_vulnerabilities")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_13_save_to_db_persists_origin_assets_and_waf_bypass_finding(
        self,
        mock_create_sess,
        mock_save_assets,
        mock_ingest_vulns,
        mock_complete_sess,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987659, username="origin_db_tester", role="analyst", is_active=True)
        fake_db = MagicMock()
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: fake_db
        try:
            client = TestClient(app)
            payload = {
                "tool": "origin",
                "target": "https://example.com",
                "results": {
                    "tool": "origin",
                    "domain": "example.com",
                    "is_behind_waf": True,
                    "waf_provider": "Cloudflare",
                    "waf_bypassed": True,
                    "diagnosis_status": "waf_bypassed",
                    "verified_origins": [
                        {
                            "origin_ip": "198.51.100.42",
                            "confidence": "HIGH",
                            "evidence": "Server at 198.51.100.42 rendered matching title 'Example'.",
                            "leak_sources": ["ftp.example.com", "SPF TXT (ip4:198.51.100.42)"],
                        }
                    ],
                },
            }
            resp = client.post("/api/tools/save-to-db", json=payload)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], "success")

            mock_create_sess.assert_called_once()
            mock_save_assets.assert_called_once()
            saved_assets_arg = mock_save_assets.call_args.args[2]
            self.assertEqual(len(saved_assets_arg), 1)
            self.assertEqual(saved_assets_arg[0]["url"], "http://198.51.100.42")
            self.assertIn("ftp.example.com", saved_assets_arg[0]["tech"])

            mock_ingest_vulns.assert_called_once()
            saved_vulns_arg = mock_ingest_vulns.call_args.args[2]
            self.assertEqual(len(saved_vulns_arg), 1)
            self.assertEqual(saved_vulns_arg[0]["severity"], "High")
            self.assertEqual(saved_vulns_arg[0]["cwe_id"], "CWE-200")
            mock_complete_sess.assert_called_once()
            passed_stats = mock_complete_sess.call_args.kwargs.get("stats_summary")
            self.assertIsInstance(passed_stats, dict)
            self.assertEqual(passed_stats["tool"], "origin")
            self.assertEqual(passed_stats["total_assets"], 1)
            self.assertTrue(passed_stats["waf_bypassed"])
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    @patch("core.standalone_tools.origin_standalone.requests.get")
    def test_14_verify_origin_ip_follows_pinned_same_origin_redirect_and_blocks_cross_host_ssrf(
        self,
        mock_get,
    ):
        # 1. Same-origin relative path redirect `/` -> `/index.jsp` pinned strictly to candidate_ip
        called_urls = []

        def same_origin_redirect_side_effect(url, **kwargs):
            called_urls.append(url)
            self.assertFalse(kwargs.get("allow_redirects", True))
            if url == "https://93.184.216.34":
                return MagicMock(status_code=302, headers={"Location": "/index.jsp"}, text="")
            if url == "https://93.184.216.34/index.jsp":
                return MagicMock(
                    status_code=200,
                    headers={},
                    text="<html><head><title>Altoro Mutual</title></head><body>Home</body></html>",
                )
            return MagicMock(status_code=404, headers={}, text="Not Found")

        mock_get.side_effect = same_origin_redirect_side_effect
        ok, evidence = verify_origin_ip("93.184.216.34", "testfire.net", baseline_title="Altoro Mutual")
        self.assertTrue(ok)
        self.assertIn("Altoro Mutual", evidence)
        self.assertEqual(called_urls, ["https://93.184.216.34", "https://93.184.216.34/index.jsp"])

        # 2. Malicious redirect to internal metadata IP or different host MUST NOT be followed
        mock_get.reset_mock()
        evil_urls = []

        def ssrf_redirect_side_effect(url, **_kwargs):
            evil_urls.append(url)
            return MagicMock(
                status_code=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                text="",
            )

        mock_get.side_effect = ssrf_redirect_side_effect
        ok_ssrf, _ = verify_origin_ip("93.184.216.34", "testfire.net", baseline_title="Altoro Mutual")
        self.assertFalse(ok_ssrf)
        self.assertTrue(all("169.254.169.254" not in u for u in evil_urls))

    def test_15_dns_parser_handles_tc_truncation_servfail_nxdomain_and_txt_spf(self):
        txid = 0x1234

        # TC (Truncated bit 0x0200) -> signals caller to fall back to DNS-over-TCP
        tc_pkt = struct.pack("!HHHHHH", txid, 0x8380, 1, 0, 0, 0)
        self.assertEqual(_parse_dns_answer_packet(tc_pkt, txid, 16), ("truncated", []))

        # SERVFAIL (RCODE=2) -> signals caller to fail over to next nameserver
        servfail_pkt = struct.pack("!HHHHHH", txid, 0x8182, 1, 0, 0, 0)
        self.assertEqual(_parse_dns_answer_packet(servfail_pkt, txid, 16), ("retry", []))

        # NXDOMAIN (RCODE=3) -> authoritative non-existence, no failover needed
        nx_pkt = struct.pack("!HHHHHH", txid, 0x8183, 1, 0, 0, 0)
        self.assertEqual(_parse_dns_answer_packet(nx_pkt, txid, 16), ("ok", []))

        # Valid TXT response carrying SPF record
        qname = b"\x07example\x03com\x00"
        question = qname + struct.pack("!HH", 16, 1)
        spf_bytes = b"v=spf1 ip4:93.184.216.34 ~all"
        rdata = bytes([len(spf_bytes)]) + spf_bytes
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 300, len(rdata)) + rdata
        ok_pkt = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + answer
        status, recs = _parse_dns_answer_packet(ok_pkt, txid, 16)
        self.assertEqual(status, "ok")
        self.assertEqual(recs, ["v=spf1 ip4:93.184.216.34 ~all"])

    @patch("core.standalone_tools.origin_standalone._probe_candidate_ip_http")
    def test_16_negative_canary_sends_canary_sni_and_dead_host_not_reprobed(self, mock_probe):
        # Verify Negative Host Canary uses sni_hostname=_CANARY_HOST_HEADER (not target clean_dom)
        def probe_side_effect(proto, candidate_ip, host_header, sni_hostname, **_kw):
            if host_header == _CANARY_HOST_HEADER:
                return MagicMock(status_code=404), "Not Found"
            return MagicMock(status_code=200), "<html><body>SPA Shell " + ("x" * 240) + "</body></html>"

        mock_probe.side_effect = probe_side_effect
        ok, _ = verify_origin_ip("93.184.216.34", "example.com")
        self.assertTrue(ok)
        canary_calls = [
            c for c in mock_probe.call_args_list
            if c.kwargs.get("host_header") == _CANARY_HOST_HEADER
        ]
        self.assertEqual(len(canary_calls), 1)
        self.assertEqual(canary_calls[0].kwargs.get("sni_hostname"), _CANARY_HOST_HEADER)

        # Verify run_standalone_origin_recon does NOT re-probe HTTP when detect_waf_presence already attempted it
        with patch("core.standalone_tools.origin_standalone.is_safe_host_or_ip", return_value=(True, "")), \
             patch("core.standalone_tools.origin_standalone.update_standalone_status"), \
             patch("core.standalone_tools.origin_standalone.find_candidate_origin_ips", return_value=[]), \
             patch("core.standalone_tools.origin_standalone._safe_http_get_domain") as mock_safe_get, \
             patch(
                 "core.standalone_tools.origin_standalone.detect_waf_presence",
                 return_value={
                     "domain": "deadhost.example.com",
                     "is_behind_waf": False,
                     "waf_provider": "None detected",
                     "waf_detection_method": "none",
                     "waf_detection_evidence": "no waf",
                     "baseline_title": None,
                     "http_probe_attempted": True,
                     "current_ips": ["93.184.216.34"],
                     "headers_sample": {},
                 },
             ):
            with tempfile.TemporaryDirectory() as tmp:
                run_standalone_origin_recon(
                    domain="deadhost.example.com",
                    session_dir=tmp,
                    scan_id="standalone_origin_test16",
                )
            mock_safe_get.assert_not_called()

    def test_17_expanded_passive_waf_detection_and_hardened_verify(self):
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
