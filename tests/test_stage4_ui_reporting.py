import os
import sys
import json
import tempfile
import unittest
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from fastapi.testclient import TestClient
from main import app, get_session_dir
from core.dependencies import get_current_user
from models.user import User


class TestStage4UiReporting(unittest.TestCase):
    """
    Unit test suite for Phase 4:
    - /api/scan/{scan_id}/status exposes waf_bypass intelligence.
    - /api/scan/{scan_id}/vulnerabilities includes waf_bypass and tags origin findings.
    - /api/scan/{scan_id}/export/json contains waf_bypass section.
    - templates/index.html includes UI metric card and badges for WAF & Origin Recon.
    """

    OWNER_ID = 424242

    def _as(self, user_id, role="analyst"):
        """Authenticate requests as an in-memory user (no weakening of ownership checks)."""
        u = User(id=user_id, username=f"u{user_id}", role=role, is_active=True)
        app.dependency_overrides[get_current_user] = lambda: u

    def setUp(self):
        self.client = TestClient(app)
        self._as(self.OWNER_ID)
        self.test_scan_id = "test_scan_ui_phase4"
        self.session_dir = get_session_dir(self.test_scan_id)
        os.makedirs(self.session_dir, exist_ok=True)

        self.waf_data = {
            "status": "success",
            "domain": "vulterx.com",
            "is_behind_waf": True,
            "waf_provider": "Cloudflare",
            "waf_bypassed": True,
            "verified_origins": [
                {
                    "origin_ip": "195.201.45.10",
                    "verified": True,
                    "confidence": "HIGH",
                    "evidence": "Host header match"
                }
            ]
        }
        with open(os.path.join(self.session_dir, "waf_bypass.json"), "w", encoding="utf-8") as wf:
            json.dump(self.waf_data, wf)

        # Mock status.json
        status_data = {
            "scan_id": self.test_scan_id,
            "owner_id": self.OWNER_ID,
            "target_domain": "vulterx.com",
            "current_stage": "completed",
            "is_completed": True,
            "progress_percentage": 100,
            "logs": ["Scan completed."],
            "stats": {
                "subdomains_count": 1,
                "open_ports_count": 2,
                "live_urls_count": 1,
                "api_endpoints_count": 0,
                "vulnerabilities_count": 1
            }
        }
        with open(os.path.join(self.session_dir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump(status_data, sf)

        # Mock unified_vulnerabilities.json
        vuln_data = [
            {
                "id": "CVE-2023-1234",
                "title": "SQL Injection in Search",
                "severity": "HIGH",
                "url": "https://vulterx.com/search",
                "description": "SQL injection flaw",
                "remediation": "Use parameterized queries",
                "waf_bypassed": True,
                "origin_ip": "195.201.45.10",
                "bypassed_origin": True
            }
        ]
        with open(os.path.join(self.session_dir, "unified_vulnerabilities.json"), "w", encoding="utf-8") as vf:
            json.dump(vuln_data, vf)

    def tearDown(self):
        import shutil
        app.dependency_overrides.pop(get_current_user, None)
        if os.path.exists(self.session_dir):
            shutil.rmtree(self.session_dir, ignore_errors=True)

    def test_status_endpoint_includes_waf_bypass(self):
        res = self.client.get(f"/api/scan/{self.test_scan_id}/status")
        self.assertEqual(res.status_code, 200)
        data = res.json().get("data", {})
        waf = data.get("waf_bypass", {})
        self.assertTrue(waf.get("waf_bypassed"))
        self.assertEqual(waf.get("waf_provider"), "Cloudflare")
        self.assertEqual(waf.get("verified_origins")[0]["origin_ip"], "195.201.45.10")

    def test_vulnerabilities_endpoint_includes_waf_and_origin_tags(self):
        res = self.client.get(f"/api/scan/{self.test_scan_id}/vulnerabilities")
        self.assertEqual(res.status_code, 200)
        json_data = res.json()
        waf = json_data.get("waf_bypass", {})
        self.assertTrue(waf.get("waf_bypassed"))
        vulns = json_data.get("vulnerabilities", [])
        self.assertEqual(len(vulns), 1)
        self.assertTrue(vulns[0].get("waf_bypassed"))
        self.assertEqual(vulns[0].get("origin_ip"), "195.201.45.10")
        self.assertTrue(vulns[0].get("bypassed_origin"))

    def test_export_json_includes_waf_bypass(self):
        res = self.client.get(f"/api/scan/{self.test_scan_id}/export/json")
        self.assertEqual(res.status_code, 200)
        export_data = res.json()
        waf = export_data.get("waf_bypass", {})
        self.assertTrue(waf.get("waf_bypassed"))
        self.assertEqual(waf.get("waf_provider"), "Cloudflare")

    def test_anonymous_access_is_denied_401(self):
        app.dependency_overrides.pop(get_current_user, None)
        for suffix in ("status", "vulnerabilities", "export/json"):
            res = self.client.get(f"/api/scan/{self.test_scan_id}/{suffix}")
            self.assertEqual(res.status_code, 401, suffix)

    def test_other_user_and_admin_are_denied_403(self):
        for uid, role in ((999001, "analyst"), (999002, "admin")):
            self._as(uid, role)
            for suffix in ("status", "vulnerabilities", "export/json"):
                res = self.client.get(f"/api/scan/{self.test_scan_id}/{suffix}")
                self.assertEqual(res.status_code, 403, (role, suffix))

    def test_legacy_unowned_session_is_isolated_for_everyone(self):
        status_path = os.path.join(self.session_dir, "status.json")
        with open(status_path, "r", encoding="utf-8") as fh:
            st = json.load(fh)
        st["owner_id"] = None
        with open(status_path, "w", encoding="utf-8") as fh:
            json.dump(st, fh)
        for uid, role in ((self.OWNER_ID, "analyst"), (999003, "admin")):
            self._as(uid, role)
            res = self.client.get(f"/api/scan/{self.test_scan_id}/vulnerabilities")
            self.assertEqual(res.status_code, 403, role)

    def test_index_html_has_waf_elements(self):
        """Modern React UI is the sole interface served at / and /react (legacy templates/index.html removed)."""
        legacy_path = os.path.join(_PROJECT_ROOT, "templates", "index.html")
        self.assertFalse(os.path.exists(legacy_path))

        dist_index = os.path.join(_PROJECT_ROOT, "frontend", "dist", "index.html")
        self.assertTrue(os.path.exists(dist_index))

        root_res = self.client.get("/")
        react_res = self.client.get("/react")
        self.assertEqual(root_res.status_code, 200)
        self.assertEqual(react_res.status_code, 200)
        self.assertIn('id="root"', root_res.text)
        self.assertIn('id="root"', react_res.text)
        self.assertIn("/assets/", root_res.text)


if __name__ == "__main__":
    unittest.main()
