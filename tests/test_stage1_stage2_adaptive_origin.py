import os
import sys
import json
import tempfile
import unittest
from unittest.mock import patch

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core.scope_classifier import classify_scope
from core.stage1_discovery import run_naabu, ORIGIN_SENSITIVE_PORTS
from core.stage2_web_probing import run_httpx


class TestStage1Stage2AdaptiveOrigin(unittest.TestCase):
    """
    Unit test suite for Phase 1/2 unified policy & passive WAF telemetry:
    - Scope Classifier recognizes Origin IP if supplied explicitly.
    - Naabu runs unified Top 1000 comprehensive scan without injecting raw origin IPs from waf_bypass.json.
    - HTTPX probes unmodified endpoints cleanly and enriches waf_bypass.json passively.
    """

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="yemscan_test_phase2_")

    def tearDown(self):
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_scope_classifier_origin_ip_is_in_scope(self):
        res = classify_scope(
            url="http://195.201.45.10:8080",
            host="195.201.45.10",
            root_domain="example.com",
            origin_ip="195.201.45.10"
        )
        self.assertFalse(res["is_third_party"])
        self.assertEqual(res["hosting_type"], "self_hosted_origin")
        self.assertEqual(res["scope_tag"], "in_scope_full")
        self.assertTrue(res["scope_badge"]["dast_allowed"])

    @patch("core.stage1_discovery.run_docker_tool")
    def test_naabu_unified_comprehensive_no_raw_origin_injection(self, mock_docker):
        mock_docker.return_value = (True, '{"host":"example.com","port":"443"}\n{"host":"example.com","port":"80"}')

        waf_data = {
            "is_behind_waf": True,
            "waf_provider": "Cloudflare",
            "waf_bypassed": True,
            "verified_origins": [{"origin_ip": "195.201.45.10", "verified": True}]
        }
        with open(os.path.join(self.temp_dir, "waf_bypass.json"), "w", encoding="utf-8") as wf:
            json.dump(waf_data, wf)

        ok, ports = run_naabu(["example.com"], self.temp_dir, "test_scan_id")
        self.assertTrue(ok)
        self.assertIn("example.com:443", ports)
        self.assertNotIn("195.201.45.10:80", ports)

        call_args = mock_docker.call_args[1].get("args") or mock_docker.call_args[0][1]
        self.assertIn("-tp", call_args)
        self.assertEqual(call_args[call_args.index("-tp") + 1], "1000")
        self.assertEqual(call_args[call_args.index("-rate") + 1], "150")
        self.assertNotIn(ORIGIN_SENSITIVE_PORTS, call_args)

        with open(os.path.join(self.temp_dir, "naabu_targets.txt"), "r", encoding="utf-8") as ntf:
            written = [l.strip() for l in ntf if l.strip()]
        self.assertEqual(written, ["example.com"])

        meta_file = os.path.join(self.temp_dir, "naabu_metadata.json")
        with open(meta_file, "r", encoding="utf-8") as mf:
            m = json.load(mf)
            self.assertEqual(m.get("scan_profile"), "comprehensive")
            self.assertEqual(m.get("scanned_ports_mode"), "top-1000")
            self.assertIsNone(m.get("origin_ip"))
            self.assertEqual(m.get("origin_ports"), [])
            self.assertEqual(m.get("waf_routing_policy"), "direct_unmodified")

    @patch("core.stage2_web_probing.run_docker_tool")
    def test_httpx_direct_unmodified_and_passive_enrichment(self, mock_docker):
        with open(os.path.join(self.temp_dir, "ports.txt"), "w", encoding="utf-8") as pf:
            pf.write("example.com:443\n")

        mock_docker.return_value = (
            True,
            '{"url":"https://example.com","input":"example.com:443","host":"example.com","port":"443","status_code":200,"cdn":true,"cdn_name":"cloudflare","tech":["Cloudflare"]}\n'
        )

        ok, web_targets, active_urls = run_httpx(self.temp_dir, "test_scan_id")
        self.assertTrue(ok)
        self.assertEqual(active_urls, ["https://example.com"])
        mock_docker.assert_called_once()

        self.assertFalse(web_targets[0].get("is_origin"))
        self.assertIsNone(web_targets[0].get("origin_ip"))

        with open(os.path.join(self.temp_dir, "httpx_metadata.json"), "r", encoding="utf-8") as hmf:
            hmeta = json.load(hmf)
        self.assertIsNone(hmeta.get("origin_ip"))
        self.assertEqual(hmeta.get("origin_live_services"), [])
        self.assertEqual(hmeta.get("waf_routing_policy"), "direct_unmodified")

        with open(os.path.join(self.temp_dir, "waf_bypass.json"), "r", encoding="utf-8") as wf:
            waf_enriched = json.load(wf)
        self.assertTrue(waf_enriched.get("is_behind_waf"))
        self.assertEqual(waf_enriched.get("waf_provider"), "Cloudflare")
        self.assertTrue(waf_enriched.get("httpx_enriched"))


if __name__ == "__main__":
    unittest.main()
