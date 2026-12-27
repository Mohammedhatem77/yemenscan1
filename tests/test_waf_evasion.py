"""
Unit and Integration Tests for Phase 2: WAF Evasion Engine & Adaptive Throttling.
Verifies header spoofing, User-Agent masking, rate throttling,
and CLI flag generation for Nuclei, Wapiti, and HTTPX.
"""

import os
import json
import shutil
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from core.waf_evasion import (
    WAFEvasionEngine,
    WAFEvasionConfig,
    DEFAULT_SPOOFED_HEADERS,
    REALISTIC_USER_AGENTS
)


class TestWAFEvasionEngine(unittest.TestCase):
    """Test suite for WAF Evasion & Adaptive Throttling Engine."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="yemscan_waf_evasion_test_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_default_spoofed_headers_contents(self):
        """Verifies trusted internal proxy headers exist with 127.0.0.1."""
        self.assertIn("X-Forwarded-For", DEFAULT_SPOOFED_HEADERS)
        self.assertIn("X-Real-IP", DEFAULT_SPOOFED_HEADERS)
        self.assertIn("X-Originating-IP", DEFAULT_SPOOFED_HEADERS)
        self.assertIn("Client-IP", DEFAULT_SPOOFED_HEADERS)
        for val in DEFAULT_SPOOFED_HEADERS.values():
            self.assertEqual(val, "127.0.0.1")

    def test_02_realistic_user_agents_list(self):
        """Verifies realistic modern desktop browser User-Agents are defined."""
        self.assertGreaterEqual(len(REALISTIC_USER_AGENTS), 3)
        for ua in REALISTIC_USER_AGENTS:
            self.assertTrue(ua.startswith("Mozilla/5.0"))
            self.assertNotIn("Wapiti", ua)
            self.assertNotIn("Nuclei", ua)

    def test_03_evasion_inactive_across_all_profiles_and_waf_states(self):
        """Verifies automatic evasion/spoofing is inactive across all profiles and behind-WAF states."""
        for prof in ("safe", "deep", "comprehensive"):
            cfg = WAFEvasionEngine.resolve_evasion_config(self.test_dir, scan_profile=prof)
            self.assertFalse(cfg.evasion_active)
            self.assertEqual(cfg.spoofed_headers, {})
            self.assertIsNone(cfg.nuclei_delay)
            self.assertIsNone(cfg.wapiti_tasks)
            self.assertEqual(cfg.policy, "passive_telemetry_only")
            self.assertEqual(WAFEvasionEngine.build_nuclei_args(cfg), [])
            self.assertEqual(WAFEvasionEngine.build_wapiti_args(cfg), [])
            self.assertEqual(WAFEvasionEngine.build_httpx_args(cfg), [])
            self.assertEqual(WAFEvasionEngine.build_kiterunner_args(cfg), [])

    def test_04_evasion_remains_inactive_when_behind_waf_without_origin(self):
        """Verifies behind-WAF telemetry alone never auto-injects spoofed headers or -delay."""
        waf_file = os.path.join(self.test_dir, "waf_bypass.json")
        with open(waf_file, "w", encoding="utf-8") as wf:
            json.dump({
                "is_behind_waf": True,
                "waf_bypassed": False,
                "waf_provider": "Cloudflare",
                "verified_origins": []
            }, wf)

        for prof in ("safe", "deep", "comprehensive"):
            cfg = WAFEvasionEngine.resolve_evasion_config(self.test_dir, scan_profile=prof)
            self.assertTrue(cfg.is_behind_waf)
            self.assertFalse(cfg.evasion_active)
            self.assertEqual(cfg.spoofed_headers, {})
            self.assertIsNone(cfg.nuclei_delay)
            self.assertIsNone(cfg.wapiti_tasks)
            self.assertEqual(WAFEvasionEngine.build_nuclei_args(cfg), [])
            self.assertEqual(WAFEvasionEngine.build_wapiti_args(cfg), [])
            self.assertEqual(WAFEvasionEngine.build_httpx_args(cfg), [])

    def test_05_explicit_force_evasion_opt_in_without_delay_or_spoof(self):
        """Verifies force_evasion=True activates User-Agent masking without auto-spoofed headers or -delay."""
        cfg = WAFEvasionEngine.resolve_evasion_config(self.test_dir, scan_profile="comprehensive", force_evasion=True)
        self.assertTrue(cfg.evasion_active)
        self.assertEqual(cfg.policy, "explicit_opt_in")
        self.assertEqual(cfg.spoofed_headers, {})
        self.assertIsNone(cfg.nuclei_delay)
        self.assertIsNone(cfg.wapiti_tasks)

        n_args = WAFEvasionEngine.build_nuclei_args(cfg)
        self.assertNotIn("-delay", n_args)
        self.assertIn("-H", n_args)
        self.assertIn(f"User-Agent: {REALISTIC_USER_AGENTS[0]}", n_args)
        self.assertFalse(any("X-Forwarded-For" in a for a in n_args))

        w_args = WAFEvasionEngine.build_wapiti_args(cfg)
        self.assertIn("--user-agent", w_args)
        h_args = WAFEvasionEngine.build_httpx_args(cfg)
        self.assertIn("-H", h_args)

    def test_06_evasion_inactive_when_origin_discovered(self):
        """Verifies evasion remains inactive when Origin IP is also present in telemetry."""
        waf_file = os.path.join(self.test_dir, "waf_bypass.json")
        with open(waf_file, "w", encoding="utf-8") as wf:
            json.dump({
                "is_behind_waf": True,
                "waf_bypassed": True,
                "waf_provider": "Cloudflare",
                "verified_origins": [{"origin_ip": "198.51.100.2"}]
            }, wf)

        cfg = WAFEvasionEngine.resolve_evasion_config(self.test_dir, scan_profile="comprehensive")
        self.assertTrue(cfg.is_behind_waf)
        self.assertTrue(cfg.waf_bypassed_via_origin)
        self.assertFalse(cfg.evasion_active)

    def test_07_payload_obfuscation_helpers(self):
        """Verifies non-destructive SQL comment substitution and double URL encoding."""
        sql = "UNION SELECT username FROM users WHERE id = 1"
        obf = WAFEvasionEngine.obfuscate_sql_payload(sql)
        self.assertIn("UN/**/ION", obf)
        self.assertIn("SE/**/LECT", obf)
        self.assertIn("FR/**/OM", obf)
        self.assertIn("WH/**/ERE", obf)

        encoded_slash = WAFEvasionEngine.double_url_encode("/")
        self.assertEqual(encoded_slash.upper(), "%252F")

        encoded_quote = WAFEvasionEngine.double_url_encode("'")
        self.assertEqual(encoded_quote.upper(), "%2527")

    def test_08_nuclei_stage_omits_auto_spoofed_headers_and_delay(self):
        """Verifies run_nuclei never injects X-Forwarded-For: 127.0.0.1 or -delay automatically."""
        from core.stage3_vulnerabilities import run_nuclei

        waf_file = os.path.join(self.test_dir, "waf_bypass.json")
        with open(waf_file, "w", encoding="utf-8") as wf:
            json.dump({
                "is_behind_waf": True,
                "waf_bypassed": False,
                "waf_provider": "Cloudflare",
                "verified_origins": []
            }, wf)

        tf = os.path.join(self.test_dir, "nuclei_targets.txt")
        with open(tf, "w", encoding="utf-8") as f:
            f.write("https://api.example.com\n")

        with patch("core.stage3_vulnerabilities.run_docker_tool") as mock_dock, \
             patch("core.stage3_vulnerabilities.generate_nuclei_scan_plan") as mock_plan:
            mock_plan.return_value = {
                "profiles": [
                    {
                        "profile_id": "test_profile",
                        "targets": ["https://api.example.com"],
                        "selected_templates": [
                            {
                                "template_id": "http-headers",
                                "container_path": "/opt/nuclei-templates/http-headers.yaml",
                                "relative_path": "http-headers.yaml",
                            }
                        ],
                    }
                ],
                "summary": {"selected_template_count": 1},
            }
            from core.stage3_vulnerabilities import NUCLEI_RUNTIME_TEMPLATES_DIR
            os.makedirs(NUCLEI_RUNTIME_TEMPLATES_DIR, exist_ok=True)
            with open(os.path.join(NUCLEI_RUNTIME_TEMPLATES_DIR, "http-headers.yaml"), "w", encoding="utf-8") as dtf:
                dtf.write("id: http-headers\n")

            mock_dock.return_value = (True, "")
            run_nuclei(self.test_dir, "test_scan_123", use_comprehensive_planner=False)

            self.assertTrue(mock_dock.called)
            args = mock_dock.call_args[1]["args"]
            self.assertNotIn("X-Forwarded-For: 127.0.0.1", args)
            self.assertNotIn("-delay", args)


if __name__ == "__main__":
    unittest.main()
