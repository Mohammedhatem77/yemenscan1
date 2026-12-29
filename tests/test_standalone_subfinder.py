"""
Unit, Security, DNS Enrichment, DB Persistence & Isolation Tests for
`core.standalone_tools.subfinder_standalone`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.runner import ScanCancelledException
from core.standalone_tools.common import SUBFINDER_DOCKER_IMAGE
from core.standalone_tools.subfinder_standalone import (
    classify_subdomain,
    enrich_subdomains_with_dns,
    normalize_and_validate_subdomain,
    parse_subfinder_output,
    run_standalone_subfinder,
)


class TestStandaloneSubfinder(unittest.TestCase):
    def test_01_normalize_and_validate_subdomain_rules(self):
        # Valid cases (including query/fragment stripping on root domain)
        self.assertEqual(
            normalize_and_validate_subdomain("API.Example.COM.", "example.com"),
            "api.example.com",
        )
        self.assertEqual(
            normalize_and_validate_subdomain("  dev-01.sub.example.com ", "https://EXAMPLE.COM?ref=1#top"),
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
            "api.example.com?x=1",          # query rejected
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

    def test_02_parse_subfinder_output_dedup_merges_sources_and_excludes_invalid_from_summary(self):
        raw_lines = [
            '{"host": "api.example.com", "sources": ["crtsh", "virustotal"]}',
            '{"host": "API.EXAMPLE.COM.", "source": "hackertarget"}',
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

        # Duplicate merged single `"source"` into per-host sources; rejected wildcard/root never counted!
        self.assertEqual(
            parsed["subdomain_sources"]["api.example.com"],
            ["crtsh", "hackertarget", "virustotal"],
        )
        self.assertEqual(parsed["subdomain_sources"]["admin.example.com"], [])
        self.assertEqual(parsed["sources_summary"].get("crtsh"), 1)
        self.assertEqual(parsed["sources_summary"].get("virustotal"), 1)
        self.assertEqual(parsed["sources_summary"].get("hackertarget"), 1)
        self.assertNotIn("alienvault", parsed["sources_summary"])

    @patch("core.standalone_tools.subfinder_standalone.resolve_subdomain_dns")
    @patch("core.standalone_tools.subfinder_standalone.update_standalone_status")
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool")
    def test_03_run_standalone_subfinder_success_writes_enriched_artifacts_and_isolated_stage(
        self,
        mock_docker,
        mock_status,
        mock_dns,
    ):
        mock_dns.side_effect = lambda h: ["93.184.216.34"] if h == "api.example.com" else []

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
            self.assertEqual(res["sources_summary"]["crtsh"], 1)
            self.assertEqual(res["sources_summary"]["hackertarget"], 1)
            self.assertEqual(res["live_count"], 1)
            self.assertEqual(res["unresolved_count"], 1)
            self.assertEqual(res["high_priority_count"], 1)
            self.assertEqual(res["diagnosis_status"], "subdomains_found")
            self.assertEqual(res["subdomain_details"][0]["host"], "api.example.com")
            self.assertEqual(res["subdomain_details"][0]["dns_status"], "live")

            # Verify files persisted inside isolated session directory
            with open(os.path.join(tmp, "subdomains.txt"), "r", encoding="utf-8") as sf:
                lines = [l.strip() for l in sf if l.strip()]
            self.assertEqual(set(lines), {"www.example.com", "api.example.com"})

            with open(os.path.join(tmp, "subfinder_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["valid_count"], 2)
            self.assertEqual(meta["live_count"], 1)

            # Verify standalone status updates never used sequential stage names and set tool_status
            self.assertGreaterEqual(mock_status.call_count, 3)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "subfinder")
                self.assertNotEqual(call.kwargs.get("stage"), "phase1_discovery")
                self.assertIn("subfinder", call.kwargs.get("tool_status", {}))

    @patch("core.standalone_tools.subfinder_standalone.update_standalone_status")
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool", return_value=(False, "container timeout"))
    def test_04_run_standalone_subfinder_failure_returns_honest_failed_status_and_error_message(
        self,
        _mock_docker,
        mock_status,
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
            self.assertEqual(res["error_message"], res["error"])
            self.assertEqual(res["diagnosis_status"], "failed")

            with open(os.path.join(tmp, "subfinder_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["status"], "failed")
            self.assertEqual(meta["error"], "container timeout")
            self.assertEqual(meta["error_message"], "container timeout")

            last_status_kwargs = mock_status.call_args_list[-1].kwargs
            self.assertTrue(last_status_kwargs.get("has_error"))
            self.assertEqual(last_status_kwargs.get("tool_status"), {"subfinder": "failed"})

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

    def test_06_classify_subdomain_assigns_accurate_security_categories_and_priorities(self):
        self.assertEqual(classify_subdomain("admin.example.com", "example.com")["category"], "admin")
        self.assertEqual(classify_subdomain("admin.example.com", "example.com")["priority"], "high")
        self.assertEqual(classify_subdomain("api2.example.com", "example.com")["category"], "api")
        self.assertEqual(classify_subdomain("staging-01.example.com", "example.com")["category"], "dev_internal")
        self.assertEqual(classify_subdomain("mail.example.com", "example.com")["category"], "mail_infra")
        self.assertEqual(classify_subdomain("mail.example.com", "example.com")["priority"], "medium")
        self.assertEqual(classify_subdomain("shop.example.com", "example.com")["category"], "app_commerce")
        self.assertEqual(classify_subdomain("www.example.com", "example.com")["category"], "web")
        self.assertEqual(classify_subdomain("www.example.com", "example.com")["priority"], "normal")

    @patch("core.standalone_tools.subfinder_standalone.resolve_subdomain_dns")
    def test_07_enrich_subdomains_with_dns_detects_live_unresolved_internal_leak_and_cap(self, mock_dns):
        def fake_dns(host):
            if host == "admin.example.com":
                return ["10.0.0.15"]  # Internal RFC1918 DNS leak!
            if host == "www.example.com":
                return ["93.184.216.34"]
            return []

        mock_dns.side_effect = fake_dns
        enriched = enrich_subdomains_with_dns(
            subdomains=["1abc.example.com", "www.example.com", "admin.example.com", "api.example.com"],
            clean_domain="example.com",
            subdomain_sources={
                "admin.example.com": ["crtsh"],
                "api.example.com": ["thc"],
                "www.example.com": ["crtsh", "hackertarget", "anubis"],  # multi-source consensus beats 1abc!
                "1abc.example.com": ["subdomaincenter"],
            },
            max_dns_checks=3,
        )

        # High priority (`admin`, `api`) + multi-source `www` checked; single-source `1abc` skipped despite sorting first alphabetically!
        self.assertEqual(enriched["dns_checked_count"], 3)
        self.assertEqual(enriched["dns_skipped_count"], 1)
        self.assertEqual(enriched["high_priority_count"], 2)
        self.assertEqual(enriched["internal_ip_leaks_count"], 1)

        by_host = {d["host"]: d for d in enriched["subdomain_details"]}
        self.assertTrue(by_host["admin.example.com"]["is_live"])
        self.assertTrue(by_host["admin.example.com"]["is_internal_ip"])
        self.assertTrue(by_host["www.example.com"]["is_live"])
        self.assertEqual(by_host["api.example.com"]["dns_status"], "unresolved")
        self.assertEqual(by_host["1abc.example.com"]["dns_status"], "skipped_limit")
        # Live high-priority asset sorted first, followed by live multi-source normal asset
        self.assertEqual(enriched["subdomain_details"][0]["host"], "admin.example.com")
        self.assertEqual(enriched["subdomain_details"][1]["host"], "www.example.com")

    @patch("core.standalone_tools.subfinder_standalone.update_standalone_status")
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool")
    def test_08_zero_subdomains_returns_honest_audit_diagnosis_and_summary(self, mock_docker, _mock_status):
        with tempfile.TemporaryDirectory() as tmp:
            mock_docker.return_value = (
                True,
                '{"host":"example.com","sources":["crtsh"]}\n'
                '{"host":"*.example.com","sources":["crtsh"]}\n',
            )
            res = run_standalone_subfinder(
                domain="example.com",
                session_dir=tmp,
                scan_id="standalone_subfinder_zero08",
            )
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["subdomains_count"], 0)
            self.assertEqual(res["raw_count"], 2)
            self.assertEqual(res["invalid_count"], 2)
            self.assertEqual(res["diagnosis_status"], "no_subdomains_found")
            self.assertIn("2", res["summary"])

    @patch("core.standalone_tools.subfinder_standalone.is_scan_cancelled", return_value=True)
    @patch("core.standalone_tools.subfinder_standalone.run_docker_tool")
    def test_09_cancellation_and_empty_domain_validation_enforced(self, mock_docker, _mock_cancelled):
        with self.assertRaises(ValueError):
            run_standalone_subfinder(domain="   ")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScanCancelledException):
                run_standalone_subfinder(
                    domain="example.com",
                    session_dir=tmp,
                    scan_id="standalone_subfinder_cancel09",
                )
        mock_docker.assert_not_called()

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_10_save_to_db_persists_enriched_subfinder_assets_and_stats_summary(
        self,
        mock_create_sess,
        mock_save_assets,
        mock_complete_sess,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987660, username="subfinder_db_tester", role="analyst", is_active=True)
        fake_db = MagicMock()
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: fake_db
        try:
            client = TestClient(app)
            payload = {
                "tool": "subfinder",
                "target": "https://alixye.com",
                "results": {
                    "tool": "subfinder",
                    "target_domain": "alixye.com",
                    "subdomains_count": 2,
                    "subdomains": ["admin.alixye.com", "www.alixye.com"],
                    "raw_count": 2,
                    "live_count": 2,
                    "unresolved_count": 0,
                    "high_priority_count": 1,
                    "diagnosis_status": "subdomains_found",
                    "sources_summary": {"crtsh": 2, "hackertarget": 2},
                    "subdomain_details": [
                        {
                            "host": "admin.alixye.com",
                            "category": "admin",
                            "category_label": "إداري / دخول",
                            "priority": "high",
                            "sources": ["crtsh", "hackertarget"],
                            "dns_status": "live",
                            "is_live": True,
                            "resolved_ips": ["216.198.79.1"],
                            "is_internal_ip": False,
                        },
                        {
                            "host": "www.alixye.com",
                            "category": "web",
                            "category_label": "عام / ويب",
                            "priority": "normal",
                            "sources": ["crtsh", "hackertarget"],
                            "dns_status": "live",
                            "is_live": True,
                            "resolved_ips": ["216.198.79.1"],
                            "is_internal_ip": False,
                        },
                    ],
                },
            }
            resp = client.post("/api/tools/save-to-db", json=payload)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], "success")

            mock_create_sess.assert_called_once()
            mock_save_assets.assert_called_once()
            saved_assets = mock_save_assets.call_args.args[2]
            self.assertEqual(len(saved_assets), 2)
            self.assertEqual(saved_assets[0]["url"], "https://admin.alixye.com")
            self.assertIn("priority:high", saved_assets[0]["tech"])
            self.assertIn("crtsh", saved_assets[0]["tech"])

            mock_complete_sess.assert_called_once()
            passed_stats = mock_complete_sess.call_args.kwargs.get("stats_summary")
            self.assertEqual(passed_stats["tool"], "subfinder")
            self.assertEqual(passed_stats["live_count"], 2)
            self.assertEqual(passed_stats["high_priority_count"], 1)
            self.assertEqual(passed_stats["sources_count"], 2)
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    @patch("core.standalone_tools.subfinder_standalone.resolve_subdomain_dns")
    def test_11_wildcard_dns_canary_detects_wildcard_and_prevents_false_live_status(self, mock_dns):
        def wildcard_dns_side_effect(host):
            if host.startswith("yemenscan-wc-probe-"):
                return ["93.184.216.99"]  # Wildcard IP returned for random canary!
            if host == "real-api.wildcard.example":
                return ["93.184.216.34"]  # Distinct real IP (not wildcard!)
            if host == "stale-junk.wildcard.example":
                return ["93.184.216.99"]  # Matches ONLY wildcard IP -> must be tagged wildcard!
            return []

        mock_dns.side_effect = wildcard_dns_side_effect
        enriched = enrich_subdomains_with_dns(
            subdomains=["real-api.wildcard.example", "stale-junk.wildcard.example"],
            clean_domain="wildcard.example",
            subdomain_sources={
                "real-api.wildcard.example": ["crtsh"],
                "stale-junk.wildcard.example": ["subdomaincenter"],
            },
        )

        self.assertTrue(enriched["wildcard_dns_detected"])
        self.assertEqual(enriched["wildcard_ips"], ["93.184.216.99"])
        self.assertEqual(enriched["live_count"], 1)
        self.assertEqual(enriched["wildcard_count"], 1)
        self.assertEqual(enriched["unresolved_count"], 0)

        by_host = {d["host"]: d for d in enriched["subdomain_details"]}
        self.assertEqual(by_host["real-api.wildcard.example"]["dns_status"], "live")
        self.assertTrue(by_host["real-api.wildcard.example"]["is_live"])
        self.assertEqual(by_host["stale-junk.wildcard.example"]["dns_status"], "wildcard")
        self.assertFalse(by_host["stale-junk.wildcard.example"]["is_live"])


if __name__ == "__main__":
    unittest.main()
