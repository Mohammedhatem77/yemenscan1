import os
import sys
import json
import tempfile
import unittest
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core.origin_recon import (
    detect_waf_presence,
    enrich_waf_info_from_httpx,
    is_candidate_subdomain_in_scope,
    is_ip_associated_with_cloud_saas,
    is_ip_in_cdn,
    find_candidate_origin_ips,
    load_waf_bypass_info,
    run_origin_recon,
    verify_origin_ip,
)


class TestStage0OriginGateway(unittest.TestCase):
    """
    Unit test suite for Stage 0 (Passive WAF/CDN & Scope-Guarded Origin Exposure Gateway):
    - Scope Guard pre-filters third-party SaaS subdomains before Origin Recon.
    - Reverse DNS checks prevent attributing major cloud SaaS as Origin IPs.
    - Expanded IPv4/IPv6 CIDR, CNAME, and HTTP header WAF/CDN detection + CDN vs WAF separation.
    - Hardened verify_origin_ip rejecting generic/default 200 OK pages.
    - waf_bypass.json persistence, HTTPX enrichment, and graceful fallback.
    """

    @patch("socket.gethostbyname_ex")
    def test_scope_pre_filter_blocks_external_cname(self, mock_gethost):
        # Subdomain pointing to external Shopify CNAME
        mock_gethost.return_value = ("shop.example.com", ["shops.myshopify.com"], ["23.227.38.65"])
        in_scope = is_candidate_subdomain_in_scope("shop.example.com", "example.com")
        self.assertFalse(in_scope)

    @patch("socket.gethostbyname_ex")
    def test_scope_pre_filter_blocks_google_workspace(self, mock_gethost):
        # Subdomain pointing to Google ghs
        mock_gethost.return_value = ("mail.example.com", ["ghs.googlehosted.com"], ["142.250.180.147"])
        in_scope = is_candidate_subdomain_in_scope("mail.example.com", "example.com")
        self.assertFalse(in_scope)

    @patch("socket.gethostbyname_ex")
    def test_scope_pre_filter_allows_internal_subdomain(self, mock_gethost):
        # Internal unproxied subdomain
        mock_gethost.return_value = ("direct.example.com", ["origin.example.com"], ["195.201.45.10"])
        in_scope = is_candidate_subdomain_in_scope("direct.example.com", "example.com")
        self.assertTrue(in_scope)

    @patch("socket.gethostbyaddr")
    def test_reverse_dns_cloud_detection(self, mock_ptr):
        mock_ptr.return_value = ("ec2-54-230-10-1.compute-1.amazonaws.com", [], ["54.230.10.1"])
        is_cloud = is_ip_associated_with_cloud_saas("54.230.10.1")
        self.assertTrue(is_cloud)

    @patch("socket.gethostbyaddr")
    def test_reverse_dns_private_server_allowed(self, mock_ptr):
        mock_ptr.return_value = ("server1.customhosting.com", [], ["195.201.45.10"])
        is_cloud = is_ip_associated_with_cloud_saas("195.201.45.10")
        self.assertFalse(is_cloud)

    def test_load_waf_bypass_info_fallback(self):
        info = load_waf_bypass_info("/non/existent/path")
        self.assertIn("is_behind_waf", info)
        self.assertIn("waf_bypassed", info)
        self.assertIn("verified_origins", info)
        self.assertFalse(info["waf_bypassed"])

    @patch("core.origin_recon.detect_waf_presence")
    @patch("core.origin_recon.find_candidate_origin_ips")
    @patch("core.origin_recon.verify_origin_ip")
    def test_run_origin_recon_workflow(self, mock_verify, mock_candidates, mock_waf):
        mock_waf.return_value = {
            "domain": "example.com",
            "is_behind_waf": True,
            "waf_detected": True,
            "cdn_detected": True,
            "cdn_provider": "Cloudflare",
            "waf_provider": "Cloudflare",
            "detection_basis": ["dns_cidr:Cloudflare"],
            "detection_confidence": "high",
            "current_ips": ["104.21.5.10"]
        }
        mock_candidates.return_value = ["195.201.45.10"]
        mock_verify.return_value = (True, "Matched host header")

        res = run_origin_recon("example.com")
        self.assertEqual(res["status"], "success")
        self.assertTrue(res["is_behind_waf"])
        self.assertTrue(res["waf_bypassed"])
        self.assertEqual(res["routing_policy"], "passive_telemetry_only")
        self.assertEqual(len(res["verified_origins"]), 1)
        self.assertEqual(res["verified_origins"][0]["origin_ip"], "195.201.45.10")

    def test_detect_waf_presence_ipv6_and_expanded_headers(self):
        in_cf6, prov_cf6 = is_ip_in_cdn("2606:4700:4700::1111")
        self.assertTrue(in_cf6)
        self.assertEqual(prov_cf6, "Cloudflare")

        with patch("core.origin_recon.resolve_domain_ips", return_value=["2606:4700:4700::1111"]):
            res_cf6 = detect_waf_presence("example.com")
            self.assertTrue(res_cf6["is_behind_waf"])
            self.assertTrue(res_cf6["waf_detected"])
            self.assertTrue(res_cf6["cdn_detected"])
            self.assertEqual(res_cf6["waf_provider"], "Cloudflare")

        with patch("core.origin_recon.resolve_domain_ips", return_value=["203.0.113.10"]), \
             patch("socket.gethostbyname_ex", side_effect=OSError("no dns")), \
             patch("core.origin_recon.requests.get") as mock_get:
            mock_get.return_value = MagicMock(headers={"x-azure-ref": "0abc123", "server": "Microsoft-Azure"})
            res_az = detect_waf_presence("example.com")
            self.assertTrue(res_az["is_behind_waf"])
            self.assertTrue(res_az["waf_detected"])
            self.assertEqual(res_az["waf_provider"], "Azure Front Door / WAF")

            mock_get.return_value = MagicMock(headers={"server": "Apache/2.4 mod_security"})
            res_mod = detect_waf_presence("example.com")
            self.assertTrue(res_mod["is_behind_waf"])
            self.assertTrue(res_mod["waf_detected"])
            self.assertFalse(res_mod["cdn_detected"])
            self.assertEqual(res_mod["waf_provider"], "ModSecurity")

            mock_get.return_value = MagicMock(headers={"x-iinfo": "10-1234", "x-cdn": "Imperva"})
            res_imp = detect_waf_presence("example.com")
            self.assertTrue(res_imp["waf_detected"])
            self.assertEqual(res_imp["waf_provider"], "Imperva / Incapsula")

        with patch("core.origin_recon.resolve_domain_ips", return_value=["203.0.113.13"]), \
             patch("socket.gethostbyname_ex", return_value=("edge.example.com", ["example.azurefd.net"], ["203.0.113.13"])), \
             patch("core.origin_recon.requests.get", side_effect=OSError("offline")):
            res_cname = detect_waf_presence("example.com")
            self.assertTrue(res_cname["is_behind_waf"])
            self.assertEqual(res_cname["waf_provider"], "Azure Front Door / WAF")
            self.assertIn("dns_cname:Azure Front Door / WAF", res_cname["detection_basis"])

    @patch("core.origin_recon.requests.get")
    def test_verify_origin_ip_rejects_generic_200_pages(self, mock_get):
        mock_get.return_value = MagicMock(
            status_code=200,
            text="<html><title>Welcome to nginx!</title><body>" + ("x" * 300) + "</body></html>",
        )
        ok_nginx, _ = verify_origin_ip("195.201.45.10", "example.com", baseline_title="Example Corp")
        self.assertFalse(ok_nginx)

        mock_get.return_value = MagicMock(
            status_code=200,
            text="<html><title>cPanel Default Website</title><body>example.com " + ("x" * 250) + "</body></html>",
        )
        ok_cpanel, _ = verify_origin_ip("195.201.45.10", "example.com", baseline_title="Example Corp")
        self.assertFalse(ok_cpanel)

    @patch("core.origin_recon.detect_waf_presence")
    @patch("core.origin_recon.is_candidate_subdomain_in_scope", return_value=True)
    @patch("core.origin_recon.is_ip_associated_with_cloud_saas", return_value=False)
    @patch("core.origin_recon.resolve_domain_ips")
    @patch("core.origin_recon.verify_origin_ip", return_value=(False, "no match"))
    def test_run_origin_recon_tracks_discovered_direct_subdomains(
        self, _mock_verify, mock_resolve, _mock_ptr, _mock_scope, mock_waf
    ):
        mock_waf.return_value = {
            "domain": "example.com",
            "is_behind_waf": True,
            "waf_detected": True,
            "cdn_detected": True,
            "cdn_provider": "Cloudflare",
            "waf_provider": "Cloudflare",
            "detection_basis": ["dns_cidr:Cloudflare"],
            "detection_confidence": "high",
            "current_ips": ["104.21.5.10"],
        }

        def fake_resolve(fqdn):
            if fqdn == "direct.example.com":
                return ["195.201.45.10"]
            if fqdn == "sub1.example.com":
                return ["195.201.45.11"]
            return []

        mock_resolve.side_effect = fake_resolve
        res = run_origin_recon("example.com", additional_subdomains=["sub1.example.com"])
        self.assertIn("direct.example.com", res["discovered_direct_subdomains"])
        self.assertNotIn("sub1.example.com", res["discovered_direct_subdomains"])
        self.assertIn("195.201.45.10", res["candidates"])
        self.assertIn("195.201.45.11", res["candidates"])

    def test_enrich_waf_info_from_httpx(self):
        with tempfile.TemporaryDirectory() as tmp:
            enriched = enrich_waf_info_from_httpx(
                tmp,
                [
                    {
                        "url": "https://app.example.com",
                        "cdn": True,
                        "cdn_name": "cloudflare",
                        "webserver": "cloudflare",
                        "tech": ["Cloudflare"],
                        "cname": [],
                    }
                ],
            )
            self.assertTrue(enriched["is_behind_waf"])
            self.assertTrue(enriched["waf_detected"])
            self.assertTrue(enriched["cdn_detected"])
            self.assertEqual(enriched["waf_provider"], "Cloudflare")
            self.assertTrue(enriched["httpx_enriched"])
            self.assertEqual(enriched["protected_assets_count"], 1)
            loaded = load_waf_bypass_info(tmp)
            self.assertEqual(loaded["waf_provider"], "Cloudflare")

    def test_pipeline_post_subfinder_origin_recon_and_direct_subdomain_promotion(self):
        from core.pipeline import run_full_pipeline

        with tempfile.TemporaryDirectory() as tmp:
            scan_id = "test_post_subfinder_promo"
            call_order = []
            captured_naabu_targets = []
            captured_recon_kwargs = {}

            def fake_subfinder(dom, sdir, sid):
                call_order.append("subfinder")
                return True, ["app.example.com"]

            def fake_origin_recon(dom, additional_subdomains=None):
                call_order.append("origin_recon")
                captured_recon_kwargs["domain"] = dom
                captured_recon_kwargs["additional_subdomains"] = list(additional_subdomains or [])
                return {
                    "status": "success",
                    "domain": dom,
                    "is_behind_waf": True,
                    "waf_detected": True,
                    "cdn_detected": True,
                    "waf_provider": "Cloudflare",
                    "waf_bypassed": False,
                    "discovered_direct_subdomains": ["direct.example.com", "evil.other.com"],
                    "verified_origins": [],
                }

            def fake_naabu(targets, sdir, sid, **_kw):
                call_order.append("naabu")
                captured_naabu_targets.extend(targets)
                return True, []

            with patch("core.pipeline.get_session_dir", return_value=tmp), \
                 patch("core.session.get_session_dir", return_value=tmp), \
                 patch("core.pipeline.update_status"), \
                 patch("core.pipeline.is_scan_cancelled", return_value=False), \
                 patch("core.pipeline.run_subfinder", side_effect=fake_subfinder), \
                 patch("core.origin_recon.run_origin_recon", side_effect=fake_origin_recon), \
                 patch("core.pipeline.run_naabu", side_effect=fake_naabu), \
                 patch("core.pipeline.run_httpx", return_value=(True, [], [])), \
                 patch("core.pipeline.run_kiterunner_or_api_probing"), \
                 patch("core.pipeline.run_wapiti_dast"), \
                 patch("core.pipeline.run_nuclei"):
                run_full_pipeline("example.com", scan_id)

            self.assertEqual(call_order[:3], ["subfinder", "origin_recon", "naabu"])
            self.assertEqual(captured_recon_kwargs["additional_subdomains"], ["app.example.com"])
            self.assertEqual(
                captured_naabu_targets,
                ["example.com", "app.example.com", "direct.example.com"],
            )
            self.assertNotIn("evil.other.com", captured_naabu_targets)

    def test_db_service_and_live_ai_builder_waf_telemetry_privacy_and_mapping(self):
        from core.db_service import ingest_scan_from_directory
        from core.ai_analysis.contracts.inputs import VersionManifest
        from core.ai_analysis.enums import DataAvailabilityState
        from core.ai_analysis.integration.live_runtime import LiveScanAnalysisInputBuilder
        from core.ai_analysis.repositories import AccessContext
        from models.scan import Assets, ScanSessions, Targets, VulnerabilityFindings

        with tempfile.TemporaryDirectory() as tmp:
            scan_id = "test_waf_tel_01"
            with open(os.path.join(tmp, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({"target_domain": "example.com", "status": "completed", "is_completed": True, "progress": 100}, sf)
            with open(os.path.join(tmp, "waf_bypass.json"), "w", encoding="utf-8") as wf:
                json.dump({
                    "status": "success",
                    "domain": "example.com",
                    "is_behind_waf": True,
                    "waf_detected": True,
                    "cdn_detected": True,
                    "cdn_provider": "Cloudflare",
                    "waf_provider": "Cloudflare",
                    "waf_bypassed": True,
                    "origin_discovered": True,
                    "verified_origins": [{"origin_ip": "195.201.45.10"}],
                    "detection_basis": ["dns_cidr:Cloudflare"],
                    "detection_confidence": "high",
                    "routing_policy": "passive_telemetry_only",
                }, wf)
            with open(os.path.join(tmp, "wapiti_metadata.json"), "w", encoding="utf-8") as wmf:
                json.dump({"waf_circuit_breaker": {"is_tripped": True, "total_blocks": 5}}, wmf)
            with open(os.path.join(tmp, "triage_suppressed.json"), "w", encoding="utf-8") as tf:
                json.dump({"waf_block_suppressed_count": 2}, tf)

            captured_stats = {}

            def fake_complete(db, sid, **kwargs):
                captured_stats.update(kwargs.get("stats_summary") or {})
                return MagicMock()

            fake_target = MagicMock(id=7, domain_name="example.com")
            fake_session = MagicMock(scan_id=scan_id, status="completed")

            with patch("core.db_service.create_target_and_session", return_value=(fake_target, fake_session)), \
                 patch("core.db_service.save_discovered_assets", return_value=[]), \
                 patch("core.db_service.ingest_vulnerabilities", return_value=[]), \
                 patch("core.db_service.complete_scan_session", side_effect=fake_complete):
                ingest_scan_from_directory(MagicMock(), scan_id, domain="example.com", session_dir=tmp)

            self.assertIn("waf_telemetry", captured_stats)
            wt = captured_stats["waf_telemetry"]
            self.assertTrue(wt["is_behind_waf"])
            self.assertEqual(wt["waf_provider"], "Cloudflare")
            self.assertFalse(wt["waf_bypassed"])
            self.assertTrue(wt["origin_exposure_detected"])
            self.assertEqual(wt["verified_origins_count"], 1)
            self.assertNotIn("195.201.45.10", json.dumps(wt))
            self.assertEqual(captured_stats["waf_block_telemetry"]["waf_block_suppressed_count"], 2)
            self.assertTrue(captured_stats["waf_block_telemetry"]["waf_circuit_breaker"]["is_tripped"])

            class _FakeQuery:
                def __init__(self, result):
                    self._result = result

                def filter(self, *args, **kwargs):
                    return self

                def order_by(self, *args, **kwargs):
                    return self

                def first(self):
                    return self._result

                def all(self):
                    return self._result

            class _FakeDB:
                def __init__(self, scan_row):
                    self._scan_row = scan_row

                def query(self, model):
                    if model is ScanSessions:
                        return _FakeQuery(self._scan_row)
                    if model is Targets:
                        return _FakeQuery(MagicMock(id=7, domain_name="example.com"))
                    if model in (Assets, VulnerabilityFindings):
                        return _FakeQuery([])
                    return _FakeQuery([])

            versions = VersionManifest(
                project_kb_version="pkb-1.0.0",
                security_kb_version="skb-1.2.0",
                policy_version="validation-1.0.0",
                system_prompt_version="prompt-1.0.0",
                privacy_policy_version="1.0.0",
                redaction_policy_version="1.0.0",
            )
            access = AccessContext(owner_id=42, scan_id=scan_id)

            scan_with_waf = MagicMock(
                scan_id=scan_id,
                owner_id=42,
                target_id=7,
                status="completed",
                stats_summary=captured_stats,
                execution_logs=[],
                started_at=None,
                completed_at=None,
            )
            snap, _ = LiveScanAnalysisInputBuilder(_FakeDB(scan_with_waf)).build_input_and_pseudonymizer(
                access=access, analysis_id="an-waf-01", versions=versions
            )
            self.assertTrue(snap.analysis_input.waf_present)
            self.assertEqual(snap.analysis_input.waf_provider, "Cloudflare")
            self.assertFalse(snap.analysis_input.waf_bypassed)
            self.assertEqual(snap.analysis_input.origin_ip_availability, DataAvailabilityState.AVAILABLE)

            scan_no_waf = MagicMock(
                scan_id=scan_id,
                owner_id=42,
                target_id=7,
                status="completed",
                stats_summary=None,
                execution_logs=[],
                started_at=None,
                completed_at=None,
            )
            snap_default, _ = LiveScanAnalysisInputBuilder(_FakeDB(scan_no_waf)).build_input_and_pseudonymizer(
                access=access, analysis_id="an-waf-02", versions=versions
            )
            self.assertIsNone(snap_default.analysis_input.waf_present)
            self.assertIsNone(snap_default.analysis_input.waf_provider)
            self.assertIsNone(snap_default.analysis_input.waf_bypassed)
            self.assertEqual(snap_default.analysis_input.origin_ip_availability, DataAvailabilityState.NOT_COLLECTED)


if __name__ == "__main__":
    unittest.main()
