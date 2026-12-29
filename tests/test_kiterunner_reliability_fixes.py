import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import runner
from core.security_scan_planner import classify_canonical_vs_redirect_targets
from core.stage2_web_probing import (
    _extract_connection_error_origins,
    _filter_kiterunner_ineligible_targets,
    _parse_kiterunner_stderr_summary,
    run_kiterunner_or_api_probing,
)

ROOT = Path(__file__).resolve().parent.parent


class TestKiterunnerReliabilityFixes(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="yemenscan_kr_rel_")
        self.scan_id = "scan_kr_rel_001"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. docker-compose.yml PREFER_LOCAL_TOOLS=false in web and worker
    # ------------------------------------------------------------------
    def test_docker_compose_disables_prefer_local_tools(self):
        compose_txt = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("PREFER_LOCAL_TOOLS=true", compose_txt)
        self.assertEqual(compose_txt.count("PREFER_LOCAL_TOOLS=false"), 2)

    # ------------------------------------------------------------------
    # 2. run_docker_tool local fallback captures real stderr/elapsed/rc
    # ------------------------------------------------------------------
    def test_run_docker_tool_local_fallback_captures_telemetry(self):
        def fake_run_local(cmd, cwd, timeout=60, scan_id=None, exec_meta=None):
            if exec_meta is not None:
                exec_meta.update({
                    "stderr": '{"level":"info","message":"no results found; quick scan complete"}\n',
                    "return_code": 0,
                    "elapsed_seconds": 1.234,
                    "timed_out": False,
                })
            return True, ""

        exec_meta = {}
        with patch.dict(os.environ, {"PREFER_LOCAL_TOOLS": "true"}, clear=False), \
             patch.object(runner.shutil, "which", return_value="/usr/local/bin/kr"), \
             patch.object(runner, "run_local_tool", side_effect=fake_run_local):
            ok, out = runner.run_docker_tool(
                image="yemscan/kiterunner:v1.0.2-yemscan6",
                args=["scan", "/data/kiterunner_input.txt"],
                volume_dir=self.test_dir,
                timeout=30,
                scan_id=self.scan_id,
                exec_meta=exec_meta,
            )

        self.assertTrue(ok)
        self.assertEqual(out, "")
        self.assertIn("no results found; quick scan complete", exec_meta.get("stderr", ""))
        self.assertEqual(exec_meta.get("elapsed_seconds"), 1.234)
        self.assertEqual(exec_meta.get("return_code"), 0)

    def test_run_docker_tool_local_fallback_works_with_legacy_mock_signature(self):
        def legacy_mock(cmd, cwd, timeout=60, scan_id=None):
            return True, "ok"

        exec_meta = {}
        with patch.dict(os.environ, {"PREFER_LOCAL_TOOLS": "true"}, clear=False), \
             patch.object(runner.shutil, "which", return_value="/usr/local/bin/kr"), \
             patch.object(runner, "run_local_tool", side_effect=legacy_mock):
            ok, out = runner.run_docker_tool(
                image="yemscan/kiterunner:v1.0.2-yemscan6",
                args=["scan", "/data/kiterunner_input.txt"],
                volume_dir=self.test_dir,
                timeout=30,
                scan_id=self.scan_id,
                exec_meta=exec_meta,
            )

        self.assertTrue(ok)
        self.assertEqual(out, "ok")
        self.assertIsInstance(exec_meta.get("elapsed_seconds"), float)
        self.assertEqual(exec_meta.get("return_code"), 0)

    # ------------------------------------------------------------------
    # 3. Multi-hop redirect resolution (alixye.com, alraziuni.edu.ye, loop)
    # ------------------------------------------------------------------
    def test_multihop_redirect_resolution_alixye(self):
        origins = [
            "https://alixye.com",
            "http://alixye.com",
            "http://alixye.com:443",
            "https://www.alixye.com",
            "https://admin.alixye.com",
        ]
        records = [
            {
                "url": "https://alixye.com", "scheme": "https", "status_code": 308,
                "has_redirect": True, "location": "https://www.alixye.com/", "redirect_url": "https://www.alixye.com/",
            },
            {
                "url": "http://alixye.com", "scheme": "http", "status_code": 308,
                "has_redirect": True, "location": "https://www.alixye.com/",
                "final_url": "https://alixye.com/", "chain_status_codes": [308, 308],
            },
            {
                "url": "http://alixye.com:443", "scheme": "http", "status_code": 308,
                "has_redirect": True, "location": "https://www.alixye.com/",
                "final_url": "https://alixye.com/", "chain_status_codes": [308, 308],
            },
            {"url": "https://www.alixye.com", "scheme": "https", "status_code": 200, "has_redirect": False},
            {"url": "https://admin.alixye.com", "scheme": "https", "status_code": 200, "has_redirect": False},
        ]
        res = classify_canonical_vs_redirect_targets(origins, records)
        self.assertEqual(res["live_canonical_origins"], ["https://www.alixye.com", "https://admin.alixye.com"])
        self.assertEqual(res["unfollowed_redirect_origins"], [])
        self.assertEqual(len(res["redundant_redirect_origins"]), 3)

    def test_multihop_redirect_resolution_alraziuni_and_cycle_safety(self):
        origins = [
            "https://alraziuni.edu.ye",
            "https://www.alraziuni.edu.ye",
            "http://www.alraziuni.edu.ye",
            "https://mtict.alraziuni.edu.ye",
            "http://mtict.alraziuni.edu.ye",
            "https://mticti.alraziuni.edu.ye",
            "https://loop-a.example.com",
            "https://loop-b.example.com",
        ]
        records = [
            {"url": "https://alraziuni.edu.ye", "scheme": "https", "status_code": 200, "has_redirect": False},
            {"url": "https://www.alraziuni.edu.ye", "scheme": "https", "status_code": 301, "has_redirect": True, "location": "https://alraziuni.edu.ye/"},
            {"url": "http://www.alraziuni.edu.ye", "scheme": "http", "status_code": 301, "has_redirect": True, "location": "https://www.alraziuni.edu.ye/", "final_url": "https://www.alraziuni.edu.ye/", "chain_status_codes": [301, 301]},
            {"url": "https://mtict.alraziuni.edu.ye", "scheme": "https", "status_code": 301, "has_redirect": True, "location": "https://mticti.alraziuni.edu.ye/"},
            {"url": "http://mtict.alraziuni.edu.ye", "scheme": "http", "status_code": 301, "has_redirect": True, "location": "https://mtict.alraziuni.edu.ye/", "final_url": "https://mtict.alraziuni.edu.ye/", "chain_status_codes": [301, 301]},
            {"url": "https://mticti.alraziuni.edu.ye", "scheme": "https", "status_code": 200, "has_redirect": False},
            {"url": "https://loop-a.example.com", "scheme": "https", "status_code": 301, "has_redirect": True, "location": "https://loop-b.example.com/"},
            {"url": "https://loop-b.example.com", "scheme": "https", "status_code": 301, "has_redirect": True, "location": "https://loop-a.example.com/"},
        ]
        res = classify_canonical_vs_redirect_targets(origins, records)
        self.assertEqual(res["live_canonical_origins"], ["https://alraziuni.edu.ye", "https://mticti.alraziuni.edu.ye"])
        for redir in (
            "https://www.alraziuni.edu.ye",
            "http://www.alraziuni.edu.ye",
            "https://mtict.alraziuni.edu.ye",
            "http://mtict.alraziuni.edu.ye",
        ):
            self.assertIn(redir, res["redundant_redirect_origins"])
        # Loop should terminate safely and collapse to 1 unfollowed redirect
        self.assertEqual(len(res["unfollowed_redirect_origins"]), 1)

    # ------------------------------------------------------------------
    # 4. Pre-Kiterunner eligibility filter (skyway & alraziuni scenarios)
    # ------------------------------------------------------------------
    def test_pre_scan_eligibility_filter_rules(self):
        targets = [
            "https://skyway-trave.onrender.com",
            "https://skyway-trave.onrender.com:8443",
            "http://skyway-trave.onrender.com:8080",
            "https://miticti.alraziuni.edu.ye",
            "https://repository.alraziuni.edu.ye",
            "https://student.alraziuni.edu.ye",
            "https://acs.alraziuni.edu.ye",
            "https://custom-app.example.com",
            "https://dead503.example.com",
            "https://dead504.example.com",
        ]
        records = [
            {"url": "https://skyway-trave.onrender.com", "status_code": 200, "title": "SkyWay", "webserver": "cloudflare", "cdn": False},
            {"url": "https://skyway-trave.onrender.com:8443", "status_code": 403, "title": "Blocked", "webserver": "cloudflare", "cdn": False},
            {"url": "http://skyway-trave.onrender.com:8080", "status_code": 403, "title": "Blocked", "webserver": "cloudflare", "cdn": False},
            {"url": "https://miticti.alraziuni.edu.ye", "status_code": 502, "title": "", "webserver": "cloudflare", "cdn": True},
            {"url": "https://repository.alraziuni.edu.ye", "status_code": 403, "title": "Attention Required! | Cloudflare", "webserver": "cloudflare", "cdn": True},
            {"url": "https://student.alraziuni.edu.ye", "status_code": 403, "title": "Just a moment...", "webserver": "cloudflare", "cdn": True},
            # Normal application 403 MUST be kept
            {"url": "https://acs.alraziuni.edu.ye", "status_code": 403, "title": "403 Forbidden", "webserver": "cloudflare", "cdn": True},
            {"url": "https://custom-app.example.com", "status_code": 403, "title": "", "webserver": "nginx", "cdn": False},
            {"url": "https://dead503.example.com", "status_code": 503, "title": "Unavailable"},
            {"url": "https://dead504.example.com", "status_code": 504, "title": "Gateway Timeout"},
        ]
        kept, excluded = _filter_kiterunner_ineligible_targets(targets, records)
        self.assertEqual(kept, [
            "https://skyway-trave.onrender.com",
            "https://acs.alraziuni.edu.ye",
            "https://custom-app.example.com",
        ])
        reason_by_url = {e["url"]: e["reason"] for e in excluded}
        self.assertEqual(reason_by_url["https://skyway-trave.onrender.com:8443"], "cdn_alt_port_waf_blocked")
        self.assertEqual(reason_by_url["http://skyway-trave.onrender.com:8080"], "cdn_alt_port_waf_blocked")
        self.assertEqual(reason_by_url["https://miticti.alraziuni.edu.ye"], "dead_server_error_502")
        self.assertEqual(reason_by_url["https://repository.alraziuni.edu.ye"], "explicit_waf_block_page")
        self.assertEqual(reason_by_url["https://student.alraziuni.edu.ye"], "explicit_waf_block_page")
        self.assertEqual(reason_by_url["https://dead503.example.com"], "dead_server_error_503")
        self.assertEqual(reason_by_url["https://dead504.example.com"], "dead_server_error_504")

    def test_unfollowed_redirect_excluded_when_live_target_exists_and_all_excluded_clean(self):
        active_json = os.path.join(self.test_dir, "active_urls.json")
        recs = [
            {"url": "https://live.example.com", "scheme": "https", "status_code": 200, "has_redirect": False},
            {"url": "https://old.example.com", "scheme": "https", "status_code": 301, "has_redirect": True, "location": "https://external.other.com/"},
        ]
        with open(active_json, "w", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")

        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")) as mock_dock, \
             patch("core.stage2_web_probing.update_status"), \
             patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
            ok, _ = run_kiterunner_or_api_probing([r["url"] for r in recs], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        with open(os.path.join(self.test_dir, "kiterunner_input.txt"), "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
        self.assertEqual(lines, ["https://live.example.com"])
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        excluded_reasons = {e["url"]: e["reason"] for e in meta["input_coverage"]["excluded_targets"]}
        self.assertEqual(excluded_reasons["https://old.example.com"], "pure_redirect_gateway_excluded")
        mock_dock.assert_called_once()

        # All-excluded case returns cleanly without invoking Docker
        all_dead_dir = tempfile.mkdtemp(prefix="yemenscan_kr_all_dead_")
        try:
            with open(os.path.join(all_dead_dir, "active_urls.json"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"url": "https://dead.example.com", "status_code": 502, "title": ""}) + "\n")
            with patch("core.stage2_web_probing.run_docker_tool") as mock_dock2, \
                 patch("core.stage2_web_probing.update_status"), \
                 patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
                ok2, eps2 = run_kiterunner_or_api_probing(["https://dead.example.com"], all_dead_dir, "scan_all_dead")
            self.assertTrue(ok2)
            self.assertEqual(eps2, [])
            mock_dock2.assert_not_called()
            with open(os.path.join(all_dead_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf2:
                meta2 = json.load(mf2)
            self.assertEqual(meta2["execution_status"], "empty_input")
            self.assertEqual(meta2["input_coverage"]["excluded_targets"][0]["reason"], "dead_server_error_502")
        finally:
            shutil.rmtree(all_dead_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 5. Default batch size = 5, CDN/WAF adaptive flags, realistic timeout
    # ------------------------------------------------------------------
    def test_default_batch_size_cdn_adaptive_flags_and_timeout(self):
        # Case A: CDN/Cloudflare target -> gentler concurrency/timeout/quarantine threshold
        active_json = os.path.join(self.test_dir, "active_urls.json")
        with open(active_json, "w", encoding="utf-8") as f:
            f.write(json.dumps({
                "url": "https://app.example.com",
                "status_code": 200,
                "webserver": "cloudflare",
                "cdn": True,
                "cdn_name": "cloudflare",
                "tech": ["Cloudflare"],
            }) + "\n")

        captured = {}

        def fake_dock(**kwargs):
            captured.update(kwargs)
            return True, ""

        old_bs = os.environ.pop("YEMENSCAN_KR_ASSET_BATCH_SIZE", None)
        try:
            with patch("core.stage2_web_probing.run_docker_tool", side_effect=fake_dock), \
                 patch("core.stage2_web_probing.update_status"), \
                 patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
                run_kiterunner_or_api_probing(["https://app.example.com"], self.test_dir, self.scan_id)
        finally:
            if old_bs is not None:
                os.environ["YEMENSCAN_KR_ASSET_BATCH_SIZE"] = old_bs

        args = captured["args"]
        self.assertEqual(args[args.index("-x") + 1], "3")
        self.assertEqual(args[args.index("-j") + 1], "5")
        self.assertEqual(args[args.index("-t") + 1], "12s")
        self.assertEqual(args[args.index("--quarantine-threshold") + 1], "20")
        self.assertGreaterEqual(captured["timeout"], 360)

        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertEqual(meta["input_coverage"]["batch_size"], 5)

        # Case B: Non-CDN target -> keeps exact defaults required by existing tests
        non_cdn_dir = tempfile.mkdtemp(prefix="yemenscan_kr_nocdn_")
        try:
            captured_nc = {}

            def fake_dock_nc(**kwargs):
                captured_nc.update(kwargs)
                return True, ""

            with patch("core.stage2_web_probing.run_docker_tool", side_effect=fake_dock_nc), \
                 patch("core.stage2_web_probing.update_status"), \
                 patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
                run_kiterunner_or_api_probing(["https://plain-api.example.com"], non_cdn_dir, "scan_nc")
            args_nc = captured_nc["args"]
            self.assertEqual(args_nc[args_nc.index("-x") + 1], "5")
            self.assertEqual(args_nc[args_nc.index("-j") + 1], "20")
            self.assertEqual(args_nc[args_nc.index("-t") + 1], "8s")
            self.assertEqual(args_nc[args_nc.index("--quarantine-threshold") + 1], "10")
            self.assertGreaterEqual(captured_nc["timeout"], 360)
        finally:
            shutil.rmtree(non_cdn_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 6. Per-target connection-error attribution for companion pass
    # ------------------------------------------------------------------
    def test_attributed_connection_error_allows_healthy_siblings_companion(self):
        primary_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            '  50% |██   | (2090/4180, 50 it/s) {"level":"warn","error":"dial tcp4 1.2.3.4:80: connect: connection refused","request":"http://bad.example.com","status":0,"func":"handleRequest","message":"failed request"}',
            ' 100% |████ | (4180/4180, 50 it/s)',
            '{"level":"info","duration":1234,"message":"no results found; quick scan complete"}',
        ])
        summ = _parse_kiterunner_stderr_summary(primary_stderr)
        self.assertEqual(summ["connection_errors"], 1)
        matched, unattr = _extract_connection_error_origins(
            summ, ["https://good.example.com", "http://bad.example.com"]
        )
        self.assertFalse(unattr)
        self.assertEqual(matched, {"http://bad.example.com"})

        comp_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            ' 100% |████ | (117/117, 50 it/s)',
            '{"level":"info","duration":100,"message":"scan complete","results":0}',
        ])
        calls = []

        def fake_dock(image, args, volume_dir, timeout=45, exec_meta=None, **kwargs):
            calls.append({"image": image, "args": args, "volume_dir": volume_dir, "timeout": timeout, **kwargs})
            if len(calls) == 1:
                if exec_meta is not None:
                    exec_meta.update({"stderr": primary_stderr, "return_code": 0, "elapsed_seconds": 10.0})
            else:
                # Verify companion input file contains ONLY healthy sibling
                comp_in = os.path.join(self.test_dir, os.path.basename(args[1]))
                with open(comp_in, "r", encoding="utf-8") as cf:
                    self.assertEqual([l.strip() for l in cf if l.strip()], ["https://good.example.com"])
                if exec_meta is not None:
                    exec_meta.update({"stderr": comp_stderr, "return_code": 0, "elapsed_seconds": 2.0})
            return True, ""

        fake_build_info = {
            "verified_image_patches": ["headless-prompt-elimination"],
            "build_verification_status": "verified_manifest_binary_and_runtime",
            "build_provenance": {"companion_wordlist_sha256": "abc"},
            "companion_wordlist_verified": True,
        }
        with patch("core.stage2_web_probing.run_docker_tool", new=fake_dock), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value=fake_build_info), \
             patch("core.stage2_web_probing.update_status"), \
             patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
            ok, _ = run_kiterunner_or_api_probing(
                ["https://good.example.com", "http://bad.example.com"], self.test_dir, self.scan_id
            )

        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertTrue(meta["companion_pass"]["executed"])
        self.assertEqual(meta["companion_pass"]["connection_error_excluded_targets"], ["http://bad.example.com"])
        # Honest reporting: execution_status stays partial when connection_errors occurred
        self.assertEqual(meta["execution_status"], "partial")

    def test_unattributed_connection_error_fails_closed(self):
        primary_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            'dial tcp: connection refused (no host info)',
            ' 100% |████ | (4180/4180, 50 it/s)',
            '{"level":"info","duration":1234,"message":"no results found; quick scan complete"}',
        ])
        calls = []

        def fake_dock(image, args, volume_dir, timeout=45, exec_meta=None, **kwargs):
            calls.append({"image": image, "args": args, "volume_dir": volume_dir, "timeout": timeout, **kwargs})
            if exec_meta is not None:
                exec_meta.update({"stderr": primary_stderr, "return_code": 0, "elapsed_seconds": 10.0})
            return True, ""

        fake_build_info = {
            "verified_image_patches": ["headless-prompt-elimination"],
            "build_verification_status": "verified_manifest_binary_and_runtime",
            "build_provenance": {"companion_wordlist_sha256": "abc"},
            "companion_wordlist_verified": True,
        }
        with patch("core.stage2_web_probing.run_docker_tool", new=fake_dock), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value=fake_build_info), \
             patch("core.stage2_web_probing.update_status"), \
             patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
            run_kiterunner_or_api_probing(
                ["https://a.example.com", "https://b.example.com"], self.test_dir, self.scan_id
            )

        self.assertEqual(len(calls), 1)
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertFalse(meta["companion_pass"]["executed"])
        self.assertEqual(meta["companion_pass"]["skip_reason"], "primary_connection_errors")


if __name__ == "__main__":
    unittest.main()
