"""
Focused verification suite for Sequential-Only Probing, ScopeGuard, Slice Resume,
Stage Diagnostics, Raw Artifact Streaming, and Standalone Non-Regression Guards.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from core.security_scan_planner import (
    _is_plain_http_on_tls_port_400,
    classify_canonical_vs_redirect_targets,
    deduplicate_mirror_origins,
)
from core.scope_classifier import classify_scope
from core.sequential_stage_diagnostics import (
    build_sequential_stage_diagnostics,
    list_sequential_scan_artifacts,
    read_sequential_artifact_preview,
    stream_sequential_artifact_download,
)
from core.stage2_web_probing import (
    _is_cms_canonical_content_redirect,
    parse_httpx_output,
    run_kiterunner_or_api_probing,
)

ROOT = Path(__file__).resolve().parent.parent


class TestSequentialProbingAndDiagnosticsFixes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="ys_seq_diag_")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. HTTPX protocol_mismatch filtering (Apache / custom TLS port 400)
    # ------------------------------------------------------------------
    def test_parse_httpx_filters_apache_and_custom_tls_plain_http_400(self):
        valid_endpoints = {
            ("ust.edu.ye", 443),
            ("ust.edu.ye", 80),
            ("journals.ust.edu.ye", 443),
            ("portal.ust.edu.ye", 443),
            ("portal.ust.edu.ye", 9999),
            ("dev.ust.edu.ye", 8080),
        }
        raw_lines = [
            json.dumps({
                "url": "https://journals.ust.edu.ye",
                "input": "journals.ust.edu.ye:443",
                "status_code": 200,
                "title": "UST Journals",
                "tls": {"probe_status": True, "subject_cn": "journals.ust.edu.ye"},
            }),
            json.dumps({
                "url": "http://journals.ust.edu.ye:443",
                "input": "journals.ust.edu.ye:443",
                "status_code": 400,
                "title": "400 Bad Request",
            }),
            json.dumps({
                "url": "http://portal.ust.edu.ye:443",
                "input": "portal.ust.edu.ye:443",
                "status_code": 400,
                "title": "",
            }),
            json.dumps({
                "url": "https://portal.ust.edu.ye:9999",
                "input": "portal.ust.edu.ye:9999",
                "status_code": 200,
                "title": "Portal Custom TLS",
                "tls": {"probe_status": True},
            }),
            json.dumps({
                "url": "http://portal.ust.edu.ye:9999",
                "input": "portal.ust.edu.ye:9999",
                "status_code": 400,
                "title": "400 Bad Request",
            }),
            json.dumps({
                "url": "http://ust.edu.ye",
                "input": "ust.edu.ye:80",
                "status_code": 301,
                "location": "https://ust.edu.ye/",
            }),
            json.dumps({
                "url": "https://ust.edu.ye",
                "input": "ust.edu.ye:443",
                "status_code": 200,
                "tls": {"probe_status": True},
            }),
            json.dumps({
                "url": "http://dev.ust.edu.ye:8080",
                "input": "dev.ust.edu.ye:8080",
                "status_code": 400,
                "title": "400 Bad Request",
            }),
        ]

        parsed = parse_httpx_output(raw_lines, valid_endpoints, dom="ust.edu.ye")
        active = set(parsed["active_urls"])

        self.assertEqual(parsed["protocol_mismatch_count"], 3)
        self.assertNotIn("http://journals.ust.edu.ye:443", active)
        self.assertNotIn("http://portal.ust.edu.ye:443", active)
        self.assertNotIn("http://portal.ust.edu.ye:9999", active)
        self.assertIn("https://journals.ust.edu.ye", active)
        self.assertIn("https://portal.ust.edu.ye:9999", active)
        self.assertIn("http://ust.edu.ye", active)
        self.assertIn("https://ust.edu.ye", active)
        # Non-TLS custom port 8080 with no HTTPS peer must remain intact
        self.assertIn("http://dev.ust.edu.ye:8080", active)

    # ------------------------------------------------------------------
    # 2. ScopeGuard / Planner protection against http://host:443 (400)
    # ------------------------------------------------------------------
    def test_planner_guards_portal_redirect_and_ignores_http_443_poison(self):
        origins = [
            "http://portal.ust.edu.ye:443",
            "https://portal.ust.edu.ye",
            "http://portal.ust.edu.ye",
        ]
        active_records = [
            {
                "url": "http://portal.ust.edu.ye:443",
                "scheme": "http",
                "port": 443,
                "status_code": 400,
                "title": "400 Bad Request",
            },
            {
                "url": "https://portal.ust.edu.ye",
                "scheme": "https",
                "port": 443,
                "status_code": 302,
                "location": "https://portal.ust.edu.ye/ords/r/ust/student-gate/login",
            },
            {
                "url": "http://portal.ust.edu.ye",
                "scheme": "http",
                "port": 80,
                "status_code": 301,
                "location": "https://portal.ust.edu.ye/",
            },
        ]

        self.assertTrue(_is_plain_http_on_tls_port_400(active_records[0]))
        cls = classify_canonical_vs_redirect_targets(origins, active_records=active_records)

        # Same-origin internal path redirect must keep https://portal.ust.edu.ye as live canonical
        self.assertIn("https://portal.ust.edu.ye", cls["live_canonical_origins"])
        self.assertNotIn("https://portal.ust.edu.ye", cls["redundant_redirect_origins"])
        self.assertNotIn("http://portal.ust.edu.ye:443", cls["live_canonical_origins"])

        dedup = deduplicate_mirror_origins(origins, active_records=active_records)
        self.assertIn("http://portal.ust.edu.ye", dedup["http_redirect_transport_check_origins"])
        self.assertNotIn("http://portal.ust.edu.ye:443", dedup["http_redirect_transport_check_origins"])

    # ------------------------------------------------------------------
    # 3. Kiterunner CMS canonical redirect guard & parallel verify budget
    # ------------------------------------------------------------------
    def test_cms_canonical_redirect_filter(self):
        self.assertTrue(
            _is_cms_canonical_content_redirect(
                "/api/acc",
                "https://ust.edu.ye/ar/acceptance-and-registration-guide/",
                "https://ust.edu.ye",
            )
        )
        self.assertTrue(
            _is_cms_canonical_content_redirect(
                "/api/news",
                "https://ust.edu.ye/very-long-university-announcement-post-slug/",
                "https://ust.edu.ye",
            )
        )
        # Valid API trailing-slash or versioned API redirect must stay allowed
        self.assertFalse(
            _is_cms_canonical_content_redirect(
                "/api/v1/users",
                "https://ust.edu.ye/api/v1/users/",
                "https://ust.edu.ye",
            )
        )
        self.assertFalse(
            _is_cms_canonical_content_redirect(
                "/api/login",
                "https://ust.edu.ye/api/v2/login",
                "https://ust.edu.ye",
            )
        )

    @patch("core.target_validator.validate_target_decision", return_value=None)
    @patch("core.stage2_web_probing.is_scan_cancelled", return_value=False)
    @patch("core.stage2_web_probing.update_status")
    @patch(
        "core.stage2_web_probing._verify_kiterunner_image_build",
        return_value={
            "verified_image_patches": [],
            "build_verification_status": "verified_manifest_binary_and_runtime",
            "build_provenance": {},
            "companion_wordlist_verified": False,
        },
    )
    @patch("core.stage2_web_probing.run_docker_tool")
    def test_kiterunner_batch_partition_and_zero_verify_budget(
        self, mock_docker, mock_img, mock_update, _mock_cancel, _mock_val
    ):
        session_dir = os.path.join(self.tmp_dir, "scan_kr_batch_01")
        os.makedirs(session_dir, exist_ok=True)
        for fn in ("active_urls.txt", "active_urls.json"):
            with open(os.path.join(session_dir, fn), "w", encoding="utf-8") as fh:
                if fn.endswith(".txt"):
                    fh.write("https://healthy1.ust.edu.ye\nhttps://portal.ust.edu.ye:8089\nhttps://broken.ust.edu.ye\n")
                else:
                    fh.write(
                        json.dumps({"url": "https://healthy1.ust.edu.ye", "status_code": 200}) + "\n"
                        + json.dumps({"url": "https://portal.ust.edu.ye:8089", "status_code": 200}) + "\n"
                        + json.dumps({"url": "https://broken.ust.edu.ye", "status_code": 500}) + "\n"
                    )

        batch_inputs = []

        def fake_docker(image, args, volume_dir, timeout=60, scan_id=None, exec_meta=None, **kwargs):
            inp_file = os.path.join(volume_dir, os.path.basename(args[1]))
            with open(inp_file, "r", encoding="utf-8") as f_in:
                batch_inputs.append([ln.strip() for ln in f_in if ln.strip()])
            if exec_meta is not None:
                exec_meta.update({"elapsed_seconds": 0.4, "return_code": 0, "timed_out": False, "stderr": ""})
            return True, json.dumps({
                "target": batch_inputs[-1][0],
                "path": "/api/v1/status",
                "responses": [{"uri": f"{batch_inputs[-1][0]}/api/v1/status", "sc": 200, "len": 42, "ct": "application/json"}],
            }) + "\n"

        mock_docker.side_effect = fake_docker
        with patch.dict(os.environ, {"YEMENSCAN_KR_VERIFY_BUDGET_SECONDS": "0.0"}, clear=False):
            ok, eps = run_kiterunner_or_api_probing(
                [
                    "https://healthy1.ust.edu.ye",
                    "https://portal.ust.edu.ye:8089",
                    "https://broken.ust.edu.ye",
                ],
                session_dir,
                "scan_kr_batch_01",
            )

        self.assertTrue(ok)
        # Healthy std-port host and degraded/non-std targets must be isolated in separate batches
        self.assertEqual(batch_inputs[0], ["https://healthy1.ust.edu.ye"])
        self.assertEqual(sorted(batch_inputs[1]), ["https://broken.ust.edu.ye", "https://portal.ust.edu.ye:8089"])
        meta = json.loads(Path(session_dir, "kiterunner_metadata.json").read_text(encoding="utf-8"))
        saved_eps = json.loads(Path(session_dir, "api_endpoints.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["verification_summary"]["verification_budget_seconds"], 0.0)
        self.assertEqual(meta["batch_execution"]["total_batches_planned"], 2)
        self.assertEqual(len(eps), len(saved_eps))

    # ------------------------------------------------------------------
    # 4. Pipeline slice-resume preserves partial Kiterunner during Wapiti
    # ------------------------------------------------------------------
    def test_pipeline_phase3_already_started_includes_wapiti_origin_checkpoints(self):
        pipeline_src = (ROOT / "core" / "pipeline.py").read_text(encoding="utf-8")
        self.assertIn("wapiti_origin_cp_exists", pipeline_src)
        self.assertIn("(nuclei_batch_cp_exists or wapiti_cp_complete or wapiti_origin_cp_exists)", pipeline_src)

    # ------------------------------------------------------------------
    # 5. Sequential diagnostics + raw artifact preview & streaming download
    # ------------------------------------------------------------------
    def test_diagnostics_and_artifact_streaming_on_synthetic_session(self):
        session_dir = os.path.join(self.tmp_dir, "scan_diag_01")
        os.makedirs(session_dir, exist_ok=True)

        (Path(session_dir) / "kiterunner_metadata.json").write_text(
            json.dumps({
                "status": "partial",
                "execution_status": "partial",
                "partial_execution": True,
                "timed_out": True,
                "elapsed_seconds": 1060.2,
                "request_accounting": {
                    "planned_requests": 12540,
                    "executed_requests": 8700,
                    "skipped_requests": 3840,
                    "failed_requests": 14,
                },
                "input_coverage": {
                    "submitted_targets": [
                        "https://ust.edu.ye",
                        "https://repository.ust.edu.ye",
                        "http://portal.ust.edu.ye:8089",
                    ],
                    "targets_with_response_evidence": ["https://ust.edu.ye"],
                    "targets_without_response_evidence": ["https://repository.ust.edu.ye", "http://portal.ust.edu.ye:8089"],
                    "excluded_targets_count": 10,
                },
                "batch_execution": {
                    "quarantined_origins": ["https://repository.ust.edu.ye"],
                },
                "pass_summary": {"remaining_passes": ["routes_ext"]},
                "classification_summary": {"Confirmed": 0, "Uncertain": 12, "Rejected": 5},
                "verification_summary": {
                    "verification_budget_exceeded": True,
                    "verification_budget_seconds": 25.0,
                    "verification_elapsed_seconds": 25.4,
                    "unverified_count": 8,
                    "canary_origins_checked": 1,
                    "prefix_canaries_checked": 5,
                    "verified_get_probes_count": 0,
                },
                "stderr_summary": {
                    "connection_errors": 12,
                    "timeout_warnings": 4,
                    "quarantined_targets": [
                        json.dumps({"target": "https://repository.ust.edu.ye", "cause": "transport_errors", "time": "11:48:10"}),
                    ],
                    "connection_error_entries": [
                        json.dumps({"request": "http://portal.ust.edu.ye:8089", "error": "dial tcp 1.2.3.4:8089: i/o timeout"}),
                    ],
                },
            }),
            encoding="utf-8",
        )
        (Path(session_dir) / "wapiti_metadata.json").write_text(
            json.dumps({
                "status": "completed",
                "targets_scanned": ["https://ust.edu.ye"],
                "completed_origins_count": 1,
                "resumed_origins_count": 0,
                "finding_count": 3,
                "execution_duration_seconds": 320.5,
                "attack_time_capped_origins": [
                    {"origin": "https://ust.edu.ye", "attack_time_capped_modules": ["file", "sql"]},
                ],
                "origin_checkpoints": [
                    {"origin": "https://ust.edu.ye", "status": "completed", "attack_time_capped_modules": ["file", "sql"]},
                ],
            }),
            encoding="utf-8",
        )
        (Path(session_dir) / "wapiti_findings.json").write_text(
            json.dumps([{"target": "https://ust.edu.ye", "name": "XSS"}]),
            encoding="utf-8",
        )
        (Path(session_dir) / "api_endpoints.json").write_text(
            json.dumps([{"origin": "https://ust.edu.ye", "url": "https://ust.edu.ye/wp-json/"}]),
            encoding="utf-8",
        )
        # Write a >70KB raw artifact containing a token + container path to test truncation & redaction
        big_lines = [
            f'{{"note": "Authorization: Bearer super_secret_tok_987654", "path": "/app/scans/scan_diag_01/raw.json", "idx": {i}}}\n'
            for i in range(1200)
        ]
        (Path(session_dir) / "kiterunner_stderr.log").write_text("".join(big_lines), encoding="utf-8")

        diag = build_sequential_stage_diagnostics(
            session_dir,
            {
                "created_at": "2026-12-30T11:21:41Z",
                "tool_statuses": {"kiterunner": "partial", "wapiti": "success"},
                "logs": [
                    "[11:33:05] بدء فحص مسارات الـ APIs عبر Kiterunner",
                    "[11:50:45] اكتمل استكشاف مسارات الـ APIs جزئياً (partial): Confirmed=0, Uncertain=12, Rejected=5.",
                ],
            },
        )
        kr_d = diag["kiterunner"]
        self.assertEqual(kr_d["coverage"]["planned_requests"], 12540)
        self.assertEqual(kr_d["coverage"]["executed_requests"], 8700)
        self.assertGreaterEqual(len(kr_d["reasons"]), 3)
        for reason in kr_d["reasons"]:
            self.assertNotIn("الدفعة", reason)
            self.assertNotIn("primary_batch", reason.lower())
        self.assertEqual(len(kr_d["asset_breakdown"]), 3)
        self.assertIn("attack_time_capped_origins"[:6], json.dumps(diag["wapiti"]))

        artifacts = list_sequential_scan_artifacts(session_dir, "scan_diag_01")
        ids = {a["id"] for a in artifacts}
        self.assertIn("kiterunner_meta", ids)
        self.assertIn("kiterunner_stderr", ids)
        self.assertIn("wapiti_meta", ids)

        preview = read_sequential_artifact_preview(session_dir, "kiterunner_stderr", max_bytes=65536)
        self.assertTrue(preview["truncated"])
        self.assertNotIn("super_secret_tok_987654", preview["preview_text"])
        self.assertNotIn("/app/scans/scan_diag_01", preview["preview_text"])

        dl_name, media_type, chunks = stream_sequential_artifact_download(
            session_dir, "scan_diag_01", "kiterunner_stderr"
        )
        self.assertEqual(dl_name, "scan_diag_01-kiterunner_stderr.log")
        self.assertTrue(media_type.startswith("text/plain"))
        streamed = b"".join(chunks).decode("utf-8")
        self.assertNotIn("super_secret_tok_987654", streamed)
        self.assertNotIn("/app/scans/scan_diag_01", streamed)

    def test_real_ust_stopped_scan_diagnostics_if_present(self):
        real_dir = ROOT / "scans" / "scan_20261230_112141_5dd64e4fc094"
        if not real_dir.is_dir():
            self.skipTest("Real sample scan directory not present in this checkout")
        status_obj = json.loads((real_dir / "status.json").read_text(encoding="utf-8"))
        diag = build_sequential_stage_diagnostics(str(real_dir), status_obj)
        kr_d = diag["kiterunner"]
        self.assertTrue(kr_d["reasons"])
        for reason in kr_d["reasons"]:
            self.assertNotIn("الدفعة", reason)
            self.assertNotIn("primary_batch", reason.lower())
        artifacts = list_sequential_scan_artifacts(str(real_dir), "scan_20261230_112141_5dd64e4fc094")
        self.assertGreaterEqual(len(artifacts), 15)

    # ------------------------------------------------------------------
    # 7. Scope final_url + Vercel http://*:443 filtering + /discovery & /endpoints
    # ------------------------------------------------------------------
    def test_classify_scope_detects_external_final_url_and_keeps_internal_final_url(self):
        ext = classify_scope(
            url="https://login.ust.edu.ye",
            host="login.ust.edu.ye",
            root_domain="ust.edu.ye",
            status_code=200,
            location=None,
            final_url="https://accounts.google.com/ServiceLogin",
        )
        self.assertEqual(ext["scope_tag"], "external_redirect")
        self.assertTrue(ext["has_redirect"])
        self.assertEqual(ext["redirect_type"], "external")
        self.assertEqual(ext["redirect_url"], "https://accounts.google.com/ServiceLogin")

        internal = classify_scope(
            url="http://www.alixye.com",
            host="www.alixye.com",
            root_domain="alixye.com",
            cname_list=["e20db5d05bc59aa7.vercel-dns-017.com"],
            status_code=200,
            location=None,
            final_url="https://www.alixye.com/",
        )
        self.assertEqual(internal["scope_tag"], "in_scope_full")
        self.assertFalse(internal["has_redirect"])

    def test_parse_httpx_filters_vercel_http_on_tls_port_redirect_upgrade(self):
        valid_endpoints = {
            ("alixye.com", 443),
            ("alixye.com", 80),
            ("www.alixye.com", 443),
            ("www.alixye.com", 80),
        }
        raw_lines = [
            json.dumps({
                "url": "https://www.alixye.com",
                "input": "www.alixye.com:443",
                "status_code": 200,
                "tls": {"probe_status": True},
            }),
            json.dumps({
                "url": "http://www.alixye.com:443",
                "input": "www.alixye.com:443",
                "status_code": 200,
                "chain_status_codes": [308, 200],
                "final_url": "https://www.alixye.com/",
            }),
            json.dumps({
                "url": "http://www.alixye.com",
                "input": "www.alixye.com:80",
                "status_code": 200,
                "chain_status_codes": [308, 200],
                "final_url": "https://www.alixye.com/",
            }),
            json.dumps({
                "url": "https://alixye.com",
                "input": "alixye.com:443",
                "status_code": 308,
                "location": "https://www.alixye.com/",
                "tls": {"probe_status": True},
            }),
            json.dumps({
                "url": "http://alixye.com:443",
                "input": "alixye.com:443",
                "status_code": 308,
                "chain_status_codes": [308, 308],
                "location": "https://www.alixye.com/",
            }),
        ]
        parsed = parse_httpx_output(raw_lines, valid_endpoints, dom="alixye.com")
        active = set(parsed["active_urls"])
        self.assertEqual(parsed["protocol_mismatch_count"], 2)
        self.assertNotIn("http://www.alixye.com:443", active)
        self.assertNotIn("http://alixye.com:443", active)
        self.assertIn("https://www.alixye.com", active)
        self.assertIn("http://www.alixye.com", active)
        self.assertIn("https://alixye.com", active)

    def test_discovery_and_endpoints_return_full_subdomains_ports_and_uncertain_apis(self):
        import main as main_mod
        from unittest.mock import MagicMock

        scan_id = "scan_test_assets_01"
        session_dir = os.path.join(self.tmp_dir, scan_id)
        os.makedirs(session_dir, exist_ok=True)
        Path(session_dir, "status.json").write_text(
            json.dumps({"scan_id": scan_id, "target_domain": "target.example"}),
            encoding="utf-8",
        )
        # Write 3 subdomains (even though only 1 has live web service) & 4 ports
        Path(session_dir, "subdomains.txt").write_text(
            "app.target.example\nhelp.target.example\nmail.target.example\n",
            encoding="utf-8",
        )
        Path(session_dir, "ports.txt").write_text(
            "target.example:443\napp.target.example:443\nhelp.target.example:443\nmail.target.example:25\n",
            encoding="utf-8",
        )
        Path(session_dir, "active_urls.json").write_text(
            "\n".join([
                json.dumps({
                    "url": "https://app.target.example",
                    "status_code": 200,
                    "scope_tag": "in_scope_full",
                    "is_third_party": False,
                }),
                json.dumps({
                    "url": "http://app.target.example:443",
                    "status_code": 308,
                    "final_url": "https://app.target.example/",
                    "scope_tag": "in_scope_full",
                    "is_third_party": False,
                }),
                json.dumps({
                    "url": "https://help.target.example",
                    "status_code": 200,
                    "cname": ["target.zendesk.com"],
                    "provider": "Zendesk",
                    "hosting_type": "third_party_saas",
                    "scope_tag": "third_party_passive",
                    "is_third_party": True,
                }),
                json.dumps({
                    "url": "https://go.target.example",
                    "status_code": 200,
                    "final_url": "https://partner.external.org/welcome",
                    "scope_tag": "in_scope_full",
                    "is_third_party": False,
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        # Omit api_endpoints.json to verify DB fallback keeps api_candidate_uncertain out of web services
        fake_db_assets = [
            type("FakeAsset", (), {
                "url": "https://app.target.example/api/v1/users",
                "is_api": False,
                "asset_type": "api_candidate_uncertain",
                "tech_stack": {
                    "method": "GET",
                    "status_code": 401,
                    "classification": "Uncertain",
                    "classification_reason": "unverified_auth",
                },
            })(),
            type("FakeAsset", (), {
                "url": "https://app.target.example/api/v1/health",
                "is_api": True,
                "asset_type": "api_endpoint",
                "tech_stack": {
                    "method": "GET",
                    "status_code": 200,
                    "classification": "Confirmed",
                },
            })(),
        ]
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.all.return_value = fake_db_assets
        fake_user = MagicMock()

        with patch.object(main_mod, "authorize_scan_access", return_value=None), \
             patch.object(main_mod, "get_session_dir", return_value=session_dir), \
             patch.object(main_mod, "get_status", return_value={"target_domain": "target.example"}):
            disc = main_mod.get_discovery_results(scan_id, db=mock_db, current_user=fake_user)
            ep = main_mod.get_endpoints_results(scan_id, db=mock_db, current_user=fake_user)

        self.assertEqual(disc["total_subdomains"], 3)
        self.assertEqual(set(disc["subdomains"]), {"app.target.example", "help.target.example", "mail.target.example"})
        self.assertEqual(disc["total_open_ports"], 4)

        web_urls = {r["url"]: r for r in ep["live_web_services"]}
        self.assertNotIn("http://app.target.example:443", web_urls)
        self.assertEqual(web_urls["https://app.target.example"]["scope_tag"], "in_scope_full")
        self.assertEqual(web_urls["https://help.target.example"]["scope_tag"], "third_party_passive")
        self.assertEqual(web_urls["https://go.target.example"]["scope_tag"], "external_redirect")
        self.assertEqual(ep["in_scope_count"], 1)
        self.assertEqual(ep["third_party_count"], 2)

        api_map = {r["url"]: r for r in ep["api_endpoints"]}
        self.assertEqual(len(api_map), 2)
        self.assertEqual(api_map["https://app.target.example/api/v1/users"]["classification"], "Uncertain")
        self.assertEqual(api_map["https://app.target.example/api/v1/health"]["classification"], "Confirmed")

    # ------------------------------------------------------------------
    # 6. Hard scope guard: standalone/independent files untouched
    # ------------------------------------------------------------------
    def test_standalone_files_untouched_in_git_status(self):
        res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        forbidden_prefixes = (
            "core/standalone_tools/",
            "core/standalone_nuclei_service.py",
            "core/nuclei_standalone.py",
            "frontend/src/components/standalone/",
        )
        for line in res.stdout.splitlines():
            path_part = line[3:].strip().replace("\\", "/")
            for pref in forbidden_prefixes:
                self.assertFalse(
                    path_part.startswith(pref),
                    f"Standalone/independent path modified out of scope: {path_part}",
                )


if __name__ == "__main__":
    unittest.main()
