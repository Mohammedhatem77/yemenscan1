import glob
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.db_service import _sanitize_pg_json, _sanitize_pg_text, ingest_vulnerabilities
from core.pipeline import _invoke_tool_with_profile
from core.stage3_vulnerabilities import parse_wapiti_json_output, run_wapiti_dast


class TestWapitiPipelineBugfixes(unittest.TestCase):
    def setUp(self):
        self.session_dir = tempfile.mkdtemp(prefix="ys_wapiti_bugfix_")
        self.scan_id = "test_scan_wapiti_bugfixes"

    def tearDown(self):
        shutil.rmtree(self.session_dir, ignore_errors=True)

    def test_invoke_tool_with_profile_does_not_swallow_internal_type_or_value_error(self):
        for exc_cls in (TypeError, ValueError):
            calls = []

            def failing_tool(a, profile=None):
                calls.append((a, profile))
                raise exc_cls(f"internal {exc_cls.__name__}")

            with self.assertRaises(exc_cls):
                _invoke_tool_with_profile(failing_tool, "arg1", profile="comprehensive", extra_ignored=True)

            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0], ("arg1", "comprehensive"))

        # Still filters unsupported kwargs when signature does not accept them
        def narrow_tool(x):
            return f"ok:{x}"

        self.assertEqual(
            _invoke_tool_with_profile(narrow_tool, "v", profile="comprehensive", resume=True),
            "ok:v",
        )

        # Still falls back gracefully if inspect.signature raises ValueError/TypeError
        with patch("core.pipeline.inspect.signature", side_effect=ValueError("no signature")):
            calls_fb = []

            def target_fn(x, **kw):
                calls_fb.append((x, kw))
                return "fallback_ok"

            self.assertEqual(
                _invoke_tool_with_profile(target_fn, "y", profile="comprehensive"),
                "fallback_ok",
            )
            self.assertEqual(calls_fb, [("y", {"profile": "comprehensive"})])

    @patch("core.stage3_vulnerabilities.verify_wapiti_image_identity", return_value=True)
    @patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None)
    @patch("core.wapiti_session_extractor.discover_spa_inputs_from_js_bundles")
    @patch("core.stage3_vulnerabilities.run_docker_tool")
    @patch("core.stage3_vulnerabilities.update_status")
    def test_run_wapiti_dast_serializes_merged_swagger_info_checkpoint(
        self, mock_update, mock_docker, mock_spa, mock_openapi, mock_verify
    ):
        mock_docker.return_value = (True, "")
        mock_spa.return_value = (
            [
                {
                    "url": "https://library.example.com/api/books.json",
                    "method": "GET",
                    "source": "spa_js",
                }
            ],
            [],
            {"origin": "https://library.example.com", "endpoints_found": 1},
        )

        ok, _findings = run_wapiti_dast(
            self.session_dir,
            self.scan_id,
            ["https://library.example.com"],
            profile="comprehensive",
        )
        self.assertTrue(ok)

        call_kwargs = mock_docker.call_args[1] if mock_docker.call_args[1] else {}
        args = call_kwargs.get("args") or mock_docker.call_args[0][1]
        self.assertIn("--scope", args)
        self.assertEqual(args[args.index("--scope") + 1], "subdomain")

        bundles = sorted(glob.glob(os.path.join(self.session_dir, "wapiti_origins", "origin_*.json")))
        self.assertEqual(len(bundles), 1)
        with open(bundles[0], "r", encoding="utf-8") as bf:
            bundle = json.load(bf)
        self.assertEqual(bundle.get("status"), "completed")
        sw_info = bundle.get("swagger_info")
        self.assertIsInstance(sw_info, dict)
        self.assertIsInstance(sw_info.get("swagger_paths"), list)
        self.assertIn("/api/books.json", sw_info["swagger_paths"])

    @patch("core.stage3_vulnerabilities.verify_wapiti_image_identity", return_value=True)
    @patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None)
    @patch("core.wapiti_session_extractor.discover_spa_inputs_from_js_bundles", return_value=([], [], {}))
    @patch("core.stage3_vulnerabilities.run_docker_tool")
    @patch("core.stage3_vulnerabilities.update_status")
    def test_run_wapiti_dast_preserves_traceback_tail_in_failed_targets(
        self, mock_update, mock_docker, mock_spa, mock_openapi, mock_verify
    ):
        long_tb = (
            "Process returned code 1: Traceback (most recent call last):\n"
            + '  File "/usr/local/lib/python3.13/site-packages/wapitiCore/net/explorer.py", line 123, in async_explore\n' * 15
            + "RuntimeError: exact_root_cause_marker"
        )
        mock_docker.return_value = (False, long_tb)

        ok, _findings = run_wapiti_dast(
            self.session_dir,
            self.scan_id,
            ["https://example.com"],
            profile="comprehensive",
        )
        self.assertFalse(ok)

        meta_path = os.path.join(self.session_dir, "wapiti_metadata.json")
        with open(meta_path, "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        failed = meta.get("failed_targets") or []
        self.assertEqual(len(failed), 1)
        self.assertIn("RuntimeError: exact_root_cause_marker", failed[0].get("error", ""))

    def test_sanitize_pg_text_and_json_strips_nul_bytes_and_surrogates(self):
        self.assertIsNone(_sanitize_pg_text(None))
        self.assertEqual(_sanitize_pg_text("wOF2\x00\x01font"), "wOF2\x01font")
        surrogate_cleaned = _sanitize_pg_text("ok\ud800bad\x00end")
        self.assertNotIn("\x00", surrogate_cleaned)
        surrogate_cleaned.encode("utf-8")

        payload = {
            "ok\x00key": "wOF2\x00\x01font",
            "nested": [{"body": "a\x00b\ud800c"}, True, False, 42, 3.14, None],
            "flag": True,
            "count": 7,
            "ratio": 1.5,
            "empty": None,
        }
        cleaned = _sanitize_pg_json(payload)
        dumped = json.dumps(cleaned)
        self.assertNotIn("\\u0000", dumped)
        self.assertNotIn("\x00", dumped)
        self.assertEqual(cleaned["okkey"], "wOF2\x01font")
        self.assertIs(cleaned["flag"], True)
        self.assertEqual(cleaned["count"], 7)
        self.assertEqual(cleaned["ratio"], 1.5)
        self.assertIsNone(cleaned["empty"])
        self.assertIs(cleaned["nested"][1], True)
        self.assertIs(cleaned["nested"][2], False)
        self.assertEqual(cleaned["nested"][3], 42)
        self.assertEqual(cleaned["nested"][4], 3.14)
        self.assertIsNone(cleaned["nested"][5])

    def test_parse_wapiti_json_output_omits_binary_woff2_body_excerpt(self):
        raw_path = os.path.join(self.session_dir, "wapiti_binary_test.json")
        wapiti_raw = {
            "classifications": {
                "HTTP Strict Transport Security (HSTS)": {
                    "desc": "HSTS missing",
                    "sol": "Add HSTS",
                    "ref": {},
                    "wstg": ["WSTG-CONF-07"],
                }
            },
            "vulnerabilities": {
                "HTTP Strict Transport Security (HSTS)": [
                    {
                        "method": "GET",
                        "path": "/assets/fonts/reem-kufi-arabic.woff2",
                        "info": "Strict-Transport-Security is not set",
                        "level": 1,
                        "parameter": "",
                        "referer": "",
                        "module": "http_headers",
                        "http_request": "GET /assets/fonts/reem-kufi-arabic.woff2 HTTP/1.1\nHost: erp.example.com",
                        "curl_command": 'curl "https://erp.example.com/assets/fonts/reem-kufi-arabic.woff2"',
                        "detail": {
                            "response": {
                                "status_code": 200,
                                "headers": [["content-type", "font/woff2"]],
                                "body": "wOF2\x00\x01\x00\x00binaryfontdata",
                            }
                        },
                    }
                ]
            },
            "anomalies": {},
            "additionals": {},
        }
        with open(raw_path, "w", encoding="utf-8") as fh:
            json.dump(wapiti_raw, fh)

        findings, _counts = parse_wapiti_json_output(raw_path, "https://erp.example.com")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        body_ex = f["response_evidence"]["body_excerpt"]
        src_body_ex = f["source_evidence"]["response_body_excerpt"]
        self.assertIn("[binary response body omitted", body_ex)
        self.assertIn("[binary response body omitted", src_body_ex)
        dumped = json.dumps(findings)
        self.assertNotIn("\\u0000", dumped)
        self.assertNotIn("\x00", dumped)

    def test_ingest_vulnerabilities_sanitizes_nul_bytes_before_db_insert(self):
        fake_db = MagicMock()
        added_objs = []
        fake_db.add.side_effect = lambda obj: added_objs.append(obj)
        fake_catalog = MagicMock()
        fake_catalog.id = 101

        vuln = {
            "id": "WAP-WEB_HEAD-TEST",
            "title": "HSTS Missing",
            "severity": "LOW",
            "url": "https://erp.example.com/font\x00.woff2",
            "source": "Wapiti\x00DAST",
            "status": "open\x00",
            "evidence": "curl https://erp.example.com/font\x00.woff2",
            "response_evidence": {"body_excerpt": "wOF2\x00\x01\x00\x00binary"},
            "source_evidence": {"response_body_excerpt": "wOF2\x00\x01\x00\x00binary"},
        }

        with patch("core.db_service.get_or_create_catalog_entry", return_value=fake_catalog):
            created = ingest_vulnerabilities(
                fake_db,
                self.scan_id,
                [vuln],
                replace_existing=False,
                commit=False,
            )

        self.assertEqual(len(created), 1)
        finding = created[0]
        self.assertNotIn("\x00", finding.affected_url)
        self.assertNotIn("\x00", finding.source)
        self.assertNotIn("\x00", finding.status)
        self.assertNotIn("\x00", finding.evidence)
        raw_dumped = json.dumps(finding.raw_output)
        self.assertNotIn("\\u0000", raw_dumped)
        self.assertNotIn("\x00", raw_dumped)
        self.assertEqual(finding.raw_output["response_evidence"]["body_excerpt"], "wOF2\x01binary")


if __name__ == "__main__":
    unittest.main()
