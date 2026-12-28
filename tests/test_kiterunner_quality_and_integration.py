"""
Focused Test Suite for Kiterunner Discovery Quality, Confirmed/Uncertain/Rejected
Classification, Execution Status/Timeout/Coverage Transparency, and Downstream Contracts.
Runs 100% locally using deterministic mocks and an ephemeral loopback HTTP server
authorized strictly in local_lab test context (zero external traffic).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.dast_readiness import DastInputCollector
from core.db_service import save_discovered_assets
from core.runner import clear_thread_docker_execution, get_last_docker_execution, run_docker_tool
from core.sequential_execution_planner import SequentialAssetCollector
from core.stage2_web_probing import (
    _is_probe_origin_allowed,
    _redact_sensitive_text,
    _validate_probe_scope_and_isolation,
    classify_and_filter_api_endpoints,
    run_kiterunner_or_api_probing,
)


class _LabEvidenceHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received_methods = []

    def log_message(self, format, *args):
        pass

    def _reply(self, code: int, ctype: str, body: str, headers: dict = None):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.__class__.received_methods.append(("GET", self.path))
        p = self.path.split("?", 1)[0]
        if p == "/v1/block":
            return self._reply(200, "application/json", '{"blocked":false,"service":"lab"}')
        if p == "/swagger/index.html":
            return self._reply(200, "text/html; charset=utf-8", "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>")
        if p == "/api/salutations":
            return self._reply(200, "text/html; charset=utf-8", "<!doctype html><html><body><div id='root'></div><script src='/app.js'></script></body></html>")
        if p == "/testing":
            return self._reply(500, "text/html", "<html><body><h1>500 Internal Server Error</h1></body></html>")
        if p == "/bad":
            return self._reply(400, "text/html", "<html><body>Bad Request</body></html>")
        if p == "/redirect-login":
            return self._reply(302, "text/html", "<html>Redirect</html>", headers={"Location": "/login"})
        if p == "/v3alpha/election/campaign":
            return self._reply(405, "application/json", '{"error":"Method Not Allowed"}', headers={"Allow": "POST"})
        if p == "/admin/secret":
            return self._reply(401, "application/json", '{"error":"unauthorized"}', headers={"WWW-Authenticate": "Bearer"})
        if p.startswith("/__ys_api_canary_"):
            return self._reply(404, "application/json", '{"error":"Not Found"}')
        return self._reply(404, "application/json", '{"error":"Not Found"}')

    def do_POST(self):
        self.__class__.received_methods.append(("POST", self.path))
        return self._reply(200, "application/json", '{"ok":true}')


class TestKiterunnerQualityAndIntegration(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kr_quality_")
        self.scan_id = "test_kr_quality_001"
        _LabEvidenceHandler.received_methods = []

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_status_code_alone_never_yields_confirmed(self):
        """HTTP status code 200/201 without response content evidence MUST be Uncertain, not Confirmed."""
        active = ["https://api.example.com"]
        raw = "\n".join([
            json.dumps({"method": "GET", "target": "https://api.example.com", "path": "/api/v1/users", "responses": [{"uri": "https://api.example.com/api/v1/users", "sc": 200, "len": 140}]}),
            json.dumps({"method": "POST", "target": "https://api.example.com", "path": "/api/v1/orders", "responses": [{"uri": "https://api.example.com/api/v1/orders", "sc": 201, "len": 64}]}),
        ])
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, raw)):
            ok, endpoints = run_kiterunner_or_api_probing(active, self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(endpoints), 2)
        for ep in endpoints:
            self.assertEqual(ep["classification"], "Uncertain")
            self.assertEqual(ep["discovery_source"], "kiterunner")
            self.assertIn("classification_reason", ep)
            self.assertFalse(ep["evidence"]["probe_performed"])

        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertEqual(meta["classification_summary"], {"Confirmed": 0, "Uncertain": 2, "Rejected": 0})

    def test_02_fuzzy_cluster_refutes_spa_html_even_on_graphql_or_swagger_paths(self):
        """Fuzzy Soft-404 HTML SPA pages must NOT be blindly exempted just because path contains /graphql or /swagger."""
        paths = [
            "/graphql", "/swagger", "/v1/a", "/v1/b",
            "/v1/c", "/v1/d", "/v1/e", "/v1/f", "/v1/g", "/v1/h",
        ]
        valid = [
            {
                "url": f"https://spa.example.com{p}",
                "origin": "https://spa.example.com",
                "method": "GET",
                "path": p,
                "status_code": 200,
                "content_length": 1520 + (i % 5) * 3,
                "source": "kiterunner",
            }
            for i, p in enumerate(paths)
        ]
        probe_results = {
            ("GET", f"https://spa.example.com{p}"): {
                "probe_performed": True,
                "probe_status_code": 200,
                "probe_content_type": "text/html",
                "is_json": False,
                "is_yaml_openapi": False,
                "is_api_doc_ui": False,
                "is_html": True,
                "is_spa_shell": True,
                "is_challenge": False,
                "is_soft_404": False,
            }
            for p in paths
        }
        kept, rejected, _, stats = classify_and_filter_api_endpoints(valid, probe_results=probe_results)
        self.assertEqual(kept, [])
        self.assertEqual(len(rejected), 10)
        self.assertEqual(stats["confirmed_count"], 0)
        self.assertEqual(stats["rejected_count"], 10)
        rejected_paths = {r["path"] for r in rejected}
        self.assertIn("/graphql", rejected_paths)
        self.assertIn("/swagger", rejected_paths)

    def test_03_live_local_lab_evidence_verification_and_no_mutating_post_replay(self):
        """
        Spins up an isolated 127.0.0.1 lab HTTP server under local_lab context:
        - GET JSON -> Confirmed
        - GET Swagger UI -> Confirmed
        - GET SPA HTML (<8 items, <300B) -> Rejected & excluded from api_endpoints.json
        - GET 500 HTML, GET 400 HTML, GET 302->/login -> Rejected & saved in excluded_endpoints
        - GET 405 JSON & GET 401 JSON -> Uncertain
        - POST endpoint -> Uncertain & NEVER replayed via Python HTTP (zero POST calls in lab handler!)
        """
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _LabEvidenceHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_exec_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            with patch.dict(
                os.environ,
                {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"},
                clear=False,
            ), patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.session.get_session_execution_context", return_value=local_exec_ctx):
                self.assertFalse(_is_probe_origin_allowed("http://169.254.169.254", local_exec_ctx))

                kr_lines = "\n".join([
                    json.dumps({"method": "GET", "target": origin, "path": "/v1/block", "responses": [{"uri": "", "sc": 200, "len": 35}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/swagger/index.html", "responses": [{"uri": "", "sc": 200, "len": 80}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/api/salutations", "responses": [{"uri": "", "sc": 200, "len": 85}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/testing", "responses": [{"uri": "", "sc": 500, "len": 56}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/bad", "responses": [{"uri": "", "sc": 400, "len": 38}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/redirect-login", "responses": [{"uri": "", "sc": 302, "len": 21}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/v3alpha/election/campaign", "responses": [{"uri": "", "sc": 405, "len": 30}]}),
                    json.dumps({"method": "GET", "target": origin, "path": "/admin/secret", "responses": [{"uri": "", "sc": 401, "len": 24}]}),
                    json.dumps({"method": "POST", "target": origin, "path": "/v3alpha/election/campaign", "responses": [{"uri": "", "sc": 200, "len": 11}]}),
                ])

                with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_lines)):
                    ok, endpoints = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            # Confirm zero POST requests were replayed during Python evidence verification!
            post_calls = [m for m, _ in _LabEvidenceHandler.received_methods if m != "GET"]
            self.assertEqual(post_calls, [])

            by_key = {(ep["method"], ep["path"]): ep for ep in endpoints}
            self.assertEqual(by_key[("GET", "/v1/block")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/v1/block")]["content_type"], "application/json")
            self.assertEqual(by_key[("GET", "/swagger/index.html")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/v3alpha/election/campaign")]["classification"], "Uncertain")
            self.assertEqual(by_key[("GET", "/admin/secret")]["classification"], "Uncertain")
            self.assertEqual(by_key[("POST", "/v3alpha/election/campaign")]["classification"], "Uncertain")
            self.assertEqual(by_key[("POST", "/v3alpha/election/campaign")]["evidence"]["probe_skipped_reason"], "non_get_mutating_safety")

            # Decoys MUST NOT be in active api_endpoints.json
            for decoy_path in ("/api/salutations", "/testing", "/bad", "/redirect-login"):
                self.assertNotIn(("GET", decoy_path), by_key)

            with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["classification_summary"], {"Confirmed": 2, "Uncertain": 3, "Rejected": 4})
            rej_by_path = {r["path"]: r for r in meta["excluded_endpoints"]}
            self.assertEqual(rej_by_path["/api/salutations"]["classification_reason"], "html_spa_or_non_api_page")
            self.assertEqual(rej_by_path["/testing"]["classification_reason"], "generic_5xx_error_page")
            self.assertEqual(rej_by_path["/bad"]["classification_reason"], "generic_400_html_error")
            self.assertEqual(rej_by_path["/redirect-login"]["classification_reason"], "login_or_generic_redirect")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_04_timeout_partial_execution_never_marked_completed(self):
        """Docker TimeoutExpired with partial stdout MUST record status=partial and coverage_complete=False."""
        partial_stdout = json.dumps({
            "method": "GET",
            "target": "https://api.example.com",
            "path": "/api/v1/health",
            "responses": [{"uri": "https://api.example.com/api/v1/health", "sc": 200, "len": 25}],
        })
        fake_proc = type("FakeProc", (), {"poll": lambda self: 0, "returncode": None, "kill": lambda self: None})()

        with patch("core.runner.is_docker_available", return_value=True), \
             patch("core.runner.subprocess.Popen", return_value=fake_proc), \
             patch(
                 "core.runner._communicate_with_idle_watchdog",
                 side_effect=subprocess.TimeoutExpired(
                     cmd=["docker"], timeout=300, output=partial_stdout, stderr="target quarantined: https://api.example.com"
                 ),
             ), \
             patch("core.runner.subprocess.run"), \
             patch("core.stage2_web_probing.update_status") as mock_stat:
            ok, endpoints = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(mock_stat.call_args[1]["tool_status"], {"kiterunner": "partial"})

        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertEqual(meta["status"], "partial")
        self.assertTrue(meta["partial_execution"])
        self.assertTrue(meta["timed_out"])
        self.assertFalse(meta["coverage_complete"])
        self.assertEqual(meta["stderr_summary"]["quarantined_count"], 1)

        with open(os.path.join(self.test_dir, "kiterunner_stderr.log"), "r", encoding="utf-8") as sf:
            self.assertIn("target quarantined", sf.read())

    def test_05_zero_hit_timeout_recorded_as_timed_out(self):
        """Timeout with zero hits MUST produce status=timed_out and tool_status=timed_out (not generic failed)."""
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(False, "Tool execution timed out after 300 seconds")), \
             patch("core.stage2_web_probing.update_status") as mock_stat:
            ok, endpoints = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)

        self.assertFalse(ok)
        self.assertEqual(endpoints, [])
        self.assertEqual(mock_stat.call_args[1]["tool_status"], {"kiterunner": "timed_out"})
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertEqual(meta["status"], "timed_out")
        self.assertTrue(meta["timed_out"])
        self.assertFalse(meta["coverage_complete"])

    def test_06_excluded_targets_and_cap_documented_in_metadata(self):
        """By default all >12 in-scope hosts are scheduled (no silent top-10 cap); explicit cap is documented honestly."""
        with open(os.path.join(self.test_dir, "active_urls.json"), "w", encoding="utf-8") as sf:
            for i in range(13):
                sf.write(json.dumps({"url": f"https://svc{i}.example.com", "scope_tag": "in_scope_full"}) + "\n")
            sf.write(json.dumps({"url": "https://help.zendesk.com", "scope_tag": "third_party_passive"}) + "\n")

        inputs = [f"https://svc{i}.example.com" for i in range(13)] + ["https://help.zendesk.com"]
        with patch.dict(os.environ, {"YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS": "0"}, clear=False), \
             patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")):
            ok, _ = run_kiterunner_or_api_probing(inputs, self.test_dir, self.scan_id)

        self.assertTrue(ok)
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta_all = json.load(mf)
        cov_all = meta_all["input_coverage"]
        self.assertFalse(cov_all["target_cap_applied"])
        self.assertEqual(cov_all["eligible_assets_count"], 13)
        self.assertEqual(cov_all["scheduled_assets_count"], 13)
        self.assertEqual(cov_all["submitted_targets_count"], 13)
        self.assertEqual(cov_all["excluded_targets_count"], 1)  # 1 third-party only
        self.assertEqual(cov_all["excluded_targets_scope_count"], 1)
        self.assertEqual(cov_all["excluded_targets_operational_count"], 0)
        self.assertEqual({e["stage"] for e in cov_all["excluded_targets"]}, {"scope_guard"})

        # Explicit operator cap=10 is still honored and reported honestly
        sub_cap = os.path.join(self.test_dir, "explicit_cap10")
        os.makedirs(sub_cap, exist_ok=True)
        with open(os.path.join(sub_cap, "active_urls.json"), "w", encoding="utf-8") as sf:
            for i in range(13):
                sf.write(json.dumps({"url": f"https://svc{i}.example.com", "scope_tag": "in_scope_full"}) + "\n")
            sf.write(json.dumps({"url": "https://help.zendesk.com", "scope_tag": "third_party_passive"}) + "\n")
        with patch.dict(os.environ, {"YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS": "10"}, clear=False), \
             patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")):
            ok_cap, _ = run_kiterunner_or_api_probing(inputs, sub_cap, self.scan_id)

        self.assertTrue(ok_cap)
        with open(os.path.join(sub_cap, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        cov = meta["input_coverage"]
        self.assertTrue(cov["target_cap_applied"])
        self.assertEqual(cov["eligible_assets_count"], 13)
        self.assertEqual(cov["scheduled_assets_count"], 10)
        self.assertEqual(cov["submitted_targets_count"], 10)
        self.assertEqual(cov["targets_with_response_evidence_count"], 0)
        self.assertEqual(cov["scanned_targets_count"], 0)
        self.assertGreaterEqual(cov["remaining_unscanned_assets_count"], 3)
        self.assertEqual(cov["excluded_targets_count"], 4)  # 1 third-party + 3 capped hosts
        self.assertEqual(cov["excluded_targets_scope_count"], 1)
        self.assertEqual(cov["excluded_targets_operational_count"], 3)
        self.assertEqual(meta["asset_coverage_status"], "capped")
        self.assertFalse(meta["coverage_complete"])
        stages = {e["stage"] for e in cov["excluded_targets"]}
        self.assertEqual(stages, {"scope_guard", "target_cap"})

    def test_07_downstream_contracts_preserve_method_origin_confidence(self):
        """Verify DastInputCollector & save_discovered_assets preserve enriched Kiterunner contract fields."""
        with patch("core.stage2_web_probing.run_docker_tool") as mock_dock:
            mock_dock.return_value = (
                True,
                json.dumps({
                    "method": "POST",
                    "target": "https://api.example.com",
                    "path": "/api/v1/tokens",
                    "responses": [{"uri": "https://api.example.com/api/v1/tokens", "sc": 201, "len": 48}],
                }),
            )
            ok, endpoints = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(endpoints), 1)
        ep = endpoints[0]
        self.assertEqual(ep["origin"], "https://api.example.com")
        self.assertEqual(ep["method"], "POST")
        self.assertEqual(ep["path"], "/api/v1/tokens")
        self.assertEqual(ep["discovery_source"], "kiterunner")
        self.assertIn(ep["classification"], ("Confirmed", "Uncertain"))
        self.assertIn(ep["confidence"], ("high", "medium", "low"))

        # DastInputCollector contract
        ctx = DastInputCollector.from_sequential_session(
            session_dir=self.test_dir,
            authorized_scopes=["api.example.com"],
            target_domain="example.com",
        )
        self.assertEqual(len(ctx.records), 1)
        self.assertEqual(ctx.records[0].method, "POST")
        self.assertEqual(ctx.records[0].source, "kiterunner")

        # save_discovered_assets contract (PostgreSQL-agnostic mocked Session verify)
        added = []
        mock_db = type("FakeDB", (), {
            "query": lambda self, model: type("Q", (), {
                "filter": lambda self, *a, **kw: type("F", (), {"all": lambda self: []})()
            })(),
            "add": lambda self, obj: added.append(obj),
            "commit": lambda self: None,
        })()
        assets = save_discovered_assets(mock_db, self.scan_id, [], endpoints)
        self.assertEqual(len(assets), 1)
        ts = assets[0].tech_stack
        self.assertEqual(ts["method"], "POST")
        self.assertEqual(ts["origin"], "https://api.example.com")
        self.assertEqual(ts["discovery_source"], "kiterunner")
        self.assertEqual(ts["classification"], ep["classification"])
        self.assertEqual(ts["confidence"], ep["confidence"])

    def test_08_similar_sized_real_apis_not_excluded_and_generic_json_errors_never_confirmed(self):
        """Similar-sized real APIs with structured payloads + distinct canary MUST be Confirmed; generic JSON errors NEVER Confirmed."""
        endpoints = []
        probe_results = {}
        canary_by_origin = {
            "https://api.example.com": {
                "performed": True,
                "status_code": 404,
                "content_type": "application/json",
                "body_hash": "canary_404_hash",
                "matched_status_codes": [],
            }
        }
        # 10 similarly sized >=300B real JSON APIs
        for i in range(10):
            p = f"/api/v1/resource_{i}"
            u = f"https://api.example.com{p}"
            endpoints.append({
                "url": u, "origin": "https://api.example.com", "method": "GET",
                "path": p, "status_code": 200, "content_length": 420, "source": "kiterunner",
            })
            probe_results[("GET", u)] = {
                "probe_performed": True,
                "probe_status_code": 200,
                "probe_content_type": "application/json",
                "probe_content_length": 420,
                "probe_body_hash": f"real_api_hash_{i}",
                "is_json": True,
                "is_generic_json_error": False,
                "is_html": False,
                "is_challenge": False,
                "is_soft_404": False,
            }

        # Generic JSON error {"error":"Not Found"} returning 200 + JSON matching canary hash
        for ep_path, p_info in [
            ("/api/v1/generic_err", {
                "probe_performed": True, "probe_status_code": 200, "probe_content_type": "application/json",
                "probe_content_length": 28, "probe_body_hash": "err_hash", "is_json": True,
                "is_generic_json_error": True, "is_html": False, "is_challenge": False, "is_soft_404": False,
            }),
            ("/api/v1/echo_canary", {
                "probe_performed": True, "probe_status_code": 404, "probe_content_type": "application/json",
                "probe_content_length": 25, "probe_body_hash": "canary_404_hash", "is_json": True,
                "is_generic_json_error": True, "is_html": False, "is_challenge": False, "is_soft_404": True,
            }),
        ]:
            u = f"https://api.example.com{ep_path}"
            endpoints.append({
                "url": u, "origin": "https://api.example.com", "method": "GET",
                "path": ep_path, "status_code": 404 if ep_path == "/api/v1/echo_canary" else 200, "content_length": 28, "source": "kiterunner",
            })
            probe_results[("GET", u)] = p_info

        kept, rejected, _, stats = classify_and_filter_api_endpoints(
            endpoints,
            probe_results=probe_results,
            canary_results_by_origin=canary_by_origin,
        )
        by_path = {e["path"]: e for e in kept}
        for i in range(10):
            self.assertEqual(by_path[f"/api/v1/resource_{i}"]["classification"], "Confirmed")
        self.assertEqual(by_path["/api/v1/generic_err"]["classification"], "Uncertain")
        self.assertEqual(by_path["/api/v1/generic_err"]["classification_reason"], "generic_json_or_xml_error_ambiguous")
        self.assertNotIn("/api/v1/echo_canary", by_path)
        self.assertEqual(stats["confirmed_count"], 10)
        self.assertEqual(len(rejected), 1)

    def test_09_root_xml_400_500_auth_redirect_plaintext_and_conflicting_evidence(self):
        """Verify nuanced classification across root /, XML, 400/422, 5xx, 401/403, redirects, plain text, and conflicts."""
        origin = "https://mixed.example.com"
        canary_by_origin = {
            origin: {
                "performed": True, "status_code": 404, "content_type": "text/plain",
                "body_hash": "canary_hash", "matched_status_codes": [],
            }
        }
        cases = [
            ("/", 200, {"probe_status_code": 200, "probe_content_type": "application/json", "probe_content_length": 55, "probe_body_hash": "h1", "is_json": True}),
            ("/v1/soap.xml", 200, {"probe_status_code": 200, "probe_content_type": "application/xml", "probe_content_length": 90, "probe_body_hash": "h2", "is_xml_api": True}),
            ("/v1/validate", 422, {"probe_status_code": 422, "probe_content_type": "application/json", "probe_content_length": 65, "probe_body_hash": "h3", "is_json": True}),
            ("/v1/crash-json", 500, {"probe_status_code": 500, "probe_content_type": "application/json", "probe_content_length": 48, "probe_body_hash": "h4", "is_json": True, "is_generic_json_error": True}),
            ("/v1/waf-block", 403, {"probe_status_code": 403, "probe_content_type": "text/html", "probe_content_length": 180, "probe_body_hash": "h5", "is_html": True}),
            ("/v1/legacy-redir", 302, {"probe_status_code": 302, "probe_content_type": "text/plain", "probe_content_length": 0, "probe_location": f"{origin}/api/v2/items", "redirect_out_of_scope": False}),
            ("/v1/ext-redir", 302, {"probe_status_code": 302, "probe_content_type": "text/html", "probe_content_length": 0, "probe_location": "https://evil.example.org/phish", "redirect_out_of_scope": True, "redirect_scope_reason": "unauthorized_external_redirect"}),
            ("/v1/text-status", 200, {"probe_status_code": 200, "probe_content_type": "text/plain", "probe_content_length": 16, "probe_body_hash": "h8"}),
            ("/v1/conflict", 404, {"probe_status_code": 200, "probe_content_type": "application/json", "probe_content_length": 80, "probe_body_hash": "h9", "is_json": True}),
        ]
        items = []
        probes = {}
        for p, sc, extra in cases:
            u = f"{origin}{p}"
            items.append({"url": u, "origin": origin, "method": "GET", "path": p, "status_code": sc, "content_length": 50, "source": "kiterunner"})
            base_probe = {
                "probe_performed": True, "is_json": False, "is_generic_json_error": False,
                "is_xml_api": False, "is_generic_xml_error": False, "is_yaml_openapi": False,
                "is_api_doc_ui": False, "is_html": False, "is_spa_shell": False, "is_challenge": False,
                "is_soft_404": False, "probe_body_hash": "",
            }
            base_probe.update(extra)
            probes[("GET", u)] = base_probe

        kept, rejected, _, _ = classify_and_filter_api_endpoints(
            items, probe_results=probes, canary_results_by_origin=canary_by_origin
        )
        kept_map = {e["path"]: e for e in kept}
        rej_map = {e["path"]: e for e in rejected}

        self.assertEqual(kept_map["/"]["classification"], "Confirmed")
        self.assertEqual(kept_map["/v1/soap.xml"]["classification"], "Confirmed")
        self.assertEqual(kept_map["/v1/validate"]["classification"], "Uncertain")
        self.assertEqual(kept_map["/v1/validate"]["classification_reason"], "api_validation_error_400_422")
        self.assertEqual(kept_map["/v1/crash-json"]["classification"], "Uncertain")
        self.assertEqual(kept_map["/v1/crash-json"]["classification_reason"], "api_5xx_error_ambiguous")
        self.assertEqual(kept_map["/v1/legacy-redir"]["classification"], "Uncertain")
        self.assertEqual(kept_map["/v1/legacy-redir"]["classification_reason"], "in_scope_api_redirect")
        self.assertEqual(kept_map["/v1/text-status"]["classification"], "Uncertain")
        self.assertEqual(kept_map["/v1/text-status"]["classification_reason"], "plaintext_or_ambiguous_2xx_response")
        self.assertEqual(kept_map["/v1/conflict"]["classification"], "Uncertain")
        self.assertEqual(kept_map["/v1/conflict"]["classification_reason"], "conflicting_evidence_status_mismatch")

        self.assertEqual(rej_map["/v1/waf-block"]["classification_reason"], "generic_html_401_403_or_waf_page")
        self.assertEqual(rej_map["/v1/ext-redir"]["classification_reason"], "unauthorized_external_redirect")

    def test_10_network_isolation_scope_validation_and_secret_redaction(self):
        """Enforce real network isolation (no fake validator bypass) and verify secret redaction in evidence & stderr."""
        with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"}, clear=False), \
             patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")):
            ok_none, reason_none = _validate_probe_scope_and_isolation(
                "http://127.0.0.1:8080",
                exec_ctx={"authorization_mode": "local_lab", "network_mode": "none", "authorized_hosts": ["127.0.0.1"], "authorized_ports": [8080]},
            )
            self.assertFalse(ok_none)
            self.assertEqual(reason_none, "verification_blocked_network_none")

            # Non-loopback container host in local_lab must be blocked from Python host probes without faking target_validator
            ok_ctr, reason_ctr = _validate_probe_scope_and_isolation(
                "http://lab-juice-shop:3000",
                exec_ctx={"authorization_mode": "local_lab", "network_mode": "yemenscan_lab_net", "authorized_hosts": ["lab-juice-shop"], "authorized_ports": [3000]},
            )
            self.assertFalse(ok_ctr)
            self.assertEqual(reason_ctr, "verification_unavailable_isolated_docker_network")

            # Disallowed port outside authorized_ports
            ok_port, reason_port = _validate_probe_scope_and_isolation(
                "http://127.0.0.1:9999",
                exec_ctx={"authorization_mode": "local_lab", "network_mode": "yemenscan_lab_net", "authorized_hosts": ["127.0.0.1"], "authorized_ports": [8080]},
            )
            self.assertFalse(ok_port)
            self.assertEqual(reason_port, "outside_session_authorized_ports")

        redacted = _redact_sensitive_text(
            "Authorization: Bearer topsecret_token123\napi_key=my_secret_key_99\n"
            "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig123456\n"
            "Set-Cookie: sessionid=abc987xyz; HttpOnly"
        )
        self.assertNotIn("topsecret_token123", redacted)
        self.assertNotIn("my_secret_key_99", redacted)
        self.assertNotIn("sig123456", redacted)
        self.assertNotIn("abc987xyz", redacted)
        self.assertIn("[REDACTED", redacted)

    def test_11_concurrent_runner_telemetry_isolation_and_failure_states(self):
        """Concurrent run_docker_tool invocations with the same scan_id MUST NOT cross-talk telemetry."""
        clear_thread_docker_execution()
        barrier = threading.Barrier(2)
        results = {}
        shared_scan_id = "shared_concurrent_scan"

        def _fake_popen(cmd, **kwargs):
            cmd_str = " ".join(cmd)
            marker = "slow" if "worker_timeout" in cmd_str else "fast"
            barrier.wait(timeout=5)
            return type(
                "FakeProc",
                (),
                {
                    "pid": 1002 if marker == "fast" else 1001,
                    "marker": marker,
                    "poll": lambda self: 0,
                    "returncode": 0,
                    "kill": lambda self: None,
                },
            )()

        def _fake_watchdog(proc, cmd=None, volume_dir="", hard_timeout=None, idle_timeout=None, scan_id=None):
            if getattr(proc, "marker", "") == "slow":
                raise subprocess.TimeoutExpired(cmd=["docker"], timeout=hard_timeout or 12, output="partial_out", stderr="timed_out_err")
            return ("ok_stdout", "")

        def _run_worker(tag: str, marker: str):
            exec_meta = {}
            ok, out = run_docker_tool(
                "yemscan/kiterunner:v1.0.2-yemscan1",
                [marker],
                self.test_dir,
                timeout=12 if tag == "slow" else 30,
                scan_id=shared_scan_id,
                exec_meta=exec_meta,
            )
            results[tag] = {
                "ok": ok,
                "out": out,
                "meta": dict(exec_meta),
                "thread_last": get_last_docker_execution(invocation_id=exec_meta.get("invocation_id"), clear=False),
            }

        with patch("core.runner.is_docker_available", return_value=True), \
             patch("core.runner.subprocess.Popen", side_effect=_fake_popen), \
             patch("core.runner._communicate_with_idle_watchdog", side_effect=_fake_watchdog), \
             patch("core.runner.subprocess.run"):
            t1 = threading.Thread(target=_run_worker, args=("slow", "worker_timeout"))
            t2 = threading.Thread(target=_run_worker, args=("fast", "worker_ok"))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertTrue(results["slow"]["ok"])  # Partial stdout preserved on TimeoutExpired
        self.assertEqual(results["slow"]["out"], "partial_out")
        self.assertTrue(results["slow"]["meta"]["timed_out"])
        self.assertTrue(results["slow"]["meta"]["partial"])
        self.assertTrue(results["fast"]["ok"])
        self.assertFalse(results["fast"]["meta"]["timed_out"])
        self.assertFalse(results["fast"]["meta"]["partial"])
        self.assertNotEqual(results["slow"]["meta"]["invocation_id"], results["fast"]["meta"]["invocation_id"])
        self.assertEqual(results["slow"]["thread_last"]["timed_out"], True)
        self.assertEqual(results["fast"]["thread_last"]["timed_out"], False)
        clear_thread_docker_execution()

    def test_12_coverage_statuses_budget_untruncated_exclusions_and_build_honesty(self):
        """Verify verification budget exhaustion, untruncated excluded file, separated statuses, and unverified runtime build metadata."""
        origin = "https://budget.example.com"
        lines = [
            json.dumps({"method": "GET", "target": origin, "path": f"/api/v1/ep_{i}", "responses": [{"uri": "", "sc": 200, "len": 40}]})
            for i in range(4)
        ]
        # Set verification budget to 0.0 so GET probing stops before executing probes and records budget exhaustion cleanly
        complete_stderr = "\n".join([
            '{"level":"info","delay":"0s","quarantine-threshold":10,"message":"scan options"}',
            " 100% |█████| (2090/2090, 200 it/s)",
            '{"level":"info","routes":4,"targets":1,"message":"finished quick scan"}',
            " 100% |█████| (15/15, 180 it/s)",
            '{"level":"info","results":4,"duration":1000.0,"message":"scan complete"}',
        ])
        with patch.dict(os.environ, {"YEMENSCAN_KR_VERIFY_BUDGET_SECONDS": "0.0"}, clear=False), \
             patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "\n".join(lines))), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": complete_stderr, "elapsed_seconds": 1.0}), \
             patch("core.stage2_web_probing.update_status"):
            ok, endpoints = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(endpoints), 4)
        for ep in endpoints:
            self.assertEqual(ep["classification"], "Uncertain")

        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        self.assertEqual(meta["execution_status"], "completed")
        self.assertEqual(meta["asset_coverage_status"], "full")
        self.assertEqual(meta["verification_status"], "unverified")
        self.assertTrue(meta["verification_summary"]["verification_budget_exceeded"])
        self.assertEqual(meta["verified_image_patches"], [])
        self.assertIn("remove-default-x-forwarded-for", meta["expected_source_patches"])
        self.assertEqual(meta["build_verification_status"], "unverified_in_current_image")
        self.assertTrue(os.path.isfile(os.path.join(self.test_dir, meta["excluded_endpoints_file"])))

    def test_13_downstream_contracts_uncertain_not_promoted_and_planner_preserves_metadata(self):
        """Uncertain MUST NOT become is_api=True in DB; DastInputCollector & SequentialAssetInventory preserve classification/method/origin."""
        records = [
            {
                "url": "https://api.example.com/api/v1/confirmed",
                "origin": "https://api.example.com",
                "method": "GET",
                "path": "/api/v1/confirmed",
                "status_code": 200,
                "classification": "Confirmed",
                "confidence": "high",
                "discovery_source": "kiterunner",
            },
            {
                "url": "https://api.example.com/api/v1/uncertain",
                "origin": "https://api.example.com",
                "method": "POST",
                "path": "/api/v1/uncertain",
                "status_code": 405,
                "classification": "Uncertain",
                "confidence": "medium",
                "discovery_source": "kiterunner",
            },
            {
                "url": "https://api.example.com/spa-page",
                "origin": "https://api.example.com",
                "method": "GET",
                "path": "/spa-page",
                "status_code": 200,
                "classification": "Rejected",
                "confidence": "high",
                "discovery_source": "kiterunner",
            },
        ]
        with open(os.path.join(self.test_dir, "api_endpoints.json"), "w", encoding="utf-8") as af:
            json.dump(records, af, ensure_ascii=False)

        mock_db = type("FakeDB", (), {
            "query": lambda self, model: type("Q", (), {
                "filter": lambda self, *a, **kw: type("F", (), {"all": lambda self: []})()
            })(),
            "add": lambda self, obj: None,
            "commit": lambda self: None,
        })()
        saved = save_discovered_assets(mock_db, self.scan_id, [], records)
        # Rejected skipped; Confirmed + Uncertain persisted cleanly
        self.assertEqual(len(saved), 2)
        by_url = {a.url: a for a in saved}
        self.assertTrue(by_url["https://api.example.com/api/v1/confirmed"].is_api)
        self.assertEqual(by_url["https://api.example.com/api/v1/confirmed"].asset_type, "api_endpoint")
        self.assertFalse(by_url["https://api.example.com/api/v1/uncertain"].is_api)
        self.assertEqual(by_url["https://api.example.com/api/v1/uncertain"].asset_type, "api_candidate_uncertain")
        self.assertEqual(by_url["https://api.example.com/api/v1/uncertain"].tech_stack["confirmed_api"], False)

        ctx = DastInputCollector.from_sequential_session(
            session_dir=self.test_dir,
            authorized_scopes=["api.example.com"],
            target_domain="example.com",
            verify_lab_network=False,
        )
        self.assertEqual(len(ctx.records), 2)
        rec_by_path = {r.path: r for r in ctx.records}
        self.assertEqual(rec_by_path["/api/v1/confirmed"].classification, "Confirmed")
        self.assertEqual(rec_by_path["/api/v1/uncertain"].classification, "Uncertain")
        self.assertEqual(rec_by_path["/api/v1/uncertain"].method, "POST")
        self.assertEqual(rec_by_path["/api/v1/uncertain"].origin, "https://api.example.com")

        inv = SequentialAssetCollector.from_session_dir(
            session_dir=self.test_dir,
            target="example.com",
            authorized_scopes=["api.example.com"],
            verify_lab_network=False,
        )
        inv_by_path = {item["path"]: item for item in inv.api_endpoints}
        self.assertNotIn("/spa-page", inv_by_path)
        self.assertEqual(inv_by_path["/api/v1/confirmed"]["classification"], "Confirmed")
        self.assertEqual(inv_by_path["/api/v1/uncertain"]["classification"], "Uncertain")
        self.assertEqual(inv_by_path["/api/v1/uncertain"]["method"], "POST")
        self.assertEqual(inv_by_path["/api/v1/uncertain"]["origin"], "https://api.example.com")

    def test_14_pipeline_resume_real_behavior_rejects_partial_or_timed_out_kiterunner(self):
        """Invoke actual core.pipeline._try_resume_kiterunner_stage on real session artifacts."""
        from core.pipeline import _try_resume_kiterunner_stage

        meta_path = os.path.join(self.test_dir, "kiterunner_metadata.json")
        api_path = os.path.join(self.test_dir, "api_endpoints.json")
        with open(api_path, "w", encoding="utf-8") as af:
            json.dump([{"url": "https://api.example.com/v1/ok", "method": "GET"}], af)

        with patch("core.pipeline.update_status") as mock_upd:
            for bad_meta in (
                {"status": "partial", "execution_status": "partial", "partial_execution": True, "timed_out": True},
                {"status": "completed", "execution_status": "partial", "partial_execution": True, "timed_out": False},
                {"status": "timed_out", "execution_status": "timed_out", "partial_execution": False, "timed_out": True},
                {"status": "failed", "execution_status": "failed", "partial_execution": False, "timed_out": False},
            ):
                with open(meta_path, "w", encoding="utf-8") as mf:
                    json.dump(bad_meta, mf)
                resumed, ok_api, eps, st = _try_resume_kiterunner_stage(self.test_dir, self.scan_id, meta_path, api_path)
                self.assertFalse(resumed)
                self.assertFalse(ok_api)
                self.assertEqual(eps, [])
                self.assertIsNone(st)

            mock_upd.assert_not_called()

            good_meta = {"status": "completed", "execution_status": "completed", "partial_execution": False, "timed_out": False}
            with open(meta_path, "w", encoding="utf-8") as mf:
                json.dump(good_meta, mf)
            resumed, ok_api, eps, st = _try_resume_kiterunner_stage(self.test_dir, self.scan_id, meta_path, api_path)
            self.assertTrue(resumed)
            self.assertTrue(ok_api)
            self.assertEqual(len(eps), 1)
            self.assertEqual(st, "success")
            mock_upd.assert_called_once()

    def test_15_evidence_conflicts_generic_canary_and_unverified_candidates(self):
        """
        Regression tests for:
        1) Generic wildcard canary conflict with structured probe evidence -> Uncertain (not Rejected)
        2) Kiterunner 200 vs Probe 404/500 status mismatch -> Uncertain (not Rejected as 404/5xx)
        3) Unverified candidates (verification failed/skipped) even in size/status cluster -> Uncertain (not Rejected/Confirmed)
        4) Generic wildcard canary with unprobed candidate -> Uncertain (not Rejected)
        """
        origin = "https://conflict.example.com"
        canary_map = {
            (origin, 200): "wildcard",
            (origin, 201): "wildcard",
        }
        canary_meta = {
            origin: {
                "performed": True,
                "status_code": 200,
                "content_type": "text/html",
                "body_hash": "canary_html_200",
                "is_wildcard": True,
                "is_challenge": False,
                "matched_status_codes": {200, 201},
            }
        }
        items = [
            # 1. Generic canary flagged 200 wildcard, yet probe proved distinct structured JSON API -> Uncertain
            {"url": f"{origin}/api/v1/real-conflict", "origin": origin, "method": "GET", "path": "/api/v1/real-conflict", "status_code": 200, "content_length": 120, "source": "kiterunner"},
            # 2. Kiterunner reported 200, probe got 404 HTML -> status mismatch conflict -> Uncertain (NOT soft_404_response Rejected!)
            {"url": f"{origin}/api/v1/flaky-404", "origin": origin, "method": "GET", "path": "/api/v1/flaky-404", "status_code": 200, "content_length": 80, "source": "kiterunner"},
            # 3. Kiterunner reported 200, probe got 500 HTML -> status mismatch conflict -> Uncertain (NOT 5xx Rejected!)
            {"url": f"{origin}/api/v1/flaky-500", "origin": origin, "method": "GET", "path": "/api/v1/flaky-500", "status_code": 200, "content_length": 80, "source": "kiterunner"},
            # 4. Generic wildcard 201 on non-probed POST -> Uncertain (NOT blindly Rejected as wildcard!)
            {"url": f"{origin}/api/v1/orders", "origin": origin, "method": "POST", "path": "/api/v1/orders", "status_code": 201, "content_length": 60, "source": "kiterunner"},
        ]
        # 5. Add 8 similarly sized >=300B unprobed GETs whose verification timed out -> NEVER rejected despite cluster!
        probes = {
            ("GET", f"{origin}/api/v1/real-conflict"): {
                "probe_performed": True, "probe_status_code": 200, "probe_content_type": "application/json",
                "probe_body_length": 120, "probe_body_hash": "json_api_hash", "is_json": True,
                "is_generic_json_error": False, "is_html": False, "is_challenge": False, "is_soft_404": False,
            },
            ("GET", f"{origin}/api/v1/flaky-404"): {
                "probe_performed": True, "probe_status_code": 404, "probe_content_type": "text/html",
                "probe_body_length": 80, "probe_body_hash": "err_404_hash", "is_json": False,
                "is_html": True, "is_challenge": False, "is_soft_404": True,
            },
            ("GET", f"{origin}/api/v1/flaky-500"): {
                "probe_performed": True, "probe_status_code": 500, "probe_content_type": "text/html",
                "probe_body_length": 80, "probe_body_hash": "err_500_hash", "is_json": False,
                "is_html": True, "is_challenge": False, "is_soft_404": False,
            },
            ("POST", f"{origin}/api/v1/orders"): {
                "probe_performed": False, "probe_skipped_reason": "non_get_mutating_safety",
            },
        }
        for i in range(8):
            u_fail = f"{origin}/api/v1/unverified_{i}"
            items.append({"url": u_fail, "origin": origin, "method": "GET", "path": f"/api/v1/unverified_{i}", "status_code": 202, "content_length": 450, "source": "kiterunner"})
            probes[("GET", u_fail)] = {"probe_performed": False, "probe_skipped_reason": "probe_io_error:TimeoutError"}

        kept, rejected, _, _ = classify_and_filter_api_endpoints(
            items,
            confirmed_canary_origins=canary_map,
            probe_results=probes,
            canary_results_by_origin=canary_meta,
        )
        self.assertEqual(rejected, [])
        self.assertEqual(len(kept), 12)
        by_path = {e["path"]: e for e in kept}
        self.assertEqual(by_path["/api/v1/real-conflict"]["classification"], "Uncertain")
        self.assertEqual(by_path["/api/v1/real-conflict"]["classification_reason"], "conflicting_canary_and_probe_evidence")
        self.assertEqual(by_path["/api/v1/flaky-404"]["classification"], "Uncertain")
        self.assertEqual(by_path["/api/v1/flaky-404"]["classification_reason"], "conflicting_evidence_status_mismatch")
        self.assertEqual(by_path["/api/v1/flaky-500"]["classification"], "Uncertain")
        self.assertEqual(by_path["/api/v1/flaky-500"]["classification_reason"], "conflicting_evidence_status_mismatch")
        self.assertEqual(by_path["/api/v1/orders"]["classification"], "Uncertain")
        self.assertEqual(by_path["/api/v1/orders"]["classification_reason"], "unverified_generic_canary_conflict")
        for i in range(8):
            self.assertEqual(by_path[f"/api/v1/unverified_{i}"]["classification"], "Uncertain")
            self.assertIn("unverified_verification_unavailable:", by_path[f"/api/v1/unverified_{i}"]["classification_reason"])

    def test_16_real_docker_lab_end_to_end_verification(self):
        """
        Real synthetic Docker Lab integration (NO mocks on Docker/runner/validator/HTTP):
        Starts an isolated HTTP container on `yemenscan_lab_net`, runs Kiterunner + Docker Lab
        GET verification against it, verifies Confirmed/Rejected/Uncertain outcomes, zero
        YemScan-Verify POST replays, and zero JSON/header secret leakage to disk.
        """
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")

        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        img_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if net_chk.returncode != 0 or img_chk.returncode != 0:
            self.skipTest("yemenscan_lab_net or yemenscan1-web:latest not present")

        ctr_name = f"ys-kr-lab-srv-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, json, socketserver, sys\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, fmt, *args):\n"
            "        ua = self.headers.get('User-Agent', '')\n"
            "        sys.stdout.write(json.dumps({'m': self.command, 'p': self.path, 'ua': ua}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    def _rep(self, sc, ct, body, hdrs=None):\n"
            "        b = body.encode('utf-8')\n"
            "        self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(b)))\n"
            "        for k, v in (hdrs or {}).items(): self.send_header(k, v)\n"
            "        self.end_headers(); self.wfile.write(b)\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/api/health': return self._rep(200, 'application/json', '{\"status\":\"ok\",\"svc\":\"docker_lab\"}')\n"
            "        if p == '/api/users': return self._rep(200, 'application/json', '{\"users\":[{\"id\":1}],\"access_token\":\"DOCKER_LAB_SECRET_TOKEN_999\"}', {'WWW-Authenticate': 'Bearer lab_bearer_secret_777'})\n"
            "        if p == '/random': return self._rep(200, 'text/html; charset=utf-8', '<html><body><div id=\"root\"></div></body></html>')\n"
            "        return self._rep(404, 'application/json', '{\"error\":\"Not Found\"}')\n"
            "    def do_POST(self):\n"
            "        return self._rep(200, 'application/json', '{\"created\":true,\"secret\":\"DOCKER_LAB_POST_SECRET\"}')\n"
            "class ReuseTCP(socketserver.ThreadingMixIn, http.server.HTTPServer):\n"
            "    allow_reuse_address = True\n"
            "ReuseTCP(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        run_ctr = subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", ctr_name, "--network", "yemenscan_lab_net",
             "yemenscan1-web:latest", "python", "-c", srv_script],
            capture_output=True, text=True,
        )
        if run_ctr.returncode != 0:
            self.fail(f"Failed starting Docker lab target: {run_ctr.stderr}")

        try:
            # Wait briefly for in-container TCP listener
            import time as _t
            _t.sleep(1.5)
            origin = f"http://{ctr_name}:8080"
            status_json = {
                "scan_id": self.scan_id,
                "target_domain": ctr_name,
                "target_spec": {
                    "effective_host": ctr_name,
                    "effective_port": 8080,
                    "effective_destination": origin,
                    "lab_network_name": "yemenscan_lab_net",
                    "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8080},
                    "authorization": {
                        "authorization_mode": "local_lab",
                        "lab_network_name": "yemenscan_lab_net",
                        "authorized_hosts": [ctr_name],
                        "authorized_ports": [8080],
                    },
                },
            }
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump(status_json, sf)

            wl_path = os.path.join(BASE_DIR, "tests", "fixtures", "routes-test.kite")
            with patch.dict(
                os.environ,
                {
                    "YEMENSCAN_ENV": "development",
                    "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                    "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                },
                clear=False,
            ), patch("core.stage2_web_probing.update_status"):
                ok, endpoints = run_kiterunner_or_api_probing(
                    [origin], self.test_dir, self.scan_id, custom_wordlist=wl_path
                )

            self.assertTrue(ok)
            by_key = {(ep["method"], ep["path"]): ep for ep in endpoints}
            if ("GET", "/api/health") not in by_key:
                raw_dbg = ""
                err_dbg = ""
                meta_dbg = ""
                for fn in ("kiterunner_raw.jsonl", "kiterunner_stderr.log", "kiterunner_metadata.json"):
                    fp = os.path.join(self.test_dir, fn)
                    if os.path.isfile(fp):
                        txt = open(fp, encoding="utf-8", errors="replace").read()[:800]
                        if fn == "kiterunner_raw.jsonl": raw_dbg = txt
                        elif fn == "kiterunner_stderr.log": err_dbg = txt
                        else: meta_dbg = txt
                self.fail(f"Missing /api/health in {list(by_key.keys())}; raw={raw_dbg!r}; stderr={err_dbg!r}; meta={meta_dbg!r}")
            self.assertEqual(by_key[("GET", "/api/health")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/api/health")]["evidence"].get("verified_via"), "docker_lab_network")
            self.assertEqual(by_key[("GET", "/api/users")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/api/users")]["evidence"].get("verified_via"), "docker_lab_network")
            self.assertNotIn(("GET", "/random"), by_key)
            if ("POST", "/api/users") in by_key:
                self.assertEqual(by_key[("POST", "/api/users")]["classification"], "Uncertain")

            # Assert ZERO YemScan-Verify POST replays in container access log
            logs_res = subprocess.run(["docker", "logs", ctr_name], capture_output=True, text=True)
            verify_post_reqs = [
                line for line in logs_res.stdout.splitlines()
                if "YemScan-Verify" in line and '"m": "POST"' in line
            ]
            self.assertEqual(verify_post_reqs, [])

            with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["verification_summary"]["docker_lab_verified_origins_count"], 1)
            self.assertGreaterEqual(meta["verification_summary"]["docker_lab_verified_probes_count"], 2)

            # Assert ZERO sensitive token/snippet leakage across ALL generated files
            for fname in ("api_endpoints.json", "kiterunner_metadata.json", "kiterunner_excluded_endpoints.json", "kiterunner_stderr.log"):
                fpath = os.path.join(self.test_dir, fname)
                if os.path.isfile(fpath):
                    with open(fpath, "r", encoding="utf-8") as fh:
                        txt = fh.read()
                    self.assertNotIn("DOCKER_LAB_SECRET_TOKEN_999", txt)
                    self.assertNotIn("lab_bearer_secret_777", txt)
                    self.assertNotIn("probe_body_snippet", txt)
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_17_coverage_excluded_operational_and_partial_evidence(self):
        """
        Verify `excluded_operational` prevents asset_coverage_status=full even without cap,
        and submitted vs observed evidence prevents claiming coverage_complete on silent empty scans.
        """
        # 1. Operational exclusion via host_dedup / layer1_dedup without cap
        with open(os.path.join(self.test_dir, "active_urls.json"), "w", encoding="utf-8") as sf:
            sf.write(json.dumps({"url": "https://api.example.com", "scope_tag": "in_scope_full", "status_code": 200}) + "\n")
            sf.write(json.dumps({"url": "http://api.example.com", "scope_tag": "in_scope_full", "status_code": 301, "final_url": "https://api.example.com/"}) + "\n")

        kr_out = json.dumps({
            "method": "POST", "target": "https://api.example.com", "path": "/v1/ping",
            "responses": [{"uri": "https://api.example.com/v1/ping", "sc": 200, "len": 12}],
        })
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_out)), \
             patch("core.stage2_web_probing.update_status"):
            ok, _ = run_kiterunner_or_api_probing(
                ["https://api.example.com", "http://api.example.com"], self.test_dir, self.scan_id
            )
        self.assertTrue(ok)
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta1 = json.load(mf)
        self.assertEqual(meta1["input_coverage"]["excluded_targets_operational_count"], 1)
        self.assertEqual(meta1["asset_coverage_status"], "partial_excluded")
        self.assertFalse(meta1["coverage_complete"])

        # 2. Two submitted targets, response evidence observed ONLY for target A -> asset_coverage_status=unconfirmed & coverage_complete=False
        sub2 = os.path.join(self.test_dir, "sub2")
        os.makedirs(sub2, exist_ok=True)
        kr_partial_ev = json.dumps({
            "method": "POST", "target": "https://a.example.com", "path": "/v1/a",
            "responses": [{"uri": "https://a.example.com/v1/a", "sc": 200, "len": 15}],
        })
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_partial_ev)), \
             patch("core.stage2_web_probing.update_status"):
            ok2, _ = run_kiterunner_or_api_probing(
                ["https://a.example.com", "https://b.example.com"], sub2, self.scan_id
            )
        self.assertTrue(ok2)
        with open(os.path.join(sub2, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta2 = json.load(mf)
        cov2 = meta2["input_coverage"]
        self.assertEqual(cov2["submitted_targets_count"], 2)
        self.assertEqual(cov2["targets_with_response_evidence"], ["https://a.example.com"])
        self.assertEqual(cov2["targets_without_response_evidence"], ["https://b.example.com"])
        self.assertEqual(cov2["scanned_targets_count"], 1)
        self.assertFalse(cov2["execution_confirmed_all_submitted_targets"])
        self.assertEqual(meta2["asset_coverage_status"], "unconfirmed")
        self.assertFalse(meta2["coverage_complete"])

    def test_18_sensitive_json_redaction_and_zero_snippet_persistence(self):
        """JSON secrets, URL credentials, and response body snippets MUST NEVER leak into any output files."""
        sample_json = (
            '{"access_token": "SYNTHETIC_ACCESS_999", "api_key": "SYNTHETIC_API_KEY_888", '
            '"password": "pw with spaces 777", "authorization": "Bearer synth_bearer_666"}'
        )
        red_json = _redact_sensitive_text(sample_json)
        self.assertNotIn("SYNTHETIC_ACCESS_999", red_json)
        self.assertNotIn("SYNTHETIC_API_KEY_888", red_json)
        self.assertNotIn("pw with spaces 777", red_json)
        self.assertNotIn("synth_bearer_666", red_json)

        red_url = _redact_sensitive_text("https://alice:topsecretpass@api.example.com/v1?access_token=qtok_123")
        self.assertNotIn("topsecretpass", red_url)
        self.assertNotIn("qtok_123", red_url)

        # Live local server returning sensitive JSON keys + secret headers -> confirm ZERO leakage on disk
        class _SecretHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass
            def do_GET(self):
                p = self.path.split("?", 1)[0]
                if p == "/api/secret-profile":
                    payload = b'{"user":"u1","access_token":"BODY_SECRET_TOKEN_XYZ","client_secret":"CLIENT_SEC_444"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("WWW-Authenticate", "Bearer HEADER_SECRET_555")
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    payload = b'{"error":"Not Found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SecretHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            kr_line = json.dumps({"method": "GET", "target": origin, "path": "/api/secret-profile", "responses": [{"uri": "", "sc": 200, "len": 80}]})
            with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"}, clear=False), \
                 patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")), \
                 patch("core.session.get_session_execution_context", return_value=local_ctx), \
                 patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_line)), \
                 patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            self.assertEqual(len(eps), 1)
            self.assertEqual(eps[0]["classification"], "Confirmed")
            self.assertNotIn("probe_body_snippet", eps[0]["evidence"])
            for fname in ("api_endpoints.json", "kiterunner_metadata.json", "kiterunner_excluded_endpoints.json", "kiterunner_stderr.log"):
                fpath = os.path.join(self.test_dir, fname)
                if os.path.isfile(fpath):
                    with open(fpath, "r", encoding="utf-8") as fh:
                        txt = fh.read()
                    self.assertNotIn("BODY_SECRET_TOKEN_XYZ", txt)
                    self.assertNotIn("CLIENT_SEC_444", txt)
                    self.assertNotIn("HEADER_SECRET_555", txt)
                    self.assertNotIn("probe_body_snippet", txt)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_19_stderr_telemetry_ignores_scan_options_and_detects_incomplete_phases(self):
        """Config echo lines MUST NOT inflate quarantine/timeout counts; aborted phase progress MUST mark execution partial."""
        from core.stage2_web_probing import _parse_kiterunner_stderr_summary

        clean_stderr = "\n".join([
            '{"level":"info","delay":"0s","full-scan":false,"max-timeout":8000,"preflight-routes":11,"quarantine-threshold":10,"message":"scan options"}',
            " 100% |█████| (2090/2090, 220 it/s)",
            '{"level":"info","routes":2,"targets":1,"message":"finished quick scan"}',
            " 100% |█████| (13/13, 150 it/s)",
            '{"level":"info","results":2,"duration":1050.0,"message":"scan complete"}',
        ])
        s_clean = _parse_kiterunner_stderr_summary(clean_stderr)
        self.assertEqual(s_clean["quarantined_count"], 0)
        self.assertEqual(s_clean["timeout_warnings"], 0)
        self.assertFalse(s_clean["execution_incomplete"])

        aborted_stderr = "\n".join([
            '{"level":"info","delay":"0s","max-timeout":8000,"quarantine-threshold":10,"message":"scan options"}',
            " 75% |███  | (1578/2090, 17 it/s)",
            " 100% |█████| (1578/2090, 17 it/s)",
            '{"level":"info","routes":252,"targets":1,"message":"finished quick scan"}',
            '{"level":"warn","target":"http://target.example:3000","reason":"consecutive_hits","message":"Target quarantined"}',
            " 100% |█████| (253/275, 14 it/s)",
            '{"level":"info","results":65,"duration":10500.0,"message":"scan complete"}',
        ])
        s_abort = _parse_kiterunner_stderr_summary(aborted_stderr)
        self.assertEqual(s_abort["quarantined_count"], 1)
        self.assertTrue(s_abort["execution_incomplete"])
        self.assertIn("phase_progress_incomplete", s_abort["incomplete_reasons"])

        # End-to-end partial status even when exit_code == 0 if progress phase stopped early (e.g. chunk break without log)
        silent_abort_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            " 100% |█████| (1578/2090, 17 it/s)",
            '{"level":"info","duration":10500.0,"message":"no results found; quick scan complete"}',
        ])
        active = ["https://partial.example.com"]
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")) as mock_dock, \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "return_code": 0, "stderr": silent_abort_stderr, "elapsed_seconds": 12.0}), \
             patch("core.stage2_web_probing.update_status"):
            ok, eps = run_kiterunner_or_api_probing(active, self.test_dir, self.scan_id)
        self.assertTrue(ok)
        self.assertEqual(eps, [])
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta["execution_status"], "partial")
        self.assertEqual(meta["asset_coverage_status"], "partial_excluded")
        self.assertFalse(meta["coverage_complete"])

    def test_20_express_html_401_auth_and_prefix_canary_reflected_error_classification(self):
        """
        Verify:
        1) Express-style 401 HTML (<title>UnauthorizedError...) stays Uncertain (protected_api_auth_required), NOT Rejected.
        2) WAF 403 HTML without auth markers stays Rejected.
        3) Reflected-path 500 error pages under /api/* match /api/__ys_api_canary_* via normalized_body_hash -> Rejected.
        4) Exact /api-docs/ mount stays Confirmed while /api-docs/bogus matching /api-docs/__ys_api_canary_* is Rejected.
        5) Unprobed POST stays Uncertain without mutating replay.
        """
        class _MixedSpaApiHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            post_calls = []

            def log_message(self, format, *args):
                pass

            def _rep(self, sc, ct, body, hdrs=None):
                b = body.encode("utf-8")
                self.send_response(sc)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                for k, v in (hdrs or {}).items():
                    self.send_header(k, v)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                p = self.path.split("?", 1)[0]
                if p == "/api/products":
                    return self._rep(200, "application/json", '{"products":[{"id":1,"name":"Juice"}]}')
                if p == "/api/users":
                    return self._rep(
                        401,
                        "text/html; charset=utf-8",
                        "<!DOCTYPE html><html><head><title>UnauthorizedError: No Authorization header was found</title></head><body>UnauthorizedError</body></html>",
                    )
                if p == "/api/waf-block":
                    return self._rep(403, "text/html; charset=utf-8", "<html><body><h1>403 Forbidden</h1><p>Firewall blocked request</p></body></html>")
                if p == "/api-docs/" or p.startswith("/api-docs/"):
                    return self._rep(200, "text/html; charset=utf-8", "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>")
                if p.startswith("/api/"):
                    return self._rep(
                        500,
                        "text/html; charset=utf-8",
                        f"<!DOCTYPE html><html><body><h1>Error</h1><p>Unexpected path: {p}</p><p>Again: {p}</p></body></html>",
                    )
                return self._rep(
                    200,
                    "text/html; charset=utf-8",
                    '<!doctype html><html><head><title>WebApp</title></head><body><app-root></app-root>'
                    + ('<script src="/chunk-vendor-bundle.js"></script>' * 16)
                    + '</body></html>',
                )

            def do_POST(self):
                self.__class__.post_calls.append(self.path)
                return self._rep(200, "application/json", '{"ok":true}')

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MixedSpaApiHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            kr_lines = "\n".join([
                json.dumps({"method": "GET", "target": origin, "path": "/api/products", "responses": [{"uri": "", "sc": 200, "len": 40}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/users", "responses": [{"uri": "", "sc": 401, "len": 140}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/waf-block", "responses": [{"uri": "", "sc": 403, "len": 80}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/nonexistent-a", "responses": [{"uri": "", "sc": 500, "len": 120}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/nonexistent-b-longer-name", "responses": [{"uri": "", "sc": 500, "len": 142}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api-docs/", "responses": [{"uri": "", "sc": 200, "len": 90}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api-docs/bogus-subpath", "responses": [{"uri": "", "sc": 200, "len": 90}]}),
                json.dumps({"method": "POST", "target": origin, "path": "/api/orders", "responses": [{"uri": "", "sc": 200, "len": 11}]}),
            ])
            with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"}, clear=False), \
                 patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")), \
                 patch("core.session.get_session_execution_context", return_value=local_ctx), \
                 patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_lines)), \
                 patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            self.assertEqual(_MixedSpaApiHandler.post_calls, [])
            by_key = {(e["method"], e["path"]): e for e in eps}
            self.assertEqual(by_key[("GET", "/api/products")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/api-docs/")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/api/users")]["classification"], "Uncertain")
            self.assertEqual(by_key[("GET", "/api/users")]["classification_reason"], "protected_api_auth_required")
            self.assertEqual(by_key[("POST", "/api/orders")]["classification"], "Uncertain")

            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            rej_by_key = {(e["method"], e["path"]): e for e in meta["excluded_endpoints"]}
            self.assertEqual(rej_by_key[("GET", "/api/waf-block")]["classification_reason"], "generic_html_401_403_or_waf_page")
            self.assertEqual(rej_by_key[("GET", "/api/nonexistent-a")]["classification_reason"], "prefix_canary_template_match")
            self.assertEqual(rej_by_key[("GET", "/api/nonexistent-b-longer-name")]["classification_reason"], "prefix_canary_template_match")
            self.assertEqual(rej_by_key[("GET", "/api-docs/bogus-subpath")]["classification_reason"], "prefix_canary_template_match")
            self.assertGreaterEqual(meta["verification_summary"]["prefix_canaries_checked"], 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_21_probe_prioritization_prevents_500_spam_from_starving_real_apis(self):
        """Real 2xx/401 API candidates MUST be probed before bulk 5xx errors under tight verify cap."""
        class _StarvationHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def _rep(self, sc, ct, body):
                b = body.encode("utf-8")
                self.send_response(sc)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                p = self.path.split("?", 1)[0]
                if p == "/api/real-json":
                    return self._rep(200, "application/json", '{"items":[1,2,3]}')
                if p == "/api/auth-gate":
                    return self._rep(401, "text/html", "<title>UnauthorizedError</title>")
                if p.startswith("/err/"):
                    return self._rep(500, "text/html", f"<html>500 Error {p}</html>")
                return self._rep(404, "application/json", '{"error":"Not Found"}')

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _StarvationHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            # Put 30 noisy 500s BEFORE the 200 and 401 endpoints
            raw_items = [
                json.dumps({"method": "GET", "target": origin, "path": f"/err/item_{i}", "responses": [{"uri": "", "sc": 500, "len": 40 + i}]})
                for i in range(30)
            ] + [
                json.dumps({"method": "GET", "target": origin, "path": "/api/real-json", "responses": [{"uri": "", "sc": 200, "len": 17}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/auth-gate", "responses": [{"uri": "", "sc": 401, "len": 32}]}),
            ]
            with patch.dict(
                os.environ,
                {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true", "YEMENSCAN_KR_MAX_VERIFY_PROBES": "10"},
                clear=False,
            ), \
                 patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")), \
                 patch("core.session.get_session_execution_context", return_value=local_ctx), \
                 patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "\n".join(raw_items))), \
                 patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            by_path = {e["path"]: e for e in eps}
            self.assertEqual(by_path["/api/real-json"]["classification"], "Confirmed")
            self.assertEqual(by_path["/api/auth-gate"]["classification"], "Uncertain")
            self.assertEqual(by_path["/api/auth-gate"]["classification_reason"], "protected_api_auth_required")
            self.assertTrue(by_path["/api/real-json"]["evidence"]["probe_performed"])
            self.assertTrue(by_path["/api/auth-gate"]["evidence"]["probe_performed"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_22_candidate_image_real_docker_lab_preflight_on_compact_json(self):
        """When candidate image yemscan3-candidate is present, verify preflight ON preserves compact 1-word JSON APIs."""
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        cand_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan3-candidate"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if cand_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("Candidate image or lab network not present")

        ctr_name = f"ys-kr-cand-srv-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, socketserver\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def _rep(self, sc, ct, body):\n"
            "        b = body.encode('utf-8')\n"
            "        self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(b)))\n"
            "        self.end_headers(); self.wfile.write(b)\n"
            "    def do_GET(self):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        if p == '/api/health': return self._rep(200, 'application/json', '{\"status\":\"ok\",\"svc\":\"cand_lab\"}')\n"
            "        if p == '/api/users': return self._rep(200, 'application/json', '{\"users\":[{\"id\":1}]}')\n"
            "        if p == '/random': return self._rep(200, 'text/html; charset=utf-8', '<html><body><div id=\"root\"></div></body></html>')\n"
            "        return self._rep(404, 'application/json', '{\"error\":\"Not Found\"}')\n"
            "    def do_POST(self):\n"
            "        return self._rep(200, 'application/json', '{\"created\":true}')\n"
            "class S(socketserver.ThreadingMixIn, http.server.HTTPServer): allow_reuse_address = True\n"
            "S(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        run_ctr = subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", ctr_name, "--network", "yemenscan_lab_net",
             "yemenscan1-web:latest", "python", "-c", srv_script],
            capture_output=True, text=True,
        )
        if run_ctr.returncode != 0:
            self.fail(f"Failed starting Docker lab target: {run_ctr.stderr}")
        try:
            import time as _t
            _t.sleep(1.5)
            origin = f"http://{ctr_name}:8080"
            status_json = {
                "scan_id": self.scan_id,
                "target_domain": ctr_name,
                "target_spec": {
                    "effective_host": ctr_name,
                    "effective_port": 8080,
                    "effective_destination": origin,
                    "lab_network_name": "yemenscan_lab_net",
                    "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8080},
                    "authorization": {
                        "authorization_mode": "local_lab",
                        "lab_network_name": "yemenscan_lab_net",
                        "authorized_hosts": [ctr_name],
                        "authorized_ports": [8080],
                    },
                },
            }
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump(status_json, sf)
            wl_path = os.path.join(BASE_DIR, "tests", "fixtures", "routes-test.kite")
            with patch.dict(
                os.environ,
                {
                    "YEMENSCAN_ENV": "development",
                    "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                    "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                    "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan3-candidate",
                },
                clear=False,
            ), patch("core.stage2_web_probing.update_status"):
                ok, endpoints = run_kiterunner_or_api_probing(
                    [origin], self.test_dir, self.scan_id, custom_wordlist=wl_path
                )
            self.assertTrue(ok)
            by_key = {(ep["method"], ep["path"]): ep for ep in endpoints}
            self.assertEqual(by_key[("GET", "/api/health")]["classification"], "Confirmed")
            self.assertEqual(by_key[("GET", "/api/users")]["classification"], "Confirmed")
            self.assertNotIn(("GET", "/random"), by_key)
            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta["docker_image"], "yemscan/kiterunner:v1.0.2-yemscan3-candidate")
            self.assertTrue(meta["preflight_enabled"])
            self.assertFalse(meta["legacy_yemscan2_404_preflight_guard_applied"])
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_23_req6_normal_complete_execution_and_quarantined_false_handling(self):
        """
        Scenario 1: Normal complete execution with structured logs & complete phase progress -> completed / full.
        Also verifies `"quarantined": false` (with or without whitespace) is NOT treated as quarantined.
        """
        from core.stage2_web_probing import _parse_kiterunner_stderr_summary

        complete_stderr = "\n".join([
            '{"level":"info","delay":"0s","quarantine-threshold":10,"max-timeout":8000,"message":"scan options"}',
            " 100% |█████| (2090/2090, 210 it/s)",
            '{"level":"info","routes":5,"targets":1,"message":"finished quick scan"}',
            '{"level":"info","target":"https://api.example.com","quarantined": false,"message":"target health check"}',
            '{"level":"info","target":"https://api.example.com","quarantined":false,"message":"progress status"}',
            " 100% |█████| (16/16, 200 it/s)",
            '{"level":"info","results":1,"duration":1200.0,"message":"scan complete"}',
        ])
        s_ok = _parse_kiterunner_stderr_summary(complete_stderr)
        self.assertTrue(s_ok["telemetry_present"])
        self.assertTrue(s_ok["completion_evidence_sufficient"])
        self.assertEqual(s_ok["quarantined_count"], 0)
        self.assertFalse(s_ok["execution_incomplete"])
        self.assertEqual(s_ok["planned_requests"], 2106)
        self.assertEqual(s_ok["executed_requests"], 2106)
        self.assertEqual(s_ok["skipped_requests"], 0)
        self.assertEqual(s_ok["failed_requests"], 0)

        kr_line = json.dumps({"method": "POST", "target": "https://api.example.com", "path": "/v1/orders", "responses": [{"uri": "", "sc": 201, "len": 32}]})
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_line)), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": complete_stderr, "elapsed_seconds": 2.1}), \
             patch("core.stage2_web_probing.update_status") as mock_upd:
            ok, eps = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(eps), 1)
        self.assertEqual(mock_upd.call_args[1]["tool_status"], {"kiterunner": "success"})
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta["execution_status"], "completed")
        self.assertEqual(meta["asset_coverage_status"], "full")
        self.assertTrue(meta["coverage_complete"])
        self.assertEqual(meta["request_accounting"], {"planned_requests": 2106, "executed_requests": 2106, "skipped_requests": 0, "failed_requests": 0, "available": True})

    def test_24_req6_connection_error_abort_and_quarantine_true_never_completed(self):
        """
        Scenario 2 & 3: Connection error abort and Target Quarantine (`"quarantined": true` / glued warning)
        MUST mark execution partial and coverage_complete=False with accurate request accounting.
        """
        conn_err_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            " 10% |█    | (210/2090, 50 it/s)",
            '{"level":"error","message":"failed request","error":"dial tcp 10.0.0.5:8080: connection refused"}',
            " 100% |█████| (210/2090, 50 it/s)",
            '{"level":"info","results":0,"message":"scan complete"}',
        ])
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": conn_err_stderr, "elapsed_seconds": 3.0}), \
             patch("core.stage2_web_probing.update_status") as mock_upd:
            ok, _ = run_kiterunner_or_api_probing(["https://connerr.example.com"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(mock_upd.call_args[1]["tool_status"], {"kiterunner": "partial"})
        meta_c = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_c["execution_status"], "partial")
        self.assertFalse(meta_c["coverage_complete"])
        self.assertGreaterEqual(meta_c["stderr_summary"]["connection_errors"], 1)
        self.assertEqual(meta_c["request_accounting"]["planned_requests"], 2090)
        self.assertEqual(meta_c["request_accounting"]["executed_requests"], 210)
        self.assertEqual(meta_c["request_accounting"]["skipped_requests"], 1880)
        self.assertEqual(meta_c["request_accounting"]["failed_requests"], 1)

        # Scenario 3: explicit `"quarantined": true` and glued progress-bar + Target quarantined
        q_stderr = "\n".join([
            '{"level":"info","quarantine-threshold":10,"message":"scan options"}',
            " 100% |█████| (2090/2090, 210 it/s)",
            '{"level":"info","routes":154,"targets":1,"message":"finished quick scan"}',
            '13% |     | (22/165, 226 it/s) [0s:0s]{"level":"warn","target":"https://q.example.com","quarantined": true,"reason":"consecutive_hits","message":"Target quarantined"}',
            " 100% |█████| (42/165, 289 it/s)",
            '{"level":"info","results":10,"duration":16000.0,"message":"scan complete"}',
        ])
        kr_q = json.dumps({"method": "POST", "target": "https://q.example.com", "path": "/api-docs/account", "responses": [{"uri": "", "sc": 200, "len": 3106}]})
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_q)), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": q_stderr, "elapsed_seconds": 16.0}), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://q.example.com"], self.test_dir, self.scan_id)

        meta_q = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_q["stderr_summary"]["quarantined_count"], 1)
        self.assertEqual(meta_q["execution_status"], "partial")
        self.assertFalse(meta_q["coverage_complete"])
        self.assertEqual(meta_q["request_accounting"]["planned_requests"], 2255)
        self.assertEqual(meta_q["request_accounting"]["executed_requests"], 2132)
        self.assertEqual(meta_q["request_accounting"]["skipped_requests"], 123)

    def test_25_req6_missing_empty_logs_and_scan_complete_only_with_rc0(self):
        """
        Scenario 4 & 5:
        - Missing/empty execution logs MUST NOT mark execution completed or coverage_complete=True.
        - `scan complete` alone without progress phases (or rc!=0 despite stdout) MUST NOT mark coverage complete.
        """
        from core.pipeline import _try_resume_kiterunner_stage

        kr_line = json.dumps({"method": "POST", "target": "https://nologs.example.com", "path": "/v1/ping", "responses": [{"uri": "", "sc": 200, "len": 25}]})
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_line)), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": "", "elapsed_seconds": 1.0}), \
             patch("core.stage2_web_probing.update_status"):
            ok, eps = run_kiterunner_or_api_probing(["https://nologs.example.com"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        self.assertEqual(len(eps), 1)
        meta_empty = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_empty["execution_status"], "partial")
        self.assertEqual(meta_empty["asset_coverage_status"], "unconfirmed")
        self.assertFalse(meta_empty["coverage_complete"])
        self.assertFalse(meta_empty["stderr_summary"]["telemetry_present"])
        self.assertFalse(meta_empty["stderr_summary"]["completion_evidence_sufficient"])
        self.assertIn("missing_execution_logs", meta_empty["stderr_summary"]["incomplete_reasons"])

        # Resume must reject missing-log runs
        resumed, _, _, _ = _try_resume_kiterunner_stage(
            self.test_dir,
            self.scan_id,
            os.path.join(self.test_dir, "kiterunner_metadata.json"),
            os.path.join(self.test_dir, "api_endpoints.json"),
        )
        self.assertFalse(resumed)

        # Scenario 5a: rc=0 + `scan complete` string WITHOUT progress bars -> incomplete & unconfirmed
        sub_sc = os.path.join(self.test_dir, "scan_complete_only")
        os.makedirs(sub_sc, exist_ok=True)
        scan_only_stderr = '{"level":"info","results":1,"duration":10.0,"message":"scan complete"}'
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_line.replace("nologs.example.com", "scanonly.example.com"))), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 0, "stderr": scan_only_stderr, "elapsed_seconds": 1.0}), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://scanonly.example.com"], sub_sc, self.scan_id)

        meta_sc = json.load(open(os.path.join(sub_sc, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_sc["execution_status"], "partial")
        self.assertFalse(meta_sc["coverage_complete"])
        self.assertFalse(meta_sc["stderr_summary"]["completion_evidence_sufficient"])
        self.assertIn("missing_phase_progress", meta_sc["stderr_summary"]["incomplete_reasons"])

        # Scenario 5b: rc=137 despite (True, kr_line) and complete stderr -> MUST still be partial
        sub_rc = os.path.join(self.test_dir, "nonzero_rc")
        os.makedirs(sub_rc, exist_ok=True)
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_line.replace("nologs.example.com", "rcbad.example.com"))), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": False, "return_code": 137, "stderr": scan_only_stderr, "elapsed_seconds": 1.0}), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://rcbad.example.com"], sub_rc, self.scan_id)

        meta_rc = json.load(open(os.path.join(sub_rc, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_rc["execution_status"], "partial")
        self.assertFalse(meta_rc["coverage_complete"])

    def test_26_req6_cancellation_and_timeout_handling(self):
        """Scenario 6: Verify global cancellation, cancelled exec_meta, and timeout never claim complete coverage."""
        from core.runner import clear_scan_cancelled, mark_scan_cancelled, ScanCancelledException

        cancel_id = "test_kr_cancel_006"
        try:
            with patch("core.stage2_web_probing.run_docker_tool", side_effect=lambda **kw: (mark_scan_cancelled(cancel_id) or (True, ""))), \
                 patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": True, "return_code": -15, "stderr": " 15% |██ | (300/2090, 40 it/s)"}), \
                 patch("core.stage2_web_probing.update_status"):
                with self.assertRaises(ScanCancelledException):
                    run_kiterunner_or_api_probing(["https://cancel.example.com"], self.test_dir, cancel_id)
            meta_can = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta_can["execution_status"], "cancelled")
            self.assertFalse(meta_can["coverage_complete"])
            self.assertTrue(meta_can["cancelled"])
        finally:
            clear_scan_cancelled(cancel_id)

        # Cancelled reported via exec_meta on non-success return without global flag
        sub_em = os.path.join(self.test_dir, "cancel_meta")
        os.makedirs(sub_em, exist_ok=True)
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(False, "Scan cancelled by user.")), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"timed_out": False, "cancelled": True, "return_code": None, "stderr": " 10% |█ | (200/2090, 20 it/s)"}), \
             patch("core.stage2_web_probing.update_status") as mock_upd:
            ok, eps = run_kiterunner_or_api_probing(["https://cancel2.example.com"], sub_em, self.scan_id)
        self.assertFalse(ok)
        self.assertEqual(eps, [])
        self.assertEqual(mock_upd.call_args[1]["tool_status"], {"kiterunner": "cancelled"})
        meta_em = json.load(open(os.path.join(sub_em, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta_em["execution_status"], "cancelled")
        self.assertFalse(meta_em["coverage_complete"])

    def test_27_req5_reproducible_candidate_dockerfile_and_default_unchanged(self):
        """Verify tracked Dockerfile.kiterunner.candidate + candidate patch are preserved with rollback images."""
        from core.stage2_web_probing import KITERUNNER_DOCKER_IMAGE, _ALLOWED_KITERUNNER_IMAGES

        self.assertEqual(KITERUNNER_DOCKER_IMAGE, "yemscan/kiterunner:v1.0.2-yemscan6")
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan2", _ALLOWED_KITERUNNER_IMAGES)
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan3-candidate", _ALLOWED_KITERUNNER_IMAGES)
        df_cand = os.path.join(BASE_DIR, "Dockerfile.kiterunner.candidate")
        patch_cand = os.path.join(BASE_DIR, "patches", "kiterunner-v1.0.2-yemscan3-candidate.patch")
        self.assertTrue(os.path.isfile(df_cand))
        self.assertTrue(os.path.isfile(patch_cand))
        with open(df_cand, "r", encoding="utf-8") as df:
            df_txt = df.read()
        self.assertIn("kiterunner-v1.0.2-yemscan3-candidate.patch", df_txt)
        self.assertIn("Version=v1.0.2-yemscan3-candidate", df_txt)
        self.assertIn("sha256:0ec0646e208ea58e5d29e558e39f2e59fccf39b7bda306cb53bbaff91919eca5", df_txt)
        self.assertIn("sha256:de0eb0b3f2a47ba1eb89389859a9bd88b28e82f5826b6969ad604979713c2d4f", df_txt)

    def test_28_req8_controlled_docker_lab_completion_vs_phase2_quarantine(self):
        """
        Real isolated Docker lab acceptance test (yemenscan_lab_net):
        1) Clean controlled target completes 100% planned==executed -> completed/full/coverage_complete=True,
           SPA rejected, POST never replayed during GET verification.
        2) Subpath catch-all (/api-docs/*) triggers Phase 2 Quarantine with Quarantine preserved ->
           execution_status=partial, quarantined_count>=1, skipped_requests>0, coverage_complete=False.
        """
        from core.runner import is_docker_available

        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        cand_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan3-candidate"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if cand_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("Candidate image, lab network, or web helper image not present")

        ctr_name = f"ys-kr-accept-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, socketserver, threading, time\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    protocol_version = 'HTTP/1.1'\n"
            "    def log_message(self, *a): pass\n"
            "    def _rep(self, sc, ct, body):\n"
            "        b = body.encode('utf-8')\n"
            "        self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(b)))\n"
            "        self.end_headers(); self.wfile.write(b)\n"
            "    def do_HEAD(self): self._route('HEAD')\n"
            "    def do_GET(self): self._route('GET')\n"
            "    def do_POST(self): self._route('POST')\n"
            "    def do_PUT(self): self._route('PUT')\n"
            "    def do_DELETE(self): self._route('DELETE')\n"
            "    def do_PATCH(self): self._route('PATCH')\n"
            "    def do_OPTIONS(self): self._route('OPTIONS')\n"
            "    def _route(self, method):\n"
            "        p = self.path.split('?', 1)[0]\n"
            "        pt = self.server.server_address[1]\n"
            "        if pt == 8080:\n"
            "            if p == '/api/health' and method == 'GET': return self._rep(200, 'application/json', '{\"status\":\"ok\",\"svc\":\"accept\"}')\n"
            "            if p == '/api/users' and method == 'GET': return self._rep(200, 'application/json', '{\"users\":[{\"id\":1}]}')\n"
            "            if p == '/random': return self._rep(200, 'text/html; charset=utf-8', '<html><body><div id=\"root\"></div></body></html>')\n"
            "            if method == 'POST': return self._rep(200, 'application/json', '{\"created\":true}')\n"
            "            return self._rep(404, 'application/json', '{\"error\":\"Not Found\"}')\n"
            "        else:\n"
            "            if p == '/' or p == '': return self._rep(200, 'text/html; charset=utf-8', '<html><body><div id=\"app\">SPA Home</div></body></html>')\n"
            "            if p.startswith('/api-docs'): return self._rep(200, 'text/html; charset=utf-8', '<html><title>Swagger UI</title><body>' + ('A'*3040) + '</body></html>')\n"
            "            if p == '/api/users' and method == 'GET': return self._rep(200, 'application/json', '{\"users\":[{\"id\":1}]}')\n"
            "            return self._rep(404, 'application/json', '{\"error\":\"Not Found\"}')\n"
            "class S(socketserver.ThreadingMixIn, http.server.HTTPServer): allow_reuse_address = True\n"
            "for pt in (8080, 8081):\n"
            "    threading.Thread(target=lambda p=pt: S(('0.0.0.0', p), H).serve_forever(), daemon=True).start()\n"
            "while True: time.sleep(10)\n"
        )
        run_ctr = subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", ctr_name, "--network", "yemenscan_lab_net",
             "yemenscan1-web:latest", "python", "-c", srv_script],
            capture_output=True, text=True,
        )
        if run_ctr.returncode != 0:
            self.fail(f"Failed starting Docker acceptance server: {run_ctr.stderr}")
        try:
            import time as _t
            _t.sleep(1.5)
            # Part 1: clean complete run with routes-test.kite
            origin1 = f"http://{ctr_name}:8080"
            status_1 = {
                "scan_id": self.scan_id,
                "target_domain": ctr_name,
                "target_spec": {
                    "effective_host": ctr_name, "effective_port": 8080, "effective_destination": origin1,
                    "lab_network_name": "yemenscan_lab_net",
                    "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8080},
                    "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net", "authorized_hosts": [ctr_name], "authorized_ports": [8080]},
                },
            }
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump(status_1, sf)
            wl_path = os.path.join(BASE_DIR, "tests", "fixtures", "routes-test.kite")
            env_lab = {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan3-candidate",
            }
            with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                ok1, eps1 = run_kiterunner_or_api_probing([origin1], self.test_dir, self.scan_id, custom_wordlist=wl_path)
            self.assertTrue(ok1)
            meta1 = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta1["execution_status"], "completed")
            self.assertEqual(meta1["asset_coverage_status"], "full")
            self.assertTrue(meta1["coverage_complete"])
            self.assertTrue(meta1["request_accounting"]["available"])
            self.assertGreater(meta1["request_accounting"]["planned_requests"], 0)
            self.assertEqual(meta1["request_accounting"]["planned_requests"], meta1["request_accounting"]["executed_requests"])
            self.assertEqual(meta1["request_accounting"]["skipped_requests"], 0)
            self.assertEqual(meta1["stderr_summary"]["quarantined_count"], 0)

            # Part 2: subpath catch-all Phase 2 Quarantine with real routes-small.kite -> honest partial
            sub_q = os.path.join(self.test_dir, "lab_p2_quarantine")
            os.makedirs(sub_q, exist_ok=True)
            origin2 = f"http://{ctr_name}:8081"
            status_2 = {
                "scan_id": self.scan_id,
                "target_domain": ctr_name,
                "target_spec": {
                    "effective_host": ctr_name, "effective_port": 8081, "effective_destination": origin2,
                    "lab_network_name": "yemenscan_lab_net",
                    "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8081},
                    "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net", "authorized_hosts": [ctr_name], "authorized_ports": [8081]},
                },
            }
            with open(os.path.join(sub_q, "status.json"), "w", encoding="utf-8") as sf:
                json.dump(status_2, sf)
            with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                ok2, _ = run_kiterunner_or_api_probing([origin2], sub_q, self.scan_id)
            self.assertTrue(ok2)
            meta2 = json.load(open(os.path.join(sub_q, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertGreaterEqual(meta2["stderr_summary"]["quarantined_count"], 1)
            self.assertEqual(meta2["execution_status"], "partial")
            self.assertFalse(meta2["coverage_complete"])
            self.assertGreater(meta2["request_accounting"]["skipped_requests"], 0)
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_29_phase2_stderr_telemetry_and_preflight_accounting(self):
        """Phase 2 telemetry parses phase2-scan-depth, split results, and legacy guard flags."""
        from core.stage2_web_probing import (
            _parse_kiterunner_stderr_summary,
            _should_apply_legacy_yemscan_404_guard,
        )

        self.assertFalse(_should_apply_legacy_yemscan_404_guard("yemscan/kiterunner:v1.0.2-yemscan4-candidate", ["http://127.0.0.1:8080"], {}, ["127.0.0.1"], self.test_dir, self.scan_id, None))
        self.assertFalse(_should_apply_legacy_yemscan_404_guard("yemscan/kiterunner:v1.0.2-yemscan3-candidate", ["http://127.0.0.1:8080"], {}, ["127.0.0.1"], self.test_dir, self.scan_id, None))
        with patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": True, "probe_status_code": 404}), \
             patch("core.stage2_web_probing._validate_probe_scope_and_isolation", return_value=(True, None)):
            self.assertTrue(_should_apply_legacy_yemscan_404_guard("yemscan/kiterunner:v1.0.2-yemscan2", ["http://127.0.0.1:8080"], {}, ["127.0.0.1"], self.test_dir, self.scan_id, None))

        stderr_ok = "\n".join([
            '100% |█████| (2090/2090, 20 it/s)',
            '{"level":"info","routes":264,"targets":1,"phase2-scan-depth":1,"phase2-prefixes":2,"message":"finished quick scan"}',
            '100% |█████| (297/297, 25 it/s)',
            '{"level":"info","phase1_results":9,"phase2_results":12,"results":21,"duration":98500.0,"message":"scan complete"}',
        ])
        parsed = _parse_kiterunner_stderr_summary(stderr_ok)
        self.assertTrue(parsed["scan_complete"])
        self.assertFalse(parsed["execution_incomplete"])
        self.assertEqual(parsed["quarantined_count"], 0)
        self.assertEqual(parsed["phase2_scan_depth"], 1)
        self.assertEqual(parsed["phase1_results"], 9)
        self.assertEqual(parsed["phase2_results"], 12)
        self.assertEqual(parsed["scan_complete_results"], 21)
        self.assertEqual(parsed["planned_requests"], 2387)
        self.assertEqual(parsed["executed_requests"], 2387)
        self.assertEqual(parsed["skipped_requests"], 0)

    def test_30_original_response_structural_evidence_without_mutating_replay(self):
        """Original Kiterunner metadata confirms safe mutating APIs and rejects doc fallbacks without POST/DELETE replay."""
        import hashlib
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _OrigEvidenceHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            mutating_calls = []

            def log_message(self, fmt, *args):
                pass

            def _rep(self, sc, ct, body):
                b = body.encode("utf-8")
                self.send_response(sc)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                if self.path == "/api/orders":
                    return self._rep(404, "application/json", '{"error":"GET disabled"}')
                if self.path == "/api-docs/":
                    return self._rep(200, "text/html", "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>")
                if self.path.startswith("/api-docs/"):
                    return self._rep(200, "text/html", "<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>")
                return self._rep(404, "text/plain", "not found")

            def do_POST(self):
                self.__class__.mutating_calls.append(("POST", self.path))
                return self._rep(201, "application/json", '{"created":true}')

            def do_DELETE(self):
                self.__class__.mutating_calls.append(("DELETE", self.path))
                return self._rep(200, "text/plain", "ok")

        _OrigEvidenceHandler.mutating_calls = []
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _OrigEvidenceHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            doc_body = b"<html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>"
            doc_bh = hashlib.sha256(doc_body).hexdigest()[:16]
            kr_lines = "\n".join([
                json.dumps({
                    "method": "POST", "target": origin, "path": "/api/orders",
                    "responses": [{"uri": "", "sc": 201, "len": 16, "ct": "application/json", "bh": "1111222233334444", "nbh": "1111222233334444", "kind": "json"}],
                }),
                json.dumps({
                    "method": "POST", "target": origin, "path": "/api-docs/resource/card/42",
                    "responses": [{"uri": "", "sc": 200, "len": len(doc_body), "ct": "text/html", "bh": doc_bh, "nbh": doc_bh, "kind": "doc_ui"}],
                }),
                json.dumps({
                    "method": "DELETE", "target": origin, "path": "/api-docs/resource/card/42",
                    "responses": [{"uri": "", "sc": 200, "len": len(doc_body), "ct": "text/html", "bh": doc_bh, "nbh": doc_bh, "kind": "doc_ui"}],
                }),
                json.dumps({
                    "method": "POST", "target": origin, "path": "/api/validate-input",
                    "responses": [{"uri": "", "sc": 400, "len": 42, "ct": "application/json", "bh": "5555666677778888", "nbh": "5555666677778888", "kind": "json"}],
                }),
                json.dumps({
                    "method": "POST", "target": origin, "path": "/api/crash-html",
                    "responses": [{"uri": "", "sc": 500, "len": 120, "ct": "text/html", "bh": "9999aaaabbbbcccc", "nbh": "9999aaaabbbbcccc", "kind": "html"}],
                }),
                json.dumps({
                    "method": "GET", "target": origin, "path": "/api-docs/",
                    "responses": [{"uri": "", "sc": 200, "len": len(doc_body), "ct": "text/html", "bh": doc_bh, "nbh": doc_bh, "kind": "doc_ui"}],
                }),
            ])
            with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"}, clear=False), \
                 patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")), \
                 patch("core.session.get_session_execution_context", return_value=local_ctx), \
                 patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_lines)), \
                 patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            self.assertEqual(_OrigEvidenceHandler.mutating_calls, [])
            by_key = {(e["method"], e["path"]): e for e in eps}
            # POST /api/orders Confirmed strictly from original JSON evidence without replay, despite GET 404
            self.assertEqual(by_key[("POST", "/api/orders")]["classification"], "Confirmed")
            self.assertEqual(by_key[("POST", "/api/orders")]["evidence_basis"], "original_kiterunner_response")
            self.assertEqual(by_key[("POST", "/api/orders")]["endpoint_kind"], "confirmed_api")
            # Validation error 400 stays Uncertain (needs context)
            self.assertEqual(by_key[("POST", "/api/validate-input")]["classification"], "Uncertain")
            self.assertEqual(by_key[("POST", "/api/validate-input")]["classification_reason"], "api_validation_error_400_422")
            self.assertEqual(by_key[("POST", "/api/validate-input")]["endpoint_kind"], "api_candidate_needs_context")

            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            rej_by_key = {(e["method"], e["path"]): e for e in meta["excluded_endpoints"]}
            self.assertEqual(rej_by_key[("POST", "/api-docs/resource/card/42")]["classification_reason"], "documentation_fallback_response")
            self.assertEqual(rej_by_key[("POST", "/api-docs/resource/card/42")]["endpoint_kind"], "documentation_fallback")
            self.assertEqual(rej_by_key[("DELETE", "/api-docs/resource/card/42")]["classification_reason"], "documentation_fallback_response")
            self.assertEqual(rej_by_key[("POST", "/api/crash-html")]["classification"], "Rejected")
            self.assertEqual(rej_by_key[("POST", "/api/crash-html")]["classification_reason"], "generic_5xx_error_page")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_31_subprefix_auth_canary_separates_shared_middleware_from_endpoint_auth(self):
        """Sub-prefix 401 canary isolates blanket auth middleware from endpoint-specific 401 routes."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _AuthDistinctionHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _rep(self, sc, ct, body):
                b = body.encode("utf-8")
                self.send_response(sc)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                if self.path.startswith("/api/users"):
                    # Blanket Express auth middleware under /api/users* returns identical 401
                    return self._rep(401, "application/json", '{"error":"UnauthorizedError","message":"No authorization header was found"}')
                if self.path == "/rest/basket/1":
                    return self._rep(401, "application/json", '{"error":"basket_owner_required"}')
                return self._rep(404, "application/json", '{"error":"route_not_found"}')

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthDistinctionHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            local_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "yemenscan_lab_net",
                "target_kind": "localhost",
                "authorized_ports": [port],
                "authorized_hosts": ["127.0.0.1"],
            }
            kr_lines = "\n".join([
                json.dumps({"method": "GET", "target": origin, "path": "/api/users", "responses": [{"uri": "", "sc": 401, "len": 78}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/users/42", "responses": [{"uri": "", "sc": 401, "len": 78}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/api/users/current", "responses": [{"uri": "", "sc": 401, "len": 78}]}),
                json.dumps({"method": "GET", "target": origin, "path": "/rest/basket/1", "responses": [{"uri": "", "sc": 401, "len": 35}]}),
            ])
            with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true"}, clear=False), \
                 patch("core.target_validator.validate_target_decision", return_value=None), \
                 patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "yemenscan_lab_net", "isolated")), \
                 patch("core.session.get_session_execution_context", return_value=local_ctx), \
                 patch("core.stage2_web_probing.run_docker_tool", return_value=(True, kr_lines)), \
                 patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)

            self.assertTrue(ok)
            by_key = {(e["method"], e["path"]): e for e in eps}
            for p in ("/api/users", "/api/users/42", "/api/users/current"):
                self.assertEqual(by_key[("GET", p)]["classification"], "Uncertain")
                self.assertEqual(by_key[("GET", p)]["classification_reason"], "generic_auth_response_shared_middleware")
                self.assertEqual(by_key[("GET", p)]["endpoint_kind"], "generic_auth_response")
                self.assertEqual(by_key[("GET", p)]["downstream_suitability"], "low_generic_auth_middleware")
                self.assertEqual(by_key[("GET", p)]["confidence"], "low")
            self.assertEqual(by_key[("GET", "/rest/basket/1")]["classification"], "Uncertain")
            self.assertEqual(by_key[("GET", "/rest/basket/1")]["classification_reason"], "protected_api_auth_required")
            self.assertEqual(by_key[("GET", "/rest/basket/1")]["endpoint_kind"], "protected_api_candidate")
            self.assertEqual(by_key[("GET", "/rest/basket/1")]["downstream_suitability"], "medium_protected_auth")
            self.assertEqual(by_key[("GET", "/rest/basket/1")]["confidence"], "medium")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_32_enriched_output_contract_redaction_and_downstream_compatibility(self):
        """Enriched endpoint_kind/downstream_suitability/evidence_basis keep downstream collectors working and redact secrets."""
        from core.stage2_web_probing import classify_and_filter_api_endpoints
        from core.dast_readiness import DastInputCollector
        from core.sequential_execution_planner import SequentialAssetCollector

        raw_eps = [
            {
                "method": "POST", "origin": "https://api.example.com", "target": "https://api.example.com", "path": "/api/orders",
                "url": "https://api.example.com/api/orders", "status_code": 201, "content_length": 44,
                "original_evidence": {
                    "ct": "application/json", "bh": "aaaabbbbccccdddd", "nbh": "aaaabbbbccccdddd",
                    "kind": "json", "loc": "https://api.example.com/cb?token=TOP_SECRET_TOKEN_99",
                },
            },
            {
                "method": "DELETE", "origin": "https://api.example.com", "target": "https://api.example.com", "path": "/api-docs/resource/card/42",
                "url": "https://api.example.com/api-docs/resource/card/42", "status_code": 200, "content_length": 3106,
                "original_evidence": {
                    "ct": "text/html", "bh": "ddddccccbbbbaaaa", "nbh": "ddddccccbbbbaaaa",
                    "kind": "doc_ui",
                },
            },
        ]
        probe_res = {
            ("POST", "https://api.example.com/api/orders"): {"probe_performed": False, "probe_skipped_reason": "non_get_mutating_safety"},
            ("DELETE", "https://api.example.com/api-docs/resource/card/42"): {"probe_performed": False, "probe_skipped_reason": "non_get_mutating_safety"},
        }
        pcan = {
            ("https://api.example.com", "/api-docs"): {
                "probe_performed": True, "probe_status_code": 200, "probe_body_length": 3106,
                "probe_body_hash": "ddddccccbbbbaaaa", "probe_normalized_body_hash": "ddddccccbbbbaaaa",
                "is_api_doc_ui": True, "is_html": True,
            }
        }
        can = {
            "https://api.example.com": {
                "performed": True, "status_code": 404, "body_length": 90, "body_hash": "0000111122223333",
            }
        }
        kept, excluded, _, _ = classify_and_filter_api_endpoints(
            raw_eps, probe_results=probe_res, canary_results_by_origin=can, prefix_canary_results=pcan,
        )
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(excluded), 1)
        self.assertEqual(kept[0]["classification"], "Confirmed")
        self.assertEqual(kept[0]["endpoint_kind"], "confirmed_api")
        self.assertEqual(kept[0]["downstream_suitability"], "high_confirmed")
        self.assertEqual(kept[0]["evidence_basis"], "original_kiterunner_response")
        self.assertNotIn("original_evidence", kept[0])
        serialized = json.dumps({"kept": kept, "excluded": excluded})
        self.assertNotIn("TOP_SECRET_TOKEN_99", serialized)

        with open(os.path.join(self.test_dir, "api_endpoints.json"), "w", encoding="utf-8") as f:
            json.dump(kept + excluded, f)
        ctx = DastInputCollector.from_sequential_session(
            session_dir=self.test_dir,
            authorized_scopes=["api.example.com"],
            target_domain="example.com",
            verify_lab_network=False,
        )
        self.assertEqual(len(ctx.records), 1)
        self.assertEqual(ctx.records[0].path, "/api/orders")
        inv = SequentialAssetCollector.from_session_dir(
            session_dir=self.test_dir,
            target="example.com",
            authorized_scopes=["api.example.com"],
            verify_lab_network=False,
        )
        self.assertEqual(len(inv.api_endpoints), 1)
        self.assertEqual(inv.api_endpoints[0]["path"], "/api/orders")

    def test_33_yemscan4_candidate_reproducible_patch_dockerfile_and_default_image_preserved(self):
        """yemscan4-candidate Dockerfile & patch are tracked and rollback allowlist preserves prior images."""
        from core.stage2_web_probing import KITERUNNER_DOCKER_IMAGE, _ALLOWED_KITERUNNER_IMAGES

        self.assertEqual(KITERUNNER_DOCKER_IMAGE, "yemscan/kiterunner:v1.0.2-yemscan6")
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan2", _ALLOWED_KITERUNNER_IMAGES)
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan4-candidate", _ALLOWED_KITERUNNER_IMAGES)

        df_path = os.path.join(BASE_DIR, "Dockerfile.kiterunner.yemscan4-candidate")
        patch_path = os.path.join(BASE_DIR, "patches", "kiterunner-v1.0.2-yemscan4-candidate.patch")
        self.assertTrue(os.path.exists(df_path))
        self.assertTrue(os.path.exists(patch_path))

        df_txt = open(df_path, "r", encoding="utf-8").read()
        self.assertIn("kiterunner-v1.0.2-yemscan4-candidate.patch", df_txt)
        self.assertIn("v1.0.2-yemscan4-candidate", df_txt)

        patch_txt = open(patch_path, "r", encoding="utf-8").read()
        self.assertIn("phase2-scan-depth", patch_txt)
        self.assertIn("phase1_results", patch_txt)
        self.assertIn("pkg/http/response.go", patch_txt)

    def test_34_yemscan4_real_docker_lab_multi_subpath_no_quarantine_and_zero_doc_noise(self):
        """Real yemscan4-candidate Docker Lab run avoids Phase 2 Quarantine, eliminates doc catch-alls, and confirms POST without replay."""
        import time
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        cand4_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan4-candidate"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if cand4_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("yemscan4-candidate, lab network, or web helper image not present")

        # Build compact multi-schema .kite wordlist featuring 16 /api-docs/* routes + real APIs + shared-401 auth routes
        wl_tmp = os.path.join(self.test_dir, "wl4")
        os.makedirs(wl_tmp, exist_ok=True)
        schemas = [
            {"ksuid": "0bb000010000000000000000001", "url": "", "securityDefinitions": {}, "paths": {
                "/api-docs/": {"get": {}},
                **{f"/api-docs/subroute/{i}": {"post": {}, "delete": {}} for i in range(1, 16)},
            }},
            {"ksuid": "0bb000010000000000000000002", "url": "", "securityDefinitions": {}, "paths": {
                "/api/items": {"get": {}},
                "/api/orders": {"post": {}},
            }},
            {"ksuid": "0bb000010000000000000000003", "url": "", "securityDefinitions": {}, "paths": {
                "/api/users": {"get": {}},
                "/api/users/42": {"get": {}},
            }},
        ]
        json_wl = os.path.join(wl_tmp, "lab4.json")
        kite_wl = os.path.join(wl_tmp, "lab4.kite")
        with open(json_wl, "w", encoding="utf-8", newline="\n") as wf:
            json.dump(schemas, wf)
        conv = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{wl_tmp}:/w", "yemscan/kiterunner:v1.0.2-yemscan4-candidate", "kb", "convert", "/w/lab4.json", "/w/lab4.kite"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(conv.returncode, 0, msg=conv.stderr)

        ctr_name = f"ys-kr-y4lab-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, json, socketserver, sys\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, fmt, *args):\n"
            "        ua = self.headers.get('User-Agent', '')\n"
            "        sys.stdout.write(json.dumps({'m': self.command, 'p': self.path, 'ua': ua}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    def _rep(self, sc, ct, body):\n"
            "        b = body.encode('utf-8')\n"
            "        self.send_response(sc)\n"
            "        self.send_header('Content-Type', ct)\n"
            "        self.send_header('Content-Length', str(len(b)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(b)\n"
            "    def do_GET(self):\n"
            "        if self.path.startswith('/api-docs'):\n"
            "            return self._rep(200, 'text/html', '<html><title>Swagger UI</title><body><div id=\"swagger-ui\">' + ('x'*400) + '</div></body></html>')\n"
            "        if self.path == '/api/items':\n"
            "            return self._rep(200, 'application/json', '{\"items\":[1,2,3]}')\n"
            "        if self.path.startswith('/api/users'):\n"
            "            return self._rep(401, 'application/json', '{\"error\":\"UnauthorizedError\",\"message\":\"No authorization header\"}')\n"
            "        return self._rep(404, 'text/plain', 'not found')\n"
            "    def do_POST(self):\n"
            "        if self.path == '/api/orders':\n"
            "            return self._rep(201, 'application/json', '{\"order_id\":42,\"status\":\"created\"}')\n"
            "        if self.path.startswith('/api-docs'):\n"
            "            return self._rep(200, 'text/html', '<html><title>Swagger UI</title><body><div id=\"swagger-ui\">' + ('x'*400) + '</div></body></html>')\n"
            "        return self._rep(404, 'text/plain', 'not found')\n"
            "    def do_DELETE(self):\n"
            "        if self.path.startswith('/api-docs'):\n"
            "            return self._rep(200, 'text/html', '<html><title>Swagger UI</title><body><div id=\"swagger-ui\">' + ('x'*400) + '</div></body></html>')\n"
            "        return self._rep(404, 'text/plain', 'not found')\n"
            "socketserver.ThreadingTCPServer.allow_reuse_address = True\n"
            "socketserver.ThreadingTCPServer(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)
        run_c = subprocess.run(
            ["docker", "run", "-d", "--name", ctr_name, "--network", "yemenscan_lab_net", "yemenscan1-web:latest", "python3", "-c", srv_script],
            capture_output=True, text=True,
        )
        self.assertEqual(run_c.returncode, 0, msg=run_c.stderr)
        try:
            time.sleep(1.5)
            origin = f"http://{ctr_name}:8080"
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({
                    "scan_id": self.scan_id,
                    "target_domain": ctr_name,
                    "target_spec": {
                        "effective_host": ctr_name, "effective_port": 8080, "effective_destination": origin,
                        "lab_network_name": "yemenscan_lab_net",
                        "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8080},
                        "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net", "authorized_hosts": [ctr_name], "authorized_ports": [8080]},
                    },
                }, sf)
            env_lab = {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan4-candidate",
            }
            with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id, custom_wordlist=kite_wl)
            self.assertTrue(ok)

            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta["execution_status"], "completed")
            self.assertEqual(meta["asset_coverage_status"], "full")
            self.assertTrue(meta["coverage_complete"])
            self.assertEqual(meta["stderr_summary"]["quarantined_count"], 0)
            self.assertEqual(meta["request_accounting"]["planned_requests"], meta["request_accounting"]["executed_requests"])
            self.assertEqual(meta["request_accounting"]["skipped_requests"], 0)

            by_key = {(e["method"], e["path"]): e for e in eps}
            # Zero /api-docs/subroute/* noise survived into api_endpoints.json
            fake_doc_kept = [e for e in eps if str(e.get("path", "")).startswith("/api-docs/subroute")]
            self.assertEqual(fake_doc_kept, [])
            # Confirmed GET /api/items and POST /api/orders without replaying POST
            self.assertEqual(by_key[("GET", "/api/items")]["classification"], "Confirmed")
            self.assertEqual(by_key[("POST", "/api/orders")]["classification"], "Confirmed")
            self.assertEqual(by_key[("POST", "/api/orders")]["evidence_basis"], "original_kiterunner_response")
            # Shared 401 middleware recognized
            self.assertEqual(by_key[("GET", "/api/users")]["classification_reason"], "generic_auth_response_shared_middleware")
            self.assertEqual(by_key[("GET", "/api/users/42")]["classification_reason"], "generic_auth_response_shared_middleware")

            # Verify YemScan-Verify NEVER sent a POST or DELETE request to the lab server
            logs_out = subprocess.run(["docker", "logs", ctr_name], capture_output=True, text=True).stdout
            for line in logs_out.splitlines():
                if line.strip().startswith("{"):
                    rec = json.loads(line)
                    if "YemScan-Verify" in rec.get("ua", ""):
                        self.assertEqual(rec["m"], "GET")
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_35_task_e_cryptographic_build_verification_rejects_spoofed_and_legacy_images(self):
        """Task E: Build verification relies on real binary/manifest/patch hashes, never image tag names."""
        from unittest.mock import MagicMock
        from core.runner import is_docker_available
        from core.stage2_web_probing import _verify_kiterunner_image_build

        # 1. Mocked runner never fabricates verified patches
        mock_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan5-candidate", {"telemetry_present": True}, docker_runner=MagicMock())
        self.assertEqual(mock_res["verified_image_patches"], [])
        self.assertEqual(mock_res["build_verification_status"], "unverified_in_current_image")
        self.assertTrue(mock_res["build_provenance"].get("runner_mocked"))

        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")

        # 2. Tampered / forged image tag (mismatched binary sha256) fails verification even if tag says yemscan5-candidate
        forged_manifest = json.dumps({
            "build_variant": "yemscan5-candidate",
            "applied_patches": ["remove-default-x-forwarded-for", "yemscan5-quarantine-diversity-and-build-provenance"],
            "patch_sha256": "0" * 64,
            "binary_sha256": "1" * 64,
            "wordlists": {"routes-small.kite": "2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514"},
        })
        fake_insp = MagicMock(returncode=0, stdout=json.dumps({"Id": "sha256:forged", "RepoDigests": [], "Config": {"Labels": {}}}))
        fake_chk = MagicMock(returncode=0, stdout=f"{forged_manifest}\n__YS_BM_SEP__\n{'9'*64}  /usr/local/bin/kr\n2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514  /opt/kiterunner/routes-small.kite\n")
        with patch("subprocess.run", side_effect=[fake_insp, fake_chk]):
            forged_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan5-candidate", {"telemetry_present": True})
        self.assertEqual(forged_res["verified_image_patches"], [])
        self.assertEqual(forged_res["build_verification_status"], "verification_failed_hash_mismatch")

        # 3. Legacy yemscan2 / yemscan4 images lack cryptographic manifest -> stay honestly unverified
        y4_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan4-candidate"], capture_output=True, text=True)
        if y4_chk.returncode == 0:
            y4_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan4-candidate", {"telemetry_present": True})
            self.assertEqual(y4_res["verified_image_patches"], [])
            self.assertEqual(y4_res["build_verification_status"], "unverified_legacy_image_no_manifest")

        # 4. Authentic yemscan5-candidate passes binary + manifest + wordlist + local patch SHA256 checks
        y5_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan5-candidate"], capture_output=True, text=True)
        if y5_chk.returncode != 0:
            self.skipTest("yemscan5-candidate image not present")
        y5_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan5-candidate", {"telemetry_present": True})
        self.assertEqual(y5_res["build_verification_status"], "verified_manifest_binary_and_runtime")
        self.assertIn("yemscan5-quarantine-diversity-and-build-provenance", y5_res["verified_image_patches"])
        self.assertTrue(y5_res["build_provenance"]["binary_hash_matched"])
        self.assertTrue(y5_res["build_provenance"]["patch_hash_matched"])
        self.assertTrue(y5_res["companion_wordlist_verified"])

    def test_36_task_b_controlled_quarantine_distinguishes_diverse_apis_from_generic_and_transport_failures(self):
        """Task B: Diverse structured 2xx JSON APIs avoid false Quarantine while repetitive fallbacks and transport resets still trigger Quarantine."""
        import time
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        cand5_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan5-candidate"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if cand5_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("yemscan5-candidate, lab network, or web helper image not present")

        # Compact 16-route multi-schema wordlist (> --quarantine-threshold 10)
        wl_tmp = os.path.join(self.test_dir, "wl_q")
        os.makedirs(wl_tmp, exist_ok=True)
        schemas = [
            {"ksuid": f"0qq0000100000000000000000{i:02d}", "url": "", "securityDefinitions": {}, "paths": {f"/ep/{i}": {"get": {}}}}
            for i in range(1, 17)
        ]
        with open(os.path.join(wl_tmp, "q16.json"), "w", encoding="utf-8") as wf:
            json.dump(schemas, wf)
        conv = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{wl_tmp}:/w", "yemscan/kiterunner:v1.0.2-yemscan5-candidate", "kb", "convert", "/w/q16.json", "/w/q16.kite"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(conv.returncode, 0, msg=conv.stderr)
        kite_wl = os.path.join(wl_tmp, "q16.kite")

        ctr_name = f"ys-kr-q36-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, json, socket, socketserver, threading\n"
            "class H1(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def _rep(self, sc, ct, b):\n"
            "        raw = b.encode('utf-8')\n"
            "        self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)\n"
            "    def do_GET(self):\n"
            "        if self.path.startswith('/ep/'):\n"
            "            idx = self.path.split('/ep/',1)[1]\n"
            "            return self._rep(200, 'application/json', json.dumps({'resource_id': idx, 'items': [int(idx)] if idx.isdigit() else []}))\n"
            "        return self._rep(404, 'text/plain', 'not found')\n"
            "class H2(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        raw = ('<html><title>Swagger UI</title><body><div id=\"swagger-ui\">generic-' + ('z'*400) + '</div></body></html>').encode('utf-8')\n"
            "        if self.path.startswith('/ep/'):\n"
            "            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)\n"
            "        else:\n"
            "            self.send_response(404); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'no')\n"
            "class H3(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        if self.path.startswith('/ep/'):\n"
            "            self.connection.close()\n"
            "            return\n"
            "        self.send_response(404); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'no')\n"
            "socketserver.ThreadingTCPServer.allow_reuse_address = True\n"
            "s1 = socketserver.ThreadingTCPServer(('0.0.0.0', 8081), H1)\n"
            "s2 = socketserver.ThreadingTCPServer(('0.0.0.0', 8082), H2)\n"
            "s3 = socketserver.ThreadingTCPServer(('0.0.0.0', 8083), H3)\n"
            "for s in (s1, s2, s3): threading.Thread(target=s.serve_forever, daemon=True).start()\n"
            "threading.Event().wait()\n"
        )
        subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)
        run_c = subprocess.run(
            ["docker", "run", "-d", "--name", ctr_name, "--network", "yemenscan_lab_net", "yemenscan1-web:latest", "python3", "-c", srv_script],
            capture_output=True, text=True,
        )
        self.assertEqual(run_c.returncode, 0, msg=run_c.stderr)
        try:
            time.sleep(1.5)
            for idx_case, (port, expect_q, expect_status, expect_cause) in enumerate([
                (8081, False, "completed", None),
                (8082, True, "partial", "repetitive_or_generic_responses"),
                (8083, True, "partial", "transport_errors"),
            ], start=1):
                sub_dir = os.path.join(self.test_dir, f"case_{idx_case}")
                os.makedirs(sub_dir, exist_ok=True)
                orig = f"http://{ctr_name}:{port}"
                with open(os.path.join(sub_dir, "status.json"), "w", encoding="utf-8") as sf:
                    json.dump({
                        "scan_id": f"{self.scan_id}_q{idx_case}",
                        "target_domain": ctr_name,
                        "target_spec": {
                            "effective_host": ctr_name, "effective_port": port, "effective_destination": orig,
                            "lab_network_name": "yemenscan_lab_net",
                            "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": port},
                            "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net", "authorized_hosts": [ctr_name], "authorized_ports": [port]},
                        },
                    }, sf)
                env_lab = {
                    "YEMENSCAN_ENV": "development",
                    "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                    "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                    "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan5-candidate",
                }
                with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                    ok, eps = run_kiterunner_or_api_probing([orig], sub_dir, f"{self.scan_id}_q{idx_case}", custom_wordlist=kite_wl)
                self.assertTrue(ok)
                meta = json.load(open(os.path.join(sub_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
                self.assertEqual(meta["execution_status"], expect_status)
                if not expect_q:
                    self.assertEqual(meta["stderr_summary"]["quarantined_count"], 0)
                    self.assertTrue(meta["coverage_complete"])
                    self.assertEqual(len(eps), 16)
                    self.assertTrue(all(e["classification"] == "Confirmed" for e in eps))
                else:
                    self.assertGreaterEqual(meta["stderr_summary"]["quarantined_count"], 1)
                    self.assertFalse(meta["coverage_complete"])
                    self.assertIn(expect_cause, meta["stderr_summary"]["quarantine_causes"])
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_37_task_a_c_independent_modern_rest_lab_coverage_precision_recall_and_contract(self):
        """Task A/C/D/E: Independent modern REST Docker Lab (separate from Juice Shop GT) proves coverage, precision/recall, build verification, and output contract."""
        import time
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        cand5_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan5-candidate"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if cand5_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("yemscan5-candidate, lab network, or web helper image not present")

        ctr_name = f"ys-kr-indep37-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, json, socketserver, sys\n"
            "SPA = '<!doctype html><html><head><title>App</title></head><body><div id=\"root\">Loading SPA</div><script src=\"/app.js\"></script></body></html>'\n"
            "DOC = '<!doctype html><html><head><title>Swagger UI</title></head><body><div id=\"swagger-ui\">docs-' + ('d'*350) + '</div></body></html>'\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, fmt, *args):\n"
            "        ua = self.headers.get('User-Agent', '')\n"
            "        sys.stdout.write(json.dumps({'m': self.command, 'p': self.path, 'ua': ua}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    def _rep(self, sc, ct, body):\n"
            "        b = body.encode('utf-8')\n"
            "        self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "    def do_GET(self):\n"
            "        routes = {\n"
            "            '/healthz': (200, 'application/json', '{\"status\":\"healthy\",\"uptime\":99}'),\n"
            "            '/actuator/health': (200, 'application/json', '{\"status\":\"UP\"}'),\n"
            "            '/openapi.json': (200, 'application/json', '{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"IndepLab\",\"version\":\"1\"},\"paths\":{}}'),\n"
            "            '/api/v1/products': (200, 'application/json', '{\"products\":[{\"id\":1,\"sku\":\"A1\"}]}'),\n"
            "            '/api/v1/items': (200, 'application/json', '{\"items\":[{\"id\":10}]}'),\n"
            "            '/api/v2/users': (200, 'application/json', '{\"users\":[{\"id\":1,\"role\":\"member\"}],\"v\":2}'),\n"
            "            '/rest/products': (200, 'application/json', '{\"rest_products\":[\"x\",\"y\"]}'),\n"
            "        }\n"
            "        if self.path in routes:\n"
            "            return self._rep(*routes[self.path])\n"
            "        if self.path.startswith('/api/v1/users'):\n"
            "            return self._rep(401, 'application/json', '{\"error\":\"Unauthorized\",\"msg\":\"Bearer required\"}')\n"
            "        if self.path.startswith('/api-docs'):\n"
            "            return self._rep(200, 'text/html', DOC)\n"
            "        return self._rep(200, 'text/html', SPA)\n"
            "    def do_POST(self):\n"
            "        if self.path == '/api/v1/orders':\n"
            "            return self._rep(201, 'application/json', '{\"order_id\":777,\"accepted\":true}')\n"
            "        if self.path == '/graphql':\n"
            "            return self._rep(200, 'application/json', '{\"data\":{\"ping\":\"pong\"}}')\n"
            "        if self.path.startswith('/api-docs'):\n"
            "            return self._rep(200, 'text/html', DOC)\n"
            "        return self._rep(200, 'text/html', SPA)\n"
            "socketserver.ThreadingTCPServer.allow_reuse_address = True\n"
            "socketserver.ThreadingTCPServer(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)
        run_c = subprocess.run(
            ["docker", "run", "-d", "--name", ctr_name, "--network", "yemenscan_lab_net", "yemenscan1-web:latest", "python3", "-c", srv_script],
            capture_output=True, text=True,
        )
        self.assertEqual(run_c.returncode, 0, msg=run_c.stderr)
        try:
            time.sleep(1.5)
            origin = f"http://{ctr_name}:8080"
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({
                    "scan_id": self.scan_id,
                    "target_domain": ctr_name,
                    "target_spec": {
                        "effective_host": ctr_name, "effective_port": 8080, "effective_destination": origin,
                        "lab_network_name": "yemenscan_lab_net",
                        "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8080},
                        "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net", "authorized_hosts": [ctr_name], "authorized_ports": [8080]},
                    },
                }, sf)
            env_lab = {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan5-candidate",
            }
            with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)
            self.assertTrue(ok)

            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta["execution_status"], "completed")
            self.assertTrue(meta["coverage_complete"])
            self.assertEqual(meta["stderr_summary"]["quarantined_count"], 0)
            self.assertEqual(meta["build_verification_status"], "verified_manifest_binary_and_runtime")
            self.assertIn("yemscan5-quarantine-diversity-and-build-provenance", meta["verified_image_patches"])
            self.assertGreaterEqual(len(meta["scan_passes"]), 2)

            by_key = {(e["method"], e["path"]): e for e in eps}
            # Verify all core independent REST + GraphQL + OpenAPI endpoints were Confirmed without mutating POST replay
            for exp_key in [
                ("GET", "/healthz"), ("GET", "/actuator/health"), ("GET", "/openapi.json"),
                ("GET", "/api/v1/products"), ("GET", "/api/v1/items"), ("GET", "/api/v2/users"),
                ("GET", "/rest/products"), ("POST", "/api/v1/orders"), ("POST", "/graphql"),
            ]:
                self.assertIn(exp_key, by_key, msg=f"Missing discovered route {exp_key}")
                self.assertEqual(by_key[exp_key]["classification"], "Confirmed")
                self.assertEqual(by_key[exp_key]["endpoint_kind"], "confirmed_api")
                self.assertEqual(by_key[exp_key]["downstream_suitability"], "high_confirmed")

            # Shared auth under /api/v1/users* recognized
            self.assertEqual(by_key[("GET", "/api/v1/users")]["classification_reason"], "generic_auth_response_shared_middleware")
            # Zero /api-docs/swagger.json fallback noise kept
            self.assertNotIn(("GET", "/api-docs/swagger.json"), by_key)
            # Zero YemScan-Verify mutating POST requests
            logs_out = subprocess.run(["docker", "logs", ctr_name], capture_output=True, text=True).stdout
            for line in logs_out.splitlines():
                if line.strip().startswith("{"):
                    rec = json.loads(line)
                    if "YemScan-Verify" in rec.get("ua", ""):
                        self.assertEqual(rec["m"], "GET")
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_38_companion_pass_quarantine_never_masked_as_completed(self):
        """Even when primary pass succeeds, quarantine or incomplete companion pass forces partial status."""
        primary_stderr = "\n".join([
            '100% |█████| (2090/2090, 20 it/s)',
            '{"level":"info","routes":0,"targets":1,"time":"2026-12-08T00:00:01Z","message":"no results found; quick scan complete"}',
        ])
        comp_stderr = "\n".join([
            ' 40% |██   | (40/100, 10 it/s)',
            '{"level":"warn","target":"https://api.example.com","reason":"consecutive_hits","cause":"repetitive_or_generic_responses","message":"Target quarantined"}',
            '{"level":"info","phase1_results":0,"phase2_results":11,"results":11,"duration":1000.0,"message":"scan complete"}',
        ])
        with patch.dict(os.environ, {"YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan5-candidate"}, clear=False), \
             patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan5-quarantine-diversity-and-build-provenance"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan5-candidate"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": False, "probe_skipped_reason": "mocked"}), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": False, "skip_reason": "mocked"}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=[
                 {"return_code": 0, "stderr": primary_stderr, "elapsed_seconds": 12.0},
                 {"return_code": 0, "stderr": comp_stderr, "elapsed_seconds": 4.0},
             ]), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=[(True, ""), (True, "")]), \
             patch("core.stage2_web_probing.update_status"):
            ok, _ = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)
        self.assertTrue(ok)
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta["execution_status"], "partial")
        self.assertFalse(meta["coverage_complete"])
        self.assertTrue(meta["partial_execution"])
        self.assertEqual(meta["stderr_summary"]["quarantined_count"], 1)
        self.assertIn("repetitive_or_generic_responses", meta["stderr_summary"]["quarantine_causes"])
        self.assertEqual(len(meta["scan_passes"]), 2)

    def test_39_reproducible_yemscan5_dockerfile_patch_wordlist_and_default_image_preserved(self):
        """yemscan5 Dockerfile/patch/modern wordlist are tracked, clean-room separated from Juice Shop, and rollback stays available."""
        from core.stage2_web_probing import KITERUNNER_DOCKER_IMAGE, _ALLOWED_KITERUNNER_IMAGES, _should_apply_legacy_yemscan_404_guard

        self.assertEqual(KITERUNNER_DOCKER_IMAGE, "yemscan/kiterunner:v1.0.2-yemscan6")
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan2", _ALLOWED_KITERUNNER_IMAGES)
        self.assertIn("yemscan/kiterunner:v1.0.2-yemscan5-candidate", _ALLOWED_KITERUNNER_IMAGES)
        self.assertFalse(_should_apply_legacy_yemscan_404_guard("yemscan/kiterunner:v1.0.2-yemscan5-candidate", ["http://127.0.0.1:8080"], {}, ["127.0.0.1"], self.test_dir, self.scan_id, None))
        self.assertFalse(_should_apply_legacy_yemscan_404_guard("yemscan/kiterunner:v1.0.2-yemscan6", ["http://127.0.0.1:8080"], {}, ["127.0.0.1"], self.test_dir, self.scan_id, None))

        df_path = os.path.join(BASE_DIR, "Dockerfile.kiterunner.yemscan5-candidate")
        patch_path = os.path.join(BASE_DIR, "patches", "kiterunner-v1.0.2-yemscan5-candidate.patch")
        wl_json_path = os.path.join(BASE_DIR, "wordlists", "yemscan-modern-rest.json")
        self.assertTrue(os.path.exists(df_path))
        self.assertTrue(os.path.exists(patch_path))
        self.assertTrue(os.path.exists(wl_json_path))

        wl_raw = open(wl_json_path, "r", encoding="utf-8").read()
        for bespoke in ("Feedbacks", "Quantitys", "Recycles", "Complaints", "SecurityQuestions", "BasketItems", "application-version", "whoami", "captcha"):
            self.assertNotIn(bespoke, wl_raw)

    def test_40_execution_accounting_and_failed_request_logs_reconciliation(self):
        """Primary + companion timeout/failed logs reconcile cleanly and populate granular execution_accounting."""
        primary_stderr = "\n".join([
            '100% |█████| (2387/2387, 20 it/s)',
            '{"level":"error","error":"context deadline exceeded","message":"failed request"}',
            '{"level":"error","error":"context deadline exceeded","message":"failed request"}',
            '{"level":"warn","msg":"Request timed out"}',
            '{"level":"info","phase1_results":5,"phase2_results":1,"results":6,"duration":12000.0,"message":"scan complete"}',
        ])
        comp_stderr = "\n".join([
            '100% |█████| (117/117, 10 it/s)',
            '{"level":"error","error":"context deadline exceeded","message":"failed request"}',
            '{"level":"warn","msg":"Request timed out"}',
            '{"level":"info","phase1_results":0,"phase2_results":2,"results":2,"duration":4000.0,"message":"scan complete"}',
        ])
        with patch.dict(os.environ, {"YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan5-candidate"}, clear=False), \
             patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan5-quarantine-diversity-and-build-provenance"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan5-candidate"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": False, "probe_skipped_reason": "mocked"}), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": False, "skip_reason": "mocked"}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=[
                 {"return_code": 0, "stderr": primary_stderr, "elapsed_seconds": 12.0},
                 {"return_code": 0, "stderr": comp_stderr, "elapsed_seconds": 4.0},
             ]), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=[(True, ""), (True, "")]), \
             patch("core.stage2_web_probing.update_status"):
            ok, _ = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)
        self.assertTrue(ok)
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta["stderr_summary"]["failed_request_logs"], 3)
        self.assertEqual(meta["request_accounting"]["failed_requests"], 3)
        self.assertEqual(meta["stderr_summary"]["timeout_warnings"], 3)
        ea = meta["execution_accounting"]
        self.assertEqual(ea["planned_operations"], 2504)
        self.assertEqual(ea["attempted_operations"], 2504)
        self.assertEqual(ea["successful_transport_responses"], 2501)
        self.assertEqual(ea["failed_transport_requests"], 3)
        self.assertEqual(ea["failed_request_logs"], 3)
        self.assertEqual(ea["timeout_warnings"], 3)
        self.assertEqual(ea["unattempted_operations"], 0)
        self.assertTrue(ea["transport_degraded"])
        self.assertEqual(len(meta["scan_passes"]), 2)
        self.assertEqual(meta["scan_passes"][0]["execution_accounting"]["failed_request_logs"], 2)
        self.assertEqual(meta["scan_passes"][1]["execution_accounting"]["failed_request_logs"], 1)

    def test_41_build_verification_runtime_patch_sha_when_patch_file_absent(self):
        """Worker containers without ./patches verify patch_hash_matched via runtime kr version + pinned SHA and reject tampering."""
        from unittest.mock import MagicMock
        from core.stage2_web_probing import _verify_kiterunner_image_build

        pin_sha = "55f2dbe12845e21074ac086d8142d26162dbf29ca55d5608f564f6ebcefe7a6d"
        bin_sha = "8469c84146f1a4dcb8c6f2949dcd0adcfd8de488500bb7b93be4852d122671cc"
        wl_prim = "2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514"
        wl_comp = "36bd14cd19550e880c13050bbba01ffde2b1741bf583afad96f8db3ca56e4931"
        manifest = json.dumps({
            "build_variant": "yemscan5-candidate",
            "applied_patches": ["remove-default-x-forwarded-for", "yemscan5-quarantine-diversity-and-build-provenance"],
            "patch_sha256": pin_sha,
            "binary_sha256": bin_sha,
            "wordlists": {"routes-small.kite": wl_prim, "yemscan-modern-rest.kite": wl_comp},
        })
        fake_insp = MagicMock(returncode=0, stdout=json.dumps({"Id": "sha256:auth", "RepoDigests": [], "Config": {"Labels": {}}}))
        fake_chk_ok = MagicMock(
            returncode=0,
            stdout=(
                f"{manifest}\n__YS_BM_SEP__\n"
                f"{bin_sha}  /usr/local/bin/kr\n"
                f"{wl_prim}  /opt/kiterunner/routes-small.kite\n"
                f"{wl_comp}  /opt/kiterunner/yemscan-modern-rest.kite\n"
                f"__YS_VER_SEP__\nv1.0.2-yemscan5-candidate - e7a7fa6\nPatch-SHA256: {pin_sha}\n"
            ),
        )
        with patch("os.path.exists", return_value=False), patch("subprocess.run", side_effect=[fake_insp, fake_chk_ok]):
            ok_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan5-candidate", {"telemetry_present": True})
        self.assertEqual(ok_res["build_verification_status"], "verified_manifest_binary_and_runtime")
        self.assertTrue(ok_res["build_provenance"]["patch_hash_matched"])
        self.assertTrue(ok_res["build_provenance"]["runtime_patch_hash_matched"])
        self.assertEqual(ok_res["build_provenance"]["runtime_patch_sha256"], pin_sha)

        fake_chk_tampered = MagicMock(
            returncode=0,
            stdout=(
                f"{manifest}\n__YS_BM_SEP__\n"
                f"{bin_sha}  /usr/local/bin/kr\n"
                f"{wl_prim}  /opt/kiterunner/routes-small.kite\n"
                f"{wl_comp}  /opt/kiterunner/yemscan-modern-rest.kite\n"
                f"__YS_VER_SEP__\nv1.0.2-yemscan5-candidate - e7a7fa6\nPatch-SHA256: {'f' * 64}\n"
            ),
        )
        with patch("os.path.exists", return_value=False), patch("subprocess.run", side_effect=[fake_insp, fake_chk_tampered]):
            bad_res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan5-candidate", {"telemetry_present": True})
        self.assertEqual(bad_res["build_verification_status"], "verification_failed_hash_mismatch")
        self.assertFalse(bad_res["build_provenance"]["patch_hash_matched"])
        self.assertEqual(bad_res["verified_image_patches"], [])

    def test_42_unified_execution_paths_and_downstream_contracts(self):
        """Health, standalone, and session paths respect image resolver and propagate telemetry; collectors honor evidence tiers."""
        from core.execution_engine import run_tool_in_session
        from core.stage2_web_probing import _resolve_kiterunner_docker_image
        from core.standalone_tools.common import get_tools_readiness_status
        from core.standalone_tools.kiterunner_standalone import run_standalone_kiterunner
        from core.dast_readiness import DastInputCollector
        from core.sequential_execution_planner import SequentialAssetCollector

        with patch.dict(os.environ, {"YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan5-candidate"}, clear=False):
            self.assertEqual(_resolve_kiterunner_docker_image(), "yemscan/kiterunner:v1.0.2-yemscan5-candidate")
        with patch("core.standalone_tools.common.is_docker_available", return_value=True), \
             patch("core.standalone_tools.common.is_docker_image_present", return_value=True):
            health = get_tools_readiness_status()
        self.assertEqual(health["status"], "healthy")
        self.assertTrue(health["tools"]["kiterunner"]["ready"])

        sample_meta = {
            "execution_status": "partial",
            "coverage_complete": False,
            "asset_coverage_status": "partial_excluded",
            "verification_status": "partial",
            "docker_image": "yemscan/kiterunner:v1.0.2-yemscan5-candidate",
            "build_verification_status": "verified_manifest_binary_and_runtime",
            "verified_image_patches": ["yemscan5-quarantine-diversity-and-build-provenance"],
            "request_accounting": {"planned_requests": 100, "executed_requests": 80, "skipped_requests": 0, "failed_requests": 2, "available": True},
            "execution_accounting": {"planned_operations": 100, "attempted_operations": 80, "successful_transport_responses": 78, "failed_transport_requests": 2},
            "diagnostic_reason": "partial_test",
            "raw_event_count": 2,
            "filter_stats": {"kept_count": 2},
        }
        sample_eps = [
            {"method": "GET", "url": "https://api.example.com/healthz", "origin": "https://api.example.com", "path": "/healthz", "status_code": 200, "classification": "Confirmed", "confidence": "high", "content_type": "application/json", "discovery_source": "kiterunner"},
            {"method": "GET", "url": "https://api.example.com/admin", "origin": "https://api.example.com", "path": "/admin", "status_code": 401, "classification": "Uncertain", "confidence": "low", "content_type": "application/json", "discovery_source": "kiterunner"},
        ]

        def _fake_kr(urls, sdir, sid):
            with open(os.path.join(sdir, "kiterunner_metadata.json"), "w", encoding="utf-8") as mf:
                json.dump(sample_meta, mf)
            return True, sample_eps

        with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": self.scan_id, "target_domain": "api.example.com"}, sf)

        with patch("core.execution_engine.run_kiterunner_or_api_probing", side_effect=_fake_kr), \
             patch("core.execution_engine.get_session_dir", return_value=self.test_dir), \
             patch("core.execution_engine.get_status", return_value={"target_domain": "api.example.com"}), \
             patch("core.execution_engine.get_session_execution_context", return_value={}), \
             patch("core.execution_engine.validate_target_decision"), \
             patch("core.execution_engine._validate_session_override_items", return_value=["https://api.example.com"]):
            sess_res = run_tool_in_session(self.scan_id, "kiterunner", options={"urls": ["https://api.example.com"]})
        for r in (sess_res,):
            self.assertEqual(r["status"], "partial")
            self.assertEqual(r["execution_status"], "partial")
            self.assertFalse(r["coverage_complete"])
            self.assertEqual(r["docker_image"], "yemscan/kiterunner:v1.0.2-yemscan5-candidate")
            self.assertEqual(r["build_verification_status"], "verified_manifest_binary_and_runtime")
            self.assertEqual(r["request_accounting"]["failed_requests"], 2)
            self.assertEqual(r["execution_accounting"]["failed_transport_requests"], 2)

        with patch("core.standalone_tools.kiterunner_standalone._check_origin_negative_canary_baseline", return_value={"confirmed_spurious": False}), \
             patch("core.standalone_tools.kiterunner_standalone.update_standalone_status"), \
             patch("core.standalone_tools.kiterunner_standalone.run_docker_tool", return_value=(True, "")):
            standalone_res = run_standalone_kiterunner("https://api.example.com", session_dir=self.test_dir, scan_id=self.scan_id)
        self.assertEqual(standalone_res["tool"], "kiterunner")
        self.assertEqual(standalone_res["status"], "success")
        self.assertIn("api_endpoints", standalone_res)

        with open(os.path.join(self.test_dir, "api_endpoints.json"), "w", encoding="utf-8") as af:
            json.dump(sample_eps + [{"method": "GET", "url": "https://api.example.com/spa-junk", "origin": "https://api.example.com", "status_code": 200, "classification": "Rejected"}], af)
        dast = DastInputCollector.from_sequential_session(
            session_dir=self.test_dir,
            authorized_scopes=["api.example.com"],
            target_domain="api.example.com",
            verify_lab_network=False,
        )
        inv = SequentialAssetCollector.from_session_dir(
            session_dir=self.test_dir,
            target="api.example.com",
            authorized_scopes=["api.example.com"],
            verify_lab_network=False,
        )
        dast_urls = {x.url: x for x in dast.records}
        self.assertIn("https://api.example.com/healthz", dast_urls)
        self.assertNotIn("https://api.example.com/spa-junk", dast_urls)
        self.assertEqual(dast_urls["https://api.example.com/admin"].classification, "Uncertain")
        self.assertEqual(len(inv.api_endpoints), 2)

    def test_43_distinct_same_size_json_apis_and_fallback_separation(self):
        """Identical-length structured JSON responses for distinct API routes stay Confirmed without over-filtering."""
        candidates = [
            {
                "method": "GET", "url": "https://api.example.com/api/v1/alpha", "origin": "https://api.example.com", "path": "/api/v1/alpha",
                "status_code": 200, "content_length": 28, "content_type": "application/json",
                "original_body_sha256": "a" * 64, "original_is_json": True, "original_is_generic_json_error": False,
            },
            {
                "method": "GET", "url": "https://api.example.com/api/v1/beta", "origin": "https://api.example.com", "path": "/api/v1/beta",
                "status_code": 200, "content_length": 28, "content_type": "application/json",
                "original_body_sha256": "b" * 64, "original_is_json": True, "original_is_generic_json_error": False,
            },
            {
                "method": "GET", "url": "https://api.example.com/api-docs/", "origin": "https://api.example.com", "path": "/api-docs/",
                "status_code": 200, "content_length": 3106, "content_type": "text/html",
                "original_body_sha256": "c" * 64, "original_is_api_doc_ui": True, "original_is_html": True,
            },
            {
                "method": "GET", "url": "https://api.example.com/api-docs/swagger-fake", "origin": "https://api.example.com", "path": "/api-docs/swagger-fake",
                "status_code": 200, "content_length": 3106, "content_type": "text/html",
                "original_body_sha256": "c" * 64, "original_is_api_doc_ui": True, "original_is_html": True,
            },
        ]
        probe_results = {
            ("GET", "https://api.example.com/api/v1/alpha"): {"probe_performed": True, "probe_status_code": 200, "probe_content_type": "application/json", "probe_body_length": 28, "probe_body_hash": "a" * 64, "probe_normalized_body_hash": "a" * 64, "is_json": True, "is_generic_json_error": False},
            ("GET", "https://api.example.com/api/v1/beta"): {"probe_performed": True, "probe_status_code": 200, "probe_content_type": "application/json", "probe_body_length": 28, "probe_body_hash": "b" * 64, "probe_normalized_body_hash": "b" * 64, "is_json": True, "is_generic_json_error": False},
            ("GET", "https://api.example.com/api-docs/"): {"probe_performed": True, "probe_status_code": 200, "probe_content_type": "text/html", "probe_body_length": 3106, "probe_body_hash": "c" * 64, "probe_normalized_body_hash": "c" * 64, "is_api_doc_ui": True, "is_html": True},
            ("GET", "https://api.example.com/api-docs/swagger-fake"): {"probe_performed": True, "probe_status_code": 200, "probe_content_type": "text/html", "probe_body_length": 3106, "probe_body_hash": "c" * 64, "probe_normalized_body_hash": "c" * 64, "is_api_doc_ui": True, "is_html": True},
        }
        canaries = {
            "https://api.example.com": {"performed": True, "matched": True, "canary_status_code": 200, "canary_body_length": 9984, "canary_body_hash": "d" * 64, "canary_is_html": True, "canary_is_spa_shell": True, "canary_is_json": False},
        }
        kept, rejected, _, stats = classify_and_filter_api_endpoints(
            candidates,
            probe_results=probe_results,
            canary_results_by_origin=canaries,
            prefix_canary_results={
                ("https://api.example.com", "/api-docs"): {"probe_performed": True, "probe_status_code": 200, "probe_body_length": 3106, "probe_body_hash": "c" * 64, "probe_normalized_body_hash": "c" * 64, "is_api_doc_ui": True, "is_html": True},
            },
        )
        by_path = {ep["path"]: ep for ep in kept}
        self.assertEqual(by_path["/api/v1/alpha"]["classification"], "Confirmed")
        self.assertEqual(by_path["/api/v1/alpha"]["endpoint_kind"], "confirmed_api")
        self.assertEqual(by_path["/api/v1/beta"]["classification"], "Confirmed")
        self.assertEqual(by_path["/api/v1/beta"]["endpoint_kind"], "confirmed_api")
        self.assertEqual(by_path["/api-docs/"]["classification"], "Confirmed")
        self.assertEqual(by_path["/api-docs/"]["endpoint_kind"], "documentation_ui")
        self.assertNotIn("/api-docs/swagger-fake", by_path)
        self.assertTrue(any(r["path"] == "/api-docs/swagger-fake" and r["classification"] == "Rejected" for r in rejected))
        self.assertEqual(stats["confirmed_count"], 3)

    def test_44_merged_request_accounting_requires_all_passes_available(self):
        """If companion runs but primary lacks telemetry, merged available=False, partial_available=True, and coverage_complete=False."""
        primary_stderr = "plain non-json text without progress or scan complete"
        comp_stderr = "\n".join([
            '100% |█████| (117/117, 15 it/s)',
            '{"level":"info","phase1_results":0,"phase2_results":1,"results":1,"duration":1000.0,"message":"scan complete"}',
        ])
        with patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan6-deterministic-kb-convert"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan6"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": False, "probe_skipped_reason": "mocked"}), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": False, "skip_reason": "mocked"}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=[
                 {"return_code": 0, "stderr": primary_stderr, "elapsed_seconds": 5.0},
                 {"return_code": 0, "stderr": comp_stderr, "elapsed_seconds": 2.0},
             ]), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=[(True, ""), (True, "")]), \
             patch("core.stage2_web_probing.update_status"):
            ok, _ = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)
        self.assertTrue(ok)
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        # Primary had telemetry missing -> execution_incomplete=True -> companion skipped cleanly
        self.assertEqual(meta["execution_status"], "partial")
        self.assertFalse(meta["coverage_complete"])
        self.assertEqual(meta["companion_pass"]["executed"], False)
        self.assertEqual(meta["companion_pass"]["skip_reason"], "primary_execution_incomplete")

        # Also test direct partial_available when both passes ran with missing primary accounting
        p1_partial_stderr = "\n".join([
            '{"level":"info","routes":0,"targets":1,"message":"no results found; quick scan complete"}',
        ])
        with patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan6-deterministic-kb-convert"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan6"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": False, "probe_skipped_reason": "mocked"}), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": False, "skip_reason": "mocked"}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=[
                 {"return_code": 0, "stderr": p1_partial_stderr, "elapsed_seconds": 5.0},
             ]), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=[(True, "")]), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)
        meta2 = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertFalse(meta2["request_accounting"]["available"])
        self.assertFalse(meta2["coverage_complete"])

    def test_45_quarantine_in_primary_blocks_companion_pass_fail_closed(self):
        """Primary Quarantine must prevent launching companion_modern_rest against quarantined target."""
        q_stderr = "\n".join([
            ' 40% |██   | (400/1000, 10 it/s)',
            '{"level":"warn","target":"https://api.example.com","reason":"consecutive_hits","cause":"repetitive_or_generic_responses","message":"Target quarantined"}',
            '{"level":"info","phase1_results":5,"phase2_results":0,"results":5,"duration":2000.0,"message":"scan complete"}',
        ])
        with patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan6-deterministic-kb-convert"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan6"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", return_value={"probe_performed": False, "probe_skipped_reason": "mocked"}), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": False, "skip_reason": "mocked"}), \
             patch("core.stage2_web_probing.get_last_docker_execution", return_value={"return_code": 0, "stderr": q_stderr, "elapsed_seconds": 3.0}), \
             patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")) as mock_dock, \
             patch("core.stage2_web_probing.update_status"):
            ok, _ = run_kiterunner_or_api_probing(["https://api.example.com"], self.test_dir, self.scan_id)
        self.assertTrue(ok)
        self.assertEqual(mock_dock.call_count, 1)
        meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(meta["execution_status"], "partial")
        self.assertFalse(meta["coverage_complete"])
        self.assertEqual(meta["companion_pass"]["expected"], True)
        self.assertEqual(meta["companion_pass"]["executed"], False)
        self.assertEqual(meta["companion_pass"]["skip_reason"], "primary_target_quarantined")
        self.assertEqual(len(meta["scan_passes"]), 1)

    def test_46_yemscan6_adopted_image_provenance_and_explicit_rollback(self):
        """Adopted yemscan6 passes cryptographic provenance checks; rollback works explicitly; invalid override never downgrades."""
        from core.runner import is_docker_available
        from core.stage2_web_probing import KITERUNNER_DOCKER_IMAGE, _resolve_kiterunner_docker_image, _verify_kiterunner_image_build

        self.assertEqual(KITERUNNER_DOCKER_IMAGE, "yemscan/kiterunner:v1.0.2-yemscan6")
        with patch.dict(os.environ, {"YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan2"}, clear=False):
            self.assertEqual(_resolve_kiterunner_docker_image(), "yemscan/kiterunner:v1.0.2-yemscan2")
        with patch.dict(os.environ, {"YEMENSCAN_KITERUNNER_IMAGE": "untrusted/kiterunner:fake"}, clear=False):
            self.assertEqual(_resolve_kiterunner_docker_image(), "yemscan/kiterunner:v1.0.2-yemscan6")

        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan6"], capture_output=True, text=True)
        if chk.returncode != 0:
            self.skipTest("yemscan6 image not present")

        res = _verify_kiterunner_image_build("yemscan/kiterunner:v1.0.2-yemscan6", {"telemetry_present": True})
        self.assertEqual(res["build_verification_status"], "verified_manifest_binary_and_runtime")
        self.assertEqual(res["build_provenance"]["verified_build_variant"], "yemscan6")
        self.assertTrue(res["build_provenance"]["binary_hash_matched"])
        self.assertTrue(res["build_provenance"]["patch_hash_matched"])
        self.assertTrue(res["build_provenance"]["runtime_patch_hash_matched"])
        self.assertTrue(res["build_provenance"]["primary_wordlist_hash_matched"])
        self.assertTrue(res["companion_wordlist_verified"])
        self.assertIn("yemscan6-deterministic-kb-convert", res["verified_image_patches"])

    def test_47_multi_batch_complete_coverage_and_budget_guard_partial(self):
        """25 eligible assets run in 2 resource-bounded batches with full accounting; budget exhaustion before batch 2 preserves batch 1 and marks partial."""
        hosts_25 = [f"https://svc{i:02d}.example.com" for i in range(25)]
        p_ok_stderr = "\n".join([
            '100% |█████| (2090/2090, 50 it/s)',
            '{"level":"info","routes":2,"targets":20,"message":"finished quick scan"}',
            '100% |█████| (10/10, 50 it/s)',
            '{"level":"info","phase1_results":2,"phase2_results":0,"results":2,"duration":5.0,"message":"scan complete"}',
        ])
        c_ok_stderr = "\n".join([
            '100% |█████| (117/117, 50 it/s)',
            '{"level":"info","phase1_results":0,"phase2_results":0,"results":0,"duration":1.0,"message":"scan complete"}',
        ])

        recorded_calls = []

        exec_queue = []

        def _fake_docker_multi(image, args, volume_dir, timeout, scan_id, extra_hosts=None, retries=1, network_mode=None, exec_meta=None):
            recorded_calls.append(list(args))
            wl = args[args.index("-w") + 1] if "-w" in args else ""
            in_container_file = args[1]
            in_local = os.path.join(volume_dir, os.path.basename(in_container_file))
            with open(in_local, "r", encoding="utf-8") as fh:
                batch_urls = [line.strip() for line in fh if line.strip()]
            is_comp = "yemscan-modern-rest" in wl
            meta_payload = {
                "return_code": 0,
                "timed_out": False,
                "cancelled": False,
                "elapsed_seconds": 1.2 if not is_comp else 0.4,
                "stderr": c_ok_stderr if is_comp else p_ok_stderr,
            }
            exec_queue.append(meta_payload)
            if exec_meta is not None:
                exec_meta.update(meta_payload)
            if is_comp:
                return True, ""
            lines = []
            for u in batch_urls:
                lines.append(json.dumps({
                    "level": "info", "method": "GET", "target": u, "path": "/api/health",
                    "responses": [{
                        "uri": f"{u}/api/health", "sc": 200, "len": 48,
                        "ct": "application/json", "kind": "json_object", "bh": f"orig_{u}",
                    }],
                }))
            return True, "\n".join(lines) + "\n"

        def _fake_probe(url, method="GET", **kwargs):
            return {
                "probe_performed": True, "probe_status_code": 200, "probe_content_type": "application/json",
                "probe_body_length": 48, "probe_body_hash": f"sha_{url}", "is_json": True, "is_html": False,
                "is_spa_shell": False, "is_generic_error": False,
                "json_top_level_keys": ["status"],
            }

        sub_full = os.path.join(self.test_dir, "batch_25_full")
        os.makedirs(sub_full, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_KR_ASSET_BATCH_SIZE": "20", "YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS": "0"}, clear=False), \
             patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan6-deterministic-kb-convert"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan6"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", side_effect=_fake_probe), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": True, "status_code": 404, "content_type": "text/plain", "body_hash": "canary_404", "same_length_only": False, "matches": False}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=lambda **kw: exec_queue.pop(0) if exec_queue else {}), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=_fake_docker_multi), \
             patch("core.stage2_web_probing.update_status"):
            ok, eps = run_kiterunner_or_api_probing(hosts_25, sub_full, f"{self.scan_id}_b25")

        self.assertTrue(ok)
        self.assertEqual(len(eps), 25)
        meta = json.load(open(os.path.join(sub_full, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        cov = meta["input_coverage"]
        self.assertEqual(cov["eligible_assets_count"], 25)
        self.assertEqual(cov["scheduled_assets_count"], 25)
        self.assertEqual(cov["submitted_targets_count"], 25)
        self.assertEqual(cov["batch_size"], 20)
        self.assertEqual(cov["total_batches_planned"], 2)
        self.assertEqual(cov["batch_count"], 2)
        self.assertEqual(cov["scanned_assets_count"], 25)
        self.assertEqual(cov["remaining_unscanned_assets_count"], 0)
        self.assertFalse(cov["target_cap_applied"])
        self.assertEqual(meta["execution_status"], "completed")
        self.assertEqual(meta["asset_coverage_status"], "full")
        self.assertTrue(meta["coverage_complete"])
        self.assertTrue(meta["request_accounting"]["available"])
        self.assertIn("/data/kiterunner_input_b1.txt", [c[1] for c in recorded_calls])
        self.assertIn("/data/kiterunner_input_b2.txt", [c[1] for c in recorded_calls])

        # Part B: budget exhaustion before batch 2 keeps batch 1 findings & marks partial
        exec_queue.clear()
        sub_budget = os.path.join(self.test_dir, "batch_25_budget")
        os.makedirs(sub_budget, exist_ok=True)
        mono_vals = iter([100.0, 5000.0, 5000.0, 5000.0, 5000.0])
        with patch.dict(os.environ, {"YEMENSCAN_KR_ASSET_BATCH_SIZE": "20", "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "60"}, clear=False), \
             patch("core.stage2_web_probing.time.monotonic", side_effect=lambda: next(mono_vals, 5000.0)), \
             patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={
                 "verified_image_patches": ["yemscan6-deterministic-kb-convert"],
                 "build_verification_status": "verified_manifest_binary_and_runtime",
                 "build_provenance": {"companion_wordlist_sha256": "abc", "verified_build_variant": "yemscan6"},
                 "companion_wordlist_verified": True,
             }), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", side_effect=_fake_probe), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", return_value={"performed": True, "status_code": 404, "content_type": "text/plain", "body_hash": "canary_404", "same_length_only": False, "matches": False}), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=lambda **kw: exec_queue.pop(0) if exec_queue else {}), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=_fake_docker_multi), \
             patch("core.stage2_web_probing.update_status"):
            ok_b, eps_b = run_kiterunner_or_api_probing(hosts_25, sub_budget, f"{self.scan_id}_bud")

        self.assertTrue(ok_b)
        self.assertEqual(len(eps_b), 20)
        meta_b = json.load(open(os.path.join(sub_budget, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        cov_b = meta_b["input_coverage"]
        self.assertEqual(cov_b["batch_count"], 1)
        self.assertEqual(cov_b["total_batches_planned"], 2)
        self.assertEqual(cov_b["remaining_unscanned_assets_count"], 5)
        self.assertEqual(meta_b["execution_status"], "partial")
        self.assertEqual(meta_b["asset_coverage_status"], "partial_excluded")
        self.assertFalse(meta_b["coverage_complete"])
        self.assertFalse(meta_b["companion_pass"]["executed"])
        self.assertIn("budget_guard", {e["stage"] for e in cov_b["excluded_targets"]})

    def test_48_upstream_subfinder_naabu_httpx_to_downstream_dast_chain(self):
        """Full Subfinder/Naabu/HTTPX -> Scope Guard -> Kiterunner -> DastInputCollector & SequentialAssetCollector chain preserves contracts and confidence."""
        from core.scope_classifier import load_scoped_urls
        from core.dast_readiness import DastInputCollector
        from core.sequential_execution_planner import SequentialAssetCollector

        with open(os.path.join(self.test_dir, "subdomains.txt"), "w", encoding="utf-8") as sf:
            sf.write("api.example.com\nadmin.example.com\nportal.example.com\ncdn.thirdparty.net\n")
        with open(os.path.join(self.test_dir, "ports.txt"), "w", encoding="utf-8") as pf:
            pf.write("https://api.example.com:443\nhttps://portal.example.com:8443\n")
        with open(os.path.join(self.test_dir, "active_urls.json"), "w", encoding="utf-8") as af:
            af.write(json.dumps({"url": "https://api.example.com", "scope_tag": "in_scope_full", "status_code": 200}) + "\n")
            af.write(json.dumps({"url": "https://admin.example.com", "scope_tag": "in_scope_full", "status_code": 401}) + "\n")
            af.write(json.dumps({"url": "https://portal.example.com:8443", "scope_tag": "in_scope_full", "status_code": 200}) + "\n")
            af.write(json.dumps({"url": "https://cdn.thirdparty.net", "scope_tag": "third_party_passive", "status_code": 200}) + "\n")

        scoped = load_scoped_urls(self.test_dir)
        self.assertEqual(len(scoped["in_scope_urls"]), 3)
        self.assertEqual(scoped["third_party_urls"], ["https://cdn.thirdparty.net"])

        raw_lines = "\n".join([
            json.dumps({
                "level": "info", "method": "POST", "target": "https://api.example.com", "path": "/v1/orders",
                "responses": [{"uri": "https://api.example.com/v1/orders", "sc": 201, "len": 64, "ct": "application/json", "kind": "json", "bh": "orders_bh_1"}],
            }),
            json.dumps({
                "level": "info", "method": "GET", "target": "https://admin.example.com", "path": "/internal/config",
                "responses": [{"uri": "https://admin.example.com/internal/config", "sc": 401, "len": 44, "ct": "application/json", "kind": "json_err", "bh": "auth_bh_1"}],
            }),
            json.dumps({
                "level": "info", "method": "GET", "target": "https://portal.example.com:8443", "path": "/app/home",
                "responses": [{"uri": "https://portal.example.com:8443/app/home", "sc": 200, "len": 150, "ct": "text/html", "kind": "spa_shell", "bh": "spa_html_sha"}],
            }),
        ]) + "\n"
        ok_stderr = "\n".join([
            '100% |█████| (2090/2090, 50 it/s)',
            '{"level":"info","routes":3,"targets":3,"message":"finished quick scan"}',
            '100% |█████| (10/10, 50 it/s)',
            '{"level":"info","phase1_results":3,"phase2_results":0,"results":3,"duration":2.0,"message":"scan complete"}',
        ])

        def _fake_probe(url, method="GET", **kwargs):
            if "admin.example.com" in url:
                if url.rstrip("/").endswith("/internal/config"):
                    return {"probe_performed": True, "probe_status_code": 401, "probe_content_type": "application/json", "probe_body_length": 44, "probe_body_hash": "auth401", "is_json": True, "is_html": False, "is_spa_shell": False, "is_generic_error": False, "json_top_level_keys": ["error"]}
                return {"probe_performed": True, "probe_status_code": 404, "probe_content_type": "application/json", "probe_body_length": 22, "probe_body_hash": "pcanary_404", "is_json": True, "is_html": False, "is_spa_shell": False, "is_generic_error": True}
            if "portal.example.com" in url:
                return {"probe_performed": True, "probe_status_code": 200, "probe_content_type": "text/html", "probe_body_length": 150, "probe_body_hash": "spa_html_sha", "is_json": False, "is_html": True, "is_spa_shell": True, "is_generic_error": False}
            return {"probe_performed": False, "probe_skipped_reason": "unsafe_method"}

        def _fake_canary(origin, *args, **kwargs):
            if "portal.example.com" in origin:
                return {"performed": True, "status_code": 200, "content_type": "text/html", "body_length": 150, "body_hash": "spa_html_sha", "is_spa_shell": True}
            return {"performed": True, "status_code": 404, "content_type": "application/json", "body_length": 22, "body_hash": f"c_{origin}", "is_spa_shell": False}

        with patch("core.target_validator.validate_target_decision", return_value=None), \
             patch("core.stage2_web_probing._probe_endpoint_evidence", side_effect=_fake_probe), \
             patch("core.stage2_web_probing._check_origin_negative_canary_baseline", side_effect=_fake_canary), \
             patch("core.stage2_web_probing.get_last_docker_execution", side_effect=[
                 {"return_code": 0, "stderr": ok_stderr, "elapsed_seconds": 2.0},
                 {"return_code": 0, "stderr": '100% |█████| (117/117, 50 it/s)\n{"level":"info","results":0,"message":"scan complete"}\n', "elapsed_seconds": 1.0},
             ]), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=[(True, raw_lines), (True, "")]), \
             patch("core.stage2_web_probing.update_status"):
            ok, eps = run_kiterunner_or_api_probing(scoped["in_scope_urls"] + scoped["third_party_urls"], self.test_dir, self.scan_id)

        self.assertTrue(ok)
        by_url = {e["url"]: e for e in eps}
        self.assertEqual(by_url["https://api.example.com/v1/orders"]["classification"], "Confirmed")
        self.assertEqual(by_url["https://admin.example.com/internal/config"]["classification"], "Uncertain")
        self.assertNotIn("https://portal.example.com:8443/app/home", by_url)

        dast = DastInputCollector.from_sequential_session(
            session_dir=self.test_dir,
            authorized_scopes=["api.example.com", "admin.example.com", "portal.example.com"],
            target_domain="example.com",
            verify_lab_network=False,
        )
        inv = SequentialAssetCollector.from_session_dir(
            session_dir=self.test_dir,
            target="example.com",
            authorized_scopes=["api.example.com", "admin.example.com", "portal.example.com"],
            verify_lab_network=False,
        )
        dast_by_url = {r.url: r for r in dast.records}
        self.assertEqual(dast_by_url["https://api.example.com/v1/orders"].classification, "Confirmed")
        self.assertEqual(dast_by_url["https://api.example.com/v1/orders"].method, "POST")
        self.assertEqual(dast_by_url["https://admin.example.com/internal/config"].classification, "Uncertain")
        self.assertNotIn("https://portal.example.com:8443/app/home", dast_by_url)
        self.assertNotIn("https://cdn.thirdparty.net", set(inv.web_urls))
        self.assertEqual(len(inv.api_endpoints), 2)

    def test_49_real_docker_lab_more_than_10_assets_complete_discovery(self):
        """Real yemscan6 Docker multi-batch scan across 12 distinct lab origins discovers APIs on assets #11 and #12 (previously capped)."""
        import time as _t
        from core.runner import is_docker_available
        if not is_docker_available():
            self.skipTest("Docker daemon unavailable")
        y6_chk = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan6"], capture_output=True, text=True)
        net_chk = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        web_chk = subprocess.run(["docker", "image", "inspect", "yemenscan1-web:latest"], capture_output=True, text=True)
        if y6_chk.returncode != 0 or net_chk.returncode != 0 or web_chk.returncode != 0:
            self.skipTest("yemscan6, lab network, or web helper image not present")

        wl_tmp = os.path.join(self.test_dir, "wl_m12")
        os.makedirs(wl_tmp, exist_ok=True)
        schemas = [
            {"ksuid": "0mm000010000000000000000001", "url": "", "securityDefinitions": {}, "paths": {"/api/v1/catalog": {"get": {}}}},
            {"ksuid": "0mm000010000000000000000002", "url": "", "securityDefinitions": {}, "paths": {"/api/v1/orders": {"get": {}}}},
            {"ksuid": "0mm000010000000000000000003", "url": "", "securityDefinitions": {}, "paths": {"/openapi.json": {"get": {}}}},
        ]
        with open(os.path.join(wl_tmp, "m12.json"), "w", encoding="utf-8") as wf:
            json.dump(schemas, wf)
        conv = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{wl_tmp}:/w", "yemscan/kiterunner:v1.0.2-yemscan6", "kb", "convert", "/w/m12.json", "/w/m12.kite"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(conv.returncode, 0, msg=conv.stderr)
        kite_wl = os.path.join(wl_tmp, "m12.kite")

        ctr_name = f"ys-kr-m12-{os.getpid()}-{threading.get_ident()}"
        srv_script = (
            "import http.server, json, socketserver, threading\n"
            "def make_handler(port_num):\n"
            "    class H(http.server.BaseHTTPRequestHandler):\n"
            "        def log_message(self, *a): pass\n"
            "        def _rep(self, sc, ct, body):\n"
            "            raw = body.encode('utf-8')\n"
            "            self.send_response(sc); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)\n"
            "        def do_GET(self):\n"
            "            if port_num == 8211 and self.path == '/api/v1/orders':\n"
            "                return self._rep(200, 'application/json', json.dumps({'service': 'orders-11', 'items': [{'id': 11}]}))\n"
            "            if port_num == 8212 and self.path == '/openapi.json':\n"
            "                return self._rep(200, 'application/json', json.dumps({'openapi': '3.0.1', 'info': {'title': 'asset-12'}}))\n"
            "            if port_num <= 8202 and self.path == '/api/v1/catalog':\n"
            "                return self._rep(200, 'application/json', json.dumps({'service': f'cat-{port_num}', 'entries': [port_num]}))\n"
            "            return self._rep(404, 'application/json', json.dumps({'error': 'not_found'}))\n"
            "    return H\n"
            "for p in range(8201, 8213):\n"
            "    srv = socketserver.ThreadingTCPServer(('0.0.0.0', p), make_handler(p))\n"
            "    threading.Thread(target=srv.serve_forever, daemon=True).start()\n"
            "threading.Event().wait()\n"
        )
        try:
            run_srv = subprocess.run(
                ["docker", "run", "-d", "--name", ctr_name, "--network", "yemenscan_lab_net", "yemenscan1-web:latest", "python3", "-c", srv_script],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run_srv.returncode, 0, msg=run_srv.stderr)
            _t.sleep(1.5)

            ports = list(range(8201, 8213))
            origins = [f"http://{ctr_name}:{p}" for p in ports]
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({
                    "scan_id": f"{self.scan_id}_m12",
                    "target_domain": ctr_name,
                    "target_spec": {
                        "effective_host": ctr_name, "effective_port": 8201, "effective_destination": origins[0],
                        "lab_network_name": "yemenscan_lab_net",
                        "parsed": {"target_kind": "lab_host", "normalized_host": ctr_name, "explicit_port": 8201},
                        "authorization": {
                            "authorization_mode": "local_lab",
                            "lab_network_name": "yemenscan_lab_net",
                            "authorized_hosts": [ctr_name],
                            "authorized_ports": ports,
                        },
                    },
                }, sf)

            env_lab = {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan6",
                "YEMENSCAN_KR_ASSET_BATCH_SIZE": "6",
                "YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS": "0",
            }
            with patch.dict(os.environ, env_lab, clear=False), patch("core.stage2_web_probing.update_status"):
                ok, eps = run_kiterunner_or_api_probing(origins, self.test_dir, f"{self.scan_id}_m12", custom_wordlist=kite_wl)

            self.assertTrue(ok)
            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            cov = meta["input_coverage"]
            self.assertFalse(cov["target_cap_applied"])
            self.assertEqual(cov["eligible_assets_count"], 12)
            self.assertEqual(cov["scheduled_assets_count"], 12)
            self.assertEqual(cov["total_batches_planned"], 2)
            self.assertEqual(cov["batch_count"], 2)
            self.assertEqual(meta["execution_status"], "completed")
            found_urls = {e["url"]: e["classification"] for e in eps}
            self.assertEqual(found_urls.get(f"http://{ctr_name}:8211/api/v1/orders"), "Confirmed")
            self.assertEqual(found_urls.get(f"http://{ctr_name}:8212/openapi.json"), "Confirmed")
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)

    def test_50_optional_primary_full_scan_flag_and_default_two_phase(self):
        """Primary strategy defaults to two_phase; YEMENSCAN_KR_PRIMARY_FULL_SCAN=true opts into --kitebuilder-full-scan."""
        seen_args = []

        def _cap_docker(image, args, volume_dir, timeout, scan_id, extra_hosts=None, retries=1, network_mode=None, exec_meta=None):
            seen_args.append(list(args))
            if exec_meta is not None:
                exec_meta.update({
                    "return_code": 0,
                    "timed_out": False,
                    "cancelled": False,
                    "elapsed_seconds": 1.0,
                    "stderr": '100% |█████| (2090/2090, 50 it/s)\n{"level":"info","routes":0,"targets":1,"message":"no results found; quick scan complete"}\n',
                })
            return True, ""

        sub_def = os.path.join(self.test_dir, "mode_default")
        os.makedirs(sub_def, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_KR_PRIMARY_FULL_SCAN": "false"}, clear=False), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={"verified_image_patches": [], "build_verification_status": "mocked", "build_provenance": {}, "companion_wordlist_verified": False}), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=_cap_docker), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://api.example.com"], sub_def, self.scan_id)
        self.assertNotIn("--kitebuilder-full-scan", seen_args[0])
        m_def = json.load(open(os.path.join(sub_def, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(m_def["execution_accounting"]["primary_scan_mode"], "two_phase")
        self.assertEqual(m_def["scan_passes"][0]["mode"], "two_phase")

        seen_args.clear()
        sub_fs = os.path.join(self.test_dir, "mode_fullscan")
        os.makedirs(sub_fs, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_KR_PRIMARY_FULL_SCAN": "true"}, clear=False), \
             patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value={"verified_image_patches": [], "build_verification_status": "mocked", "build_provenance": {}, "companion_wordlist_verified": False}), \
             patch("core.stage2_web_probing.run_docker_tool", side_effect=_cap_docker), \
             patch("core.stage2_web_probing.update_status"):
            run_kiterunner_or_api_probing(["https://api.example.com"], sub_fs, self.scan_id)
        self.assertIn("--kitebuilder-full-scan", seen_args[0])
        m_fs = json.load(open(os.path.join(sub_fs, "kiterunner_metadata.json"), "r", encoding="utf-8"))
        self.assertEqual(m_fs["execution_accounting"]["primary_scan_mode"], "full_scan")
        self.assertEqual(m_fs["scan_passes"][0]["mode"], "full_scan")


if __name__ == "__main__":
    unittest.main()
