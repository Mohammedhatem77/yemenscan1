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
        """When >12 hosts are supplied and Scope Guard excludes third-party hosts, metadata documents all exclusions."""
        with open(os.path.join(self.test_dir, "active_urls.json"), "w", encoding="utf-8") as sf:
            for i in range(13):
                sf.write(json.dumps({"url": f"https://svc{i}.example.com", "scope_tag": "in_scope_full"}) + "\n")
            sf.write(json.dumps({"url": "https://help.zendesk.com", "scope_tag": "third_party_passive"}) + "\n")

        inputs = [f"https://svc{i}.example.com" for i in range(13)] + ["https://help.zendesk.com"]
        with patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "")):
            ok, _ = run_kiterunner_or_api_probing(inputs, self.test_dir, self.scan_id)

        self.assertTrue(ok)
        with open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        cov = meta["input_coverage"]
        self.assertTrue(cov["target_cap_applied"])
        self.assertEqual(cov["submitted_targets_count"], 10)
        self.assertEqual(cov["targets_with_response_evidence_count"], 0)
        self.assertEqual(cov["scanned_targets_count"], 0)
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
        with patch.dict(os.environ, {"YEMENSCAN_KR_VERIFY_BUDGET_SECONDS": "0.0"}, clear=False), \
             patch("core.stage2_web_probing.run_docker_tool", return_value=(True, "\n".join(lines))), \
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


if __name__ == "__main__":
    unittest.main()
