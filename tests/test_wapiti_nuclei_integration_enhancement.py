"""
YemScan — Wapiti & Nuclei Vulnerability Detection Enhancement & Integration Tests.

Covers:
  1. Wapiti module matrix (including timesql, permanentxss, htaccess) & read-only safe invariance.
  2. Enhanced seed deduplication (preserving distinct query param signatures) & api_endpoints.json seeding.
  3. Same-origin OpenAPI/Swagger discovery (direct JSON/YAML + Swagger UI swaggerDoc JS).
  4. Ephemeral Wapiti SQLite DB extraction (strictly evil=0, zero pickle.loads, secret redaction).
  5. Unified DAST Input Inventory ingestion from Wapiti (provenance, scope guard, mutating guard, JSONL body formatting).
  6. Honest partial status reporting & accurate modules_excluded_review metadata in run_wapiti_dast.
  7. Live controlled Docker lab Ground-Truth evaluation (Wapiti Before vs After, Nuclei DAST Before vs After, Combined).
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, List, Set, Tuple
from unittest.mock import patch

import pytest

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from core.dast_readiness import DastInputCollector, DastInputContext, DastInputRecord
from core.external_egress_controller import start_external_egress_controller, stop_external_egress_controller
from core.nuclei_execution_engine import (
    ExecutionBatchPolicy,
    ExecutionContext,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    TemplateExecutionEntry,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE, NUCLEI_ENGINE_DIGEST, NUCLEI_ENGINE_VERSION
from core.runner import get_docker_cmd
from core.security_scan_planner import (
    SecurityScanPlanner,
    UNIFIED_SEQUENTIAL_POLICY,
    WAPITI_COMPREHENSIVE_MODULES,
    WAPITI_DEEP_MODULES,
    WAPITI_SAFE_MODULES,
    deduplicate_seed_url_patterns,
)
from core.stage3_vulnerabilities import parse_wapiti_json_output, run_wapiti_dast
from core.wapiti_session_extractor import (
    REDACTED_SENSITIVE_VALUE,
    discover_in_scope_openapi_spec_for_origin,
    extract_original_wapiti_inputs,
)
from database import SessionLocal
from models.scan import ScanSessions, Targets
from sqlalchemy import text
from core.sequential_execution_planner import PlannedExecutionGroup
from core.template_selection_service import ScanMode
from tests.test_sequential_execution_planner import LIVE_SNAP_DIR, LIVE_VERSION_ID


def test_01_wapiti_capability_matrix_and_module_registry():
    planner = SecurityScanPlanner()
    is_valid, dups = planner.validate_capability_ownership()
    assert is_valid is True, f"Capability duplicates: {dups}"
    assert dups == []

    for mod in ("timesql", "permanentxss", "htaccess", "sql", "xss", "file", "ssrf", "crlf", "ldap"):
        assert mod in WAPITI_DEEP_MODULES
        assert mod in WAPITI_COMPREHENSIVE_MODULES
        assert mod not in WAPITI_SAFE_MODULES

    with tempfile.TemporaryDirectory() as tmp:
        plan = planner.generate_joint_scan_plan(
            session_dir=tmp,
            origins=["https://app.example.com"],
            wapiti_profile="comprehensive",
            skip_legacy_nuclei_plan=True,
        )
        wp = plan["wapiti_plan"]
        for mod in ("timesql", "permanentxss", "htaccess", "sql", "xss"):
            assert mod in wp["enabled_modules"]
            assert mod not in wp["excluded_review_modules"]
        # Truly destructive / OOB-only modules remain excluded
        for excluded_mod in ("exec", "upload", "xxe", "log4shell", "shellshock", "spring4shell", "brute_login_form"):
            assert excluded_mod in wp["excluded_review_modules"]
        assert plan["nuclei_plan"].get("deferred_to_comprehensive_nuclei_planner") is True


def test_02_wapiti_seed_dedup_and_api_json_seeding():
    seeds = [
        "https://shop.example.com/search?q=1",
        "https://shop.example.com/search?category=books",
        "https://shop.example.com/search?q=2",  # same param signature -> dedup
        "https://shop.example.com/products/10",
        "https://shop.example.com/products/20",  # numeric ID clone -> dedup
    ]
    deduped = deduplicate_seed_url_patterns(seeds, max_seeds=10)
    assert deduped == [
        "https://shop.example.com/search?q=1",
        "https://shop.example.com/search?category=books",
        "https://shop.example.com/products/10",
    ]

    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "active_urls.json"), "w", encoding="utf-8") as af:
            af.write(json.dumps({"url": "https://shop.example.com/catalog?page=1", "status_code": 200}) + "\n")
        with open(os.path.join(tmp, "api_endpoints.json"), "w", encoding="utf-8") as kf:
            json.dump(
                [
                    {"url": "https://shop.example.com/api/rejected", "classification": "Rejected", "confidence": 0.9},
                    {"url": "https://shop.example.com/api/uncertain?u=1", "classification": "Uncertain", "confidence": 0.6},
                    {"url": "https://shop.example.com/api/confirmed?id=1", "classification": "Confirmed", "confidence": 0.95},
                ],
                kf,
            )
        planner = SecurityScanPlanner()
        plan = planner.generate_joint_scan_plan(
            session_dir=tmp,
            origins=["https://shop.example.com"],
            wapiti_profile="comprehensive",
            skip_legacy_nuclei_plan=True,
        )
        tgt_seeds = plan["wapiti_plan"]["targets"][0]["seed_urls"]
        assert "https://shop.example.com/api/rejected" not in tgt_seeds
        assert "https://shop.example.com/api/confirmed?id=1" in tgt_seeds
        assert "https://shop.example.com/api/uncertain?u=1" in tgt_seeds
        assert "https://shop.example.com/catalog?page=1" in tgt_seeds
        assert tgt_seeds.index("https://shop.example.com/api/confirmed?id=1") < tgt_seeds.index("https://shop.example.com/api/uncertain?u=1")


def test_03_openapi_discovery_same_origin_and_swagger_doc_js():
    swagger_init_js = """
    window.onload = function() {
      var options = {
        "swaggerDoc": {
          "openapi": "3.0.0",
          "servers": [{"url": "/b2b/v2"}, {"url": "https://evil.invalid/steal"}],
          "paths": {
            "/orders": {"post": {"summary": "create"}},
            "/items/{id}": {"get": {"summary": "get"}}
          }
        },
        "customOptions": {}
      };
    };
    """

    def fake_get(url: str, timeout: float, verify_ssl: bool):
        if url == "https://app.example.com/api-docs/":
            return 200, {"content-type": "text/html"}, '<html><script src="/api-docs/swagger-ui-init.js"></script></html>'
        if url == "https://app.example.com/api-docs/swagger-ui-init.js":
            return 200, {"content-type": "application/javascript"}, swagger_init_js
        return 404, {}, ""

    with tempfile.TemporaryDirectory() as tmp:
        out_spec = os.path.join(tmp, "spec.json")
        info = discover_in_scope_openapi_spec_for_origin(
            origin="https://app.example.com",
            candidate_urls=["https://app.example.com/api-docs/", "https://evil.invalid/openapi.json"],
            output_path=out_spec,
            authorized_scopes=["app.example.com"],
            allow_loopback_for_tests=True,
            target_domain="app.example.com",
            http_get_fn=fake_get,
        )
        assert info is not None
        assert info["source_url"] == "https://app.example.com/api-docs/swagger-ui-init.js"
        assert info["paths_count"] == 2
        assert info["operations_count"] == 2
        assert "/b2b/v2/orders" in info["swagger_paths"]
        saved_doc = json.load(open(out_spec, encoding="utf-8"))
        # Out-of-scope server stripped cleanly
        assert all("evil.invalid" not in str(s.get("url")) for s in saved_doc.get("servers", []))


def test_04_sqlite_original_input_extraction_safety_and_redaction():
    with tempfile.TemporaryDirectory() as tmp:
        sess_sub = os.path.join(tmp, ".wapiti_sess_1")
        os.makedirs(sess_sub, exist_ok=True)
        db_path = os.path.join(sess_sub, "app_example.db")
        con = sqlite3.connect(db_path)
        con.executescript(
            """
            CREATE TABLE scan_infos (key TEXT, value TEXT);
            CREATE TABLE responses (response_id INTEGER PRIMARY KEY, url TEXT, status_code INTEGER, headers BLOB, body BLOB);
            CREATE TABLE paths (path_id INTEGER PRIMARY KEY, path TEXT, method TEXT, enctype TEXT, depth INTEGER, encoding TEXT, headers BLOB, referer TEXT, evil INTEGER, response_id INTEGER);
            CREATE TABLE params (param_id INTEGER PRIMARY KEY, path_id INTEGER, type TEXT, position INTEGER, name TEXT, value1 TEXT, value2 TEXT, meta TEXT);
            CREATE TABLE payloads (evil_path_id INTEGER, module TEXT, category TEXT, level INTEGER, parameter TEXT, info TEXT, type TEXT, wstg TEXT, response_id INTEGER);
            """
        )
        # Poison headers BLOB with invalid pickle bytes — extractor MUST NEVER call pickle.loads!
        poison_blob = b"\x80\x04\x95\xff\xffEXPLOIT_PICKLE_NEVER_DESERIALIZED"
        con.execute("INSERT INTO responses VALUES (1, 'https://app.example.com/search', 200, ?, ?)", (poison_blob, b"ok"))
        con.execute("INSERT INTO responses VALUES (2, 'https://app.example.com/login', 200, ?, ?)", (poison_blob, b"ok"))
        con.execute("INSERT INTO responses VALUES (3, 'https://app.example.com/b2b/v2/orders', 200, ?, ?)", (poison_blob, b"ok"))
        # Row 1: Original GET with query param
        con.execute("INSERT INTO paths VALUES (1, 'https://app.example.com/search', 'GET', '', 1, 'UTF-8', ?, '', 0, 1)", (poison_blob,))
        con.execute("INSERT INTO params VALUES (1, 1, 'GET', 0, 'q', 'testval', '', '')")
        # Row 2: Original POST form containing sensitive password field
        con.execute("INSERT INTO paths VALUES (2, 'https://app.example.com/login', 'POST', 'application/x-www-form-urlencoded', 1, 'UTF-8', ?, '', 0, 2)", (poison_blob,))
        con.execute("INSERT INTO params VALUES (2, 2, 'POST', 0, 'username', 'alice', '', '')")
        con.execute("INSERT INTO params VALUES (3, 2, 'POST', 1, 'password', 'SuperSecret123!', '', '')")
        # Row 3: Original POST __RAW__ JSON from --swagger containing token secret
        con.execute("INSERT INTO paths VALUES (3, 'https://app.example.com/b2b/v2/orders', 'POST', 'application/json', 0, 'UTF-8', ?, '', 0, 3)", (poison_blob,))
        con.execute("INSERT INTO params VALUES (4, 3, 'POST', 0, '__RAW__', '{\"cid\":\"c1\",\"api_token\":\"tok_secret_99\"}', '', '')")
        # Row 4: Attack request evil=1 -> MUST BE EXCLUDED
        con.execute("INSERT INTO paths VALUES (4, 'https://app.example.com/search', 'GET', '', 1, 'UTF-8', ?, '', 1, 1)", (poison_blob,))
        con.execute("INSERT INTO params VALUES (5, 4, 'GET', 0, 'q', '<script>alert(1)</script>', '', '')")
        # Row 5: Referenced in payloads.evil_path_id even if evil column=0 -> MUST BE EXCLUDED
        con.execute("INSERT INTO paths VALUES (5, 'https://app.example.com/search', 'GET', '', 1, 'UTF-8', ?, '', 0, 1)", (poison_blob,))
        con.execute("INSERT INTO params VALUES (6, 5, 'GET', 0, 'q', 'UNION SELECT 1', '', '')")
        con.execute("INSERT INTO payloads VALUES (5, 'sql', 'SQL Injection', 3, 'q', 'err', 'vulnerability', 'WSTG', 1)")
        # Row 6: Out-of-scope URL -> MUST BE EXCLUDED
        con.execute("INSERT INTO paths VALUES (6, 'https://evil.invalid/leak', 'GET', '', 1, 'UTF-8', ?, '', 0, 1)", (poison_blob,))
        con.commit()
        con.close()

        items, stats = extract_original_wapiti_inputs(
            sess_sub_dir=sess_sub,
            target_origin="https://app.example.com",
            authorized_scopes=["app.example.com"],
            allow_loopback_for_tests=True,
            target_domain="app.example.com",
            swagger_paths={"/b2b/v2/orders"},
        )
        assert stats["evil_attack_paths_excluded"] == 2
        assert stats["out_of_scope_skipped"] == 1
        assert stats["original_requests_extracted"] == 3
        assert stats["sensitive_values_redacted"] >= 2

        dumped = json.dumps(items)
        assert "SuperSecret123!" not in dumped
        assert "tok_secret_99" not in dumped
        assert "<script>alert(1)</script>" not in dumped
        assert "UNION SELECT 1" not in dumped
        assert REDACTED_SENSITIVE_VALUE in dumped

        by_path = {it["path"]: it for it in items}
        assert by_path["/search"]["url"] == "https://app.example.com/search?q=testval"
        assert by_path["/search"]["discovery_source"] == "wapiti_crawl"
        assert by_path["/login"]["method"] == "POST"
        assert "username=alice" in by_path["/login"]["body"]
        assert by_path["/b2b/v2/orders"]["discovery_source"] == "wapiti_swagger"
        assert by_path["/b2b/v2/orders"]["headers"]["Content-Type"] == "application/json"


def test_05_unified_dast_inventory_ingests_wapiti_and_blocks_unsafe():
    with tempfile.TemporaryDirectory() as sdir:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"target_domain": "app.example.com"}, sf)
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as af:
            af.write(json.dumps({"url": "https://app.example.com/", "status_code": 200}) + "\n")
        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as wf:
            json.dump(
                {
                    "schema_version": "1.0",
                    "source": "wapiti_session_original_only",
                    "inputs": [
                        {
                            "url": "https://app.example.com/search?q=hi",
                            "method": "GET",
                            "discovery_source": "wapiti_crawl",
                            "classification": "Confirmed",
                            "confidence": 0.85,
                            "evil": False,
                        },
                        {
                            "url": "https://app.example.com/api/orders",
                            "method": "POST",
                            "body": '{"item":1}',
                            "headers": {},
                            "discovery_source": "wapiti_swagger",
                            "classification": "Confirmed",
                            "confidence": 0.9,
                            "evil": False,
                        },
                        {
                            "url": "https://app.example.com/attack?x=<svg>",
                            "method": "GET",
                            "discovery_source": "wapiti_crawl",
                            "evil": True,  # must be rejected
                        },
                        {
                            "url": "https://app.example.com/api/orders/1",
                            "method": "DELETE",  # mutating method -> must be rejected by default
                            "discovery_source": "wapiti_swagger",
                            "evil": False,
                        },
                        {
                            "url": "http://127.0.0.1/admin?x=1",  # SSRF / out-of-scope -> rejected
                            "method": "GET",
                            "discovery_source": "wapiti_crawl",
                            "evil": False,
                        },
                    ],
                },
                wf,
            )

        ctx = DastInputCollector.from_sequential_session(
            session_dir=sdir,
            authorized_scopes=["app.example.com"],
            target_domain="app.example.com",
        )
        urls_and_methods = {(r.method, r.url, r.source) for r in ctx.records}
        assert ("GET", "https://app.example.com/", "httpx") in urls_and_methods
        assert ("GET", "https://app.example.com/search?q=hi", "wapiti_crawl") in urls_and_methods
        assert ("POST", "https://app.example.com/api/orders", "wapiti_swagger") in urls_and_methods
        assert len(ctx.records) == 3
        assert len(ctx.rejected_mutating_methods) == 1
        assert ctx.rejected_mutating_methods[0]["method"] == "DELETE"
        assert len(ctx.rejected_out_of_scope) >= 1

        post_rec = next(r for r in ctx.records if r.method == "POST")
        raw_http = post_rec.to_raw_http_request()
        assert "Content-Type: application/json" in raw_http
        assert "Content-Length: 10" in raw_http


def test_06_run_wapiti_dast_honest_partial_status_and_cleanup():
    with tempfile.TemporaryDirectory() as sdir:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"target_domain": "example.com"}, sf)

        call_num = 0

        def fake_run_docker(**kwargs):
            nonlocal call_num
            call_num += 1
            args = kwargs["args"]
            out_name = args[args.index("-o") + 1].replace("/data/", "")
            sess_dir = args[args.index("--store-session") + 1].replace("/data/", "")
            os.makedirs(os.path.join(sdir, sess_dir), exist_ok=True)
            db_p = os.path.join(sdir, sess_dir, f"sess_{call_num}.db")
            con = sqlite3.connect(db_p)
            con.executescript(
                "CREATE TABLE paths (path_id INTEGER PRIMARY KEY, path TEXT, method TEXT, enctype TEXT, depth INTEGER, encoding TEXT, headers BLOB, referer TEXT, evil INTEGER, response_id INTEGER);"
                "CREATE TABLE params (param_id INTEGER PRIMARY KEY, path_id INTEGER, type TEXT, position INTEGER, name TEXT, value1 TEXT, value2 TEXT, meta TEXT);"
                "CREATE TABLE payloads (evil_path_id INTEGER, module TEXT);"
                "CREATE TABLE responses (response_id INTEGER PRIMARY KEY, url TEXT, status_code INTEGER);"
            )
            con.execute(
                "INSERT INTO paths VALUES (1, ?, 'GET', '', 1, 'UTF-8', NULL, '', 0, NULL)",
                (f"https://app{call_num}.example.com/search",),
            )
            con.execute("INSERT INTO params VALUES (1, 1, 'GET', 0, 'q', 'abc', '', '')")
            con.commit()
            con.close()

            if call_num == 1:
                with open(os.path.join(sdir, out_name), "w", encoding="utf-8") as wf:
                    json.dump(
                        {
                            "vulnerabilities": {
                                "Stored Cross Site Scripting": [
                                    {"path": "/guestbook", "parameter": "msg", "method": "POST", "info": "Stored XSS", "level": 3, "module": "permanentxss"}
                                ]
                            },
                            "anomalies": {"HTTP Methods": [{"path": "/", "info": "POST", "level": 0, "module": "methods"}]},
                            "additionals": {},
                            "classifications": {},
                            "infos": {},
                        },
                        wf,
                    )
                return True, "ok"
            return False, "timeout connecting app2"

        with patch("core.stage3_vulnerabilities.verify_wapiti_image_identity", return_value=True), \
             patch("core.stage3_vulnerabilities.update_status"), \
             patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None), \
             patch("core.stage3_vulnerabilities.run_docker_tool", side_effect=fake_run_docker):
            ok, findings = run_wapiti_dast(
                session_dir=sdir,
                scan_id="wap_partial_test_01",
                primary_urls=["https://app1.example.com", "https://app2.example.com"],
                profile="comprehensive",
            )

        assert ok is True
        vulns = [f for f in findings if not f.get("is_wapiti_anomaly")]
        anomalies = [f for f in findings if f.get("is_wapiti_anomaly")]
        assert len(vulns) == 1
        assert vulns[0]["coverage_family"] == "cross_site_scripting"
        assert len(anomalies) == 1
        assert anomalies[0]["severity"] == "INFORMATIONAL"
        assert anomalies[0]["verification_status"] == "unverified_resource_consumption_anomaly"
        meta = json.load(open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8"))
        assert meta["status"] == "partial"
        assert meta["targets_executed_count"] == 2
        assert meta["targets_succeeded_count"] == 1
        assert meta["targets_failed_count"] == 1
        assert "sql" not in meta["modules_excluded_review"]
        assert "permanentxss" not in meta["modules_excluded_review"]
        assert meta["anomalies_count"] == 1
        assert meta["session_extraction_stats"]["original_requests_extracted"] == 2
        assert os.path.isfile(os.path.join(sdir, "wapiti_discovered_inputs.json"))
        # Ephemeral SQLite sessions MUST be cleaned up
        assert not os.path.exists(os.path.join(sdir, ".wapiti_sess_1"))
        assert not os.path.exists(os.path.join(sdir, ".wapiti_sess_2"))


def test_07_live_docker_controlled_lab_effectiveness_evaluation(monkeypatch):
    """
    Live controlled isolated Docker lab evaluation:
      - Ground-Truth app (6 real vulnerabilities + 2 safe decoys):
          GT1: Error/Boolean SQLi (/item?id=1)
          GT2: Blind Time-Based SQLi (/report?uid=1) -> detected ONLY by timesql
          GT3: Reflected XSS (/search?q=hello)
          GT4: Stored XSS via POST form (/guestbook) -> detected ONLY by permanentxss
          GT5: Open Redirect (/goto?next=/home)
          GT6: OpenAPI-only endpoint (/api/v1/lookup?code=abc) -> discovered via --swagger & Nuclei DAST integration
      - Compares real Docker Wapiti Before vs After AND real Docker Nuclei DAST Before vs After.
    """
    docker_cmd = get_docker_cmd()
    eval_net = f"ys_eval_net_{uuid.uuid4().hex[:6]}"
    eg_net = f"ys_eval_eg_{uuid.uuid4().hex[:6]}"
    app_ctr = f"ys_eval_app_{uuid.uuid4().hex[:6]}"
    wap_before_dir = tempfile.mkdtemp(prefix="wap_bef_")
    wap_after_dir = tempfile.mkdtemp(prefix="wap_aft_")
    nuc_sess_dir = tempfile.mkdtemp(prefix="nuc_eval_")
    eval_host = "eval-target.example.com"
    handle = None
    created_scan_ids: List[str] = []

    lab_server_code = """
import http.server, socketserver, urllib.parse, html, time, json, re

STORED_MSGS = ["Welcome!"]

OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Eval API", "version": "1.0.0"},
    "paths": {
        "/api/v1/lookup": {
            "get": {
                "summary": "Unlinked lookup endpoint",
                "parameters": [{"name": "code", "in": "query", "required": True, "schema": {"type": "string", "default": "abc"}}]
            }
        }
    }
}

class LabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body_str, ctype="text/html; charset=utf-8", extra_headers=None):
        b = body_str.encode("utf-8", errors="replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(sp.query, keep_blank_values=True)
        path = sp.path
        if path == "/":
            self._send(200, (
                "<html><body><h1>Eval Lab</h1>"
                "<a href='/item?id=1'>Item</a> "
                "<a href='/report?uid=1'>Report</a> "
                "<a href='/search?q=hello'>Search</a> "
                "<a href='/guestbook'>Guestbook</a> "
                "<a href='/goto?next=/home'>Go</a> "
                "<a href='/static-info?tab=about'>About</a>"
                "</body></html>"
            ))
        elif path == "/openapi.json":
            self._send(200, json.dumps(OPENAPI_SPEC), ctype="application/json")
        elif path == "/home":
            self._send(200, "<html><body><p>Home</p></body></html>")
        elif path == "/health":
            self._send(200, '{"status":"ok"}', ctype="application/json")
        elif path == "/static-info":
            self._send(200, "<html><body><p>Static documentation page.</p></body></html>")
        elif path == "/item":
            v = (qs.get("id") or ["1"])[0]
            if "'" in v or '"' in v:
                self._send(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''")
            elif "1=2" in v or "and 0" in v.lower():
                self._send(200, "<html><body><p>No item found</p></body></html>")
            else:
                self._send(200, "<html><body><p>Item #1: Widget Pro</p></body></html>")
        elif path == "/report":
            v = (qs.get("uid") or ["1"])[0]
            vl = v.lower()
            m_slp = re.search(r"(?:sleep|pg_sleep)\\s*\\(\\s*(\\d+(?:\\.\\d+)?)\\s*\\)", vl)
            if m_slp:
                time.sleep(min(float(m_slp.group(1)) + 0.5, 25.0))
            elif "waitfor" in vl or "benchmark(" in vl:
                time.sleep(16.5)
            self._send(200, "<html><body><p>Report status: OK</p></body></html>")
        elif path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<html><body><p>Search results for: {q}</p></body></html>")
        elif path == "/api/v1/lookup":
            code = (qs.get("code") or [""])[0]
            if "'" in code or '"' in code or ";" in code:
                self._send(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
            else:
                self._send(200, f"<html><body><code>Lookup result: {code}</code></body></html>")
        elif path == "/goto":
            nxt = (qs.get("next") or ["/home"])[0]
            if nxt.startswith(("http://", "https://", "//")):
                self.send_response(302)
                self.send_header("Location", nxt)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send(200, "<html><body><p>Local redirect target</p></body></html>")
        elif path == "/guestbook":
            items_html = "".join(f"<li>{m}</li>" for m in STORED_MSGS[-200:])
            self._send(200, (
                "<html><body><h2>Guestbook</h2>"
                "<form method='POST' action='/guestbook'>"
                "<input type='text' name='msg' value='hello'>"
                "<input type='submit' value='Post'>"
                "</form>"
                f"<ul>{items_html}</ul></body></html>"
            ))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        sp = urllib.parse.urlsplit(self.path)
        clen = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(clen).decode("utf-8", errors="replace")
        if sp.path == "/guestbook":
            params = urllib.parse.parse_qs(raw, keep_blank_values=True)
            msg = (params.get("msg") or [""])[0]
            if msg:
                STORED_MSGS.append(msg)
            self.send_response(302)
            self.send_header("Location", "/guestbook")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "Not found")

socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 8080), LabHandler).serve_forever()
"""

    try:
        subprocess.run([docker_cmd, "network", "create", eval_net], capture_output=True)
        subprocess.run([docker_cmd, "rm", "-f", app_ctr], capture_output=True)
        subprocess.run(
            [docker_cmd, "run", "-d", "--name", app_ctr, "--network", eval_net, "--network-alias", eval_host, "yemenscan1-web:latest", "python3", "-c", lab_server_code],
            check=True, capture_output=True, text=True,
        )
        app_ip = json.loads(
            subprocess.run([docker_cmd, "inspect", app_ctr], check=True, capture_output=True, text=True).stdout
        )[0]["NetworkSettings"]["Networks"][eval_net]["IPAddress"]
        for _ in range(20):
            r = subprocess.run([docker_cmd, "exec", app_ctr, "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=1)"], capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(0.3)

        target_url = f"http://{eval_host}:8080"

        def _score(detected: Set[str], gt: Set[str], decoy_hits: Set[str]) -> Dict[str, Any]:
            tp = len(detected & gt)
            fn = len(gt - detected)
            fp = len(decoy_hits)
            prec = tp / (tp + fp) if (tp + fp) else 1.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            return {"tp": tp, "fp": fp, "fn": fn, "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3), "detected": sorted(detected)}

        def _map_wapiti_findings_to_gt(items: List[Dict[str, Any]]) -> Tuple[Set[str], Set[str]]:
            gt_hits: Set[str] = set()
            fp_hits: Set[str] = set()
            for it in items:
                u = str(it.get("url") or "")
                fam = str(it.get("coverage_family") or "")
                mod = str(it.get("wapiti_module") or "")
                if "/health" in u or "/static-info" in u:
                    fp_hits.add(f"{fam}:{u}")
                    continue
                if fam == "sql_injection" and "/item" in u:
                    gt_hits.add("GT1_SQLi")
                elif fam == "sql_injection" and "/report" in u:
                    gt_hits.add("GT2_TimeSQLi")
                elif fam == "cross_site_scripting" and "/search" in u and mod != "permanentxss":
                    gt_hits.add("GT3_ReflectedXSS")
                elif fam == "cross_site_scripting" and "/guestbook" in u:
                    gt_hits.add("GT4_StoredXSS")
                elif fam == "open_redirect" and "/goto" in u:
                    gt_hits.add("GT5_OpenRedirect")
                elif "/api/v1/lookup" in u and fam in ("sql_injection", "cross_site_scripting"):
                    gt_hits.add("GT6_OpenAPI_Unlinked")
            return gt_hits, fp_hits

        # --- A. Wapiti BEFORE (pre-formfix image + legacy Deep modules: no timesql, no permanentxss, no --swagger) ---
        legacy_mods = "http_headers,csp,cookieflags,information_disclosure,stacktrace_disclosure,https_redirect,inconsistent_redirection,unsecure_password,csrf,redirect,sql,xss,file,ssrf,crlf,ldap"
        subprocess.run(
            [
                docker_cmd, "run", "--rm", "--network", eval_net,
                "-v", f"{wap_before_dir}:/data",
                "yemscan/wapiti:3.3.2-pre-formfix-bak",
                "-u", target_url, "--scope", "domain", "-m", legacy_mods,
                "-S", "normal", "--tasks", "6", "-d", "4", "-l", "2", "-dr", "2",
                "--max-scan-time", "90", "--max-attack-time", "120",
                "--store-session", "/data/.wapiti_sess_1", "--flush-session",
                "-f", "json", "-o", "/data/wapiti_raw.json", "--no-bugreport", "-t", "6",
            ],
            check=True, capture_output=True, text=True, timeout=240,
        )
        wap_before_findings, _ = parse_wapiti_json_output(os.path.join(wap_before_dir, "wapiti_raw.json"), target_url)
        shutil.rmtree(os.path.join(wap_before_dir, ".wapiti_sess_1"), ignore_errors=True)

        # --- B. Wapiti AFTER (enhanced modules: +timesql,+permanentxss,+htaccess + --swagger discovery + DB extraction) ---
        spec_host_path = os.path.join(wap_after_dir, "wapiti_swagger_1.json")
        # Fetch OpenAPI spec from ephemeral container HTTP endpoint via curl/python in app_ctr -> simulate same-origin fetch
        spec_res = subprocess.run(
            [docker_cmd, "exec", app_ctr, "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/openapi.json').read().decode())"],
            check=True, capture_output=True, text=True,
        ).stdout
        sw_info = discover_in_scope_openapi_spec_for_origin(
            origin=target_url,
            candidate_urls=[f"{target_url}/openapi.json"],
            output_path=spec_host_path,
            authorized_scopes=[eval_host],
            allow_loopback_for_tests=True,
            target_domain=eval_host,
            http_get_fn=lambda u, t, v: (200, {"content-type": "application/json"}, spec_res) if u.endswith("/openapi.json") else (404, {}, ""),
        )
        assert sw_info is not None and "/api/v1/lookup" in sw_info["swagger_paths"]

        enhanced_mods = ",".join(WAPITI_COMPREHENSIVE_MODULES)
        subprocess.run(
            [
                docker_cmd, "run", "--rm", "--network", eval_net,
                "-v", f"{wap_after_dir}:/data",
                "yemscan/wapiti:3.3.2",
                "-u", target_url, "--scope", "domain", "-m", enhanced_mods,
                "-S", "normal", "--tasks", "6", "-d", "4", "-l", "2", "-dr", "2",
                "--swagger", "/data/wapiti_swagger_1.json",
                "--max-scan-time", "90", "--max-attack-time", "120",
                "--store-session", "/data/.wapiti_sess_1", "--flush-session",
                "-f", "json", "-o", "/data/wapiti_raw.json", "--no-bugreport", "-t", "6",
            ],
            check=True, capture_output=True, text=True, timeout=240,
        )
        wap_after_findings, _ = parse_wapiti_json_output(os.path.join(wap_after_dir, "wapiti_raw.json"), target_url)
        extracted_inputs, extract_stats = extract_original_wapiti_inputs(
            sess_sub_dir=os.path.join(wap_after_dir, ".wapiti_sess_1"),
            target_origin=target_url,
            authorized_scopes=[eval_host],
            allow_loopback_for_tests=True,
            target_domain=eval_host,
            swagger_paths=sw_info["swagger_paths"],
        )
        shutil.rmtree(os.path.join(wap_after_dir, ".wapiti_sess_1"), ignore_errors=True)
        assert extract_stats["original_requests_extracted"] >= 6
        assert extract_stats["evil_attack_paths_excluded"] > 0
        assert extract_stats["forms_discovered_count"] >= 1, f"Expected POST HTML form discovered, got {extract_stats}"
        assert extract_stats["methods_breakdown"].get("POST", 0) >= 1, f"Expected POST in methods_breakdown, got {extract_stats}"
        print("EXTRACTED_ITEMS_URLS:", [(it["method"], it["url"], it["discovery_source"]) for it in extracted_inputs])
        print("WAPITI_AFTER_RAW_FINDINGS:", [(f.get("wapiti_module"), f.get("coverage_family"), f.get("url")) for f in wap_after_findings])

        # Verify Safe profile (--no-form-submission) on fixed image STILL blocks HTML POST forms
        safe_check_dir = os.path.join(wap_after_dir, "safe_check")
        os.makedirs(safe_check_dir, exist_ok=True)
        subprocess.run(
            [
                docker_cmd, "run", "--rm", "--network", eval_net,
                "-v", f"{safe_check_dir}:/data",
                "yemscan/wapiti:3.3.2",
                "-u", target_url, "--scope", "domain", "-m", "http_headers",
                "--no-form-submission", "--max-scan-time", "20",
                "--store-session", "/data/.wapiti_safe_1", "--flush-session",
                "-f", "json", "-o", "/data/safe_raw.json", "--no-bugreport", "-t", "6",
            ],
            check=True, capture_output=True, text=True, timeout=60,
        )
        safe_raw = json.load(open(os.path.join(safe_check_dir, "safe_raw.json"), encoding="utf-8"))
        assert int(safe_raw.get("infos", {}).get("blocked_crawler_request_count") or 0) >= 1
        assert int((safe_raw.get("infos", {}).get("blocked_method_counts") or {}).get("POST") or 0) >= 1
        shutil.rmtree(safe_check_dir, ignore_errors=True)

        # --- C. Real Docker Nuclei DAST BEFORE vs AFTER Wapiti Integration ---
        with open(os.path.join(nuc_sess_dir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"target_domain": eval_host}, sf)
        with open(os.path.join(nuc_sess_dir, "active_urls.json"), "w", encoding="utf-8") as af:
            af.write(json.dumps({"url": target_url, "status_code": 200}) + "\n")

        ctx_before = DastInputCollector.from_sequential_session(
            session_dir=nuc_sess_dir,
            authorized_scopes=[eval_host],
            allow_loopback_for_tests=True,
            target_domain=eval_host,
        )
        assert not ctx_before.has_query_params

        with open(os.path.join(nuc_sess_dir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as wif:
            json.dump({"schema_version": "1.0", "inputs": extracted_inputs}, wif)

        ctx_after = DastInputCollector.from_sequential_session(
            session_dir=nuc_sess_dir,
            authorized_scopes=[eval_host],
            allow_loopback_for_tests=True,
            target_domain=eval_host,
        )
        assert ctx_after.has_query_params
        assert len(ctx_after.records) >= 6

        # Run real Nuclei v3.11.1 `-dast` + `-tlog` against eval-target through isolated external egress controller
        handle = start_external_egress_controller(
            scan_job_id="eval_nuc_dast",
            authorized_scopes=[eval_host],
            egress_network=eg_net,
            uplink_network=eval_net,
            test_upstream_map={eval_host: app_ip},
        )
        db = SessionLocal()
        try:
            dast_rows = db.execute(
                text("""
                    SELECT template_id, relative_path, content_hash, severity
                    FROM nuclei_templates
                    WHERE repository_version_id = :vid
                      AND template_id IN ('reflected-xss', 'sqli-error-based', 'open-redirect')
                """),
                {"vid": LIVE_VERSION_ID},
            ).fetchall()
            assert len(dast_rows) == 3, f"Expected 3 DAST templates, got {dast_rows}"
            ver_row = db.execute(
                text("SELECT snapshot_hash, policy_version, upstream_commit FROM template_repository_versions WHERE id=:vid"),
                {"vid": LIVE_VERSION_ID},
            ).fetchone()
            db.add(Targets(domain_name=eval_host))
            db.commit()
            tgt_row = db.execute(text("SELECT id FROM targets WHERE domain_name=:d ORDER BY id DESC LIMIT 1"), {"d": eval_host}).fetchone()

            def _run_nuclei_dast_with_ctx(ctx_obj: DastInputContext, run_suffix: str):
                sid = f"eval_{run_suffix}_{uuid.uuid4().hex[:6]}"
                created_scan_ids.append(sid)
                db.add(ScanSessions(scan_id=sid, target_id=tgt_row[0], status="running", owner_id=1))
                db.commit()
                sdir_run = tempfile.mkdtemp(prefix=f"nuc_{run_suffix}_")
                with open(os.path.join(sdir_run, "status.json"), "w", encoding="utf-8") as srf:
                    json.dump({"scan_id": sid, "target_domain": eval_host, "owner_id": "1"}, srf)
                tgt_entries = [
                    {
                        "input": r.url,
                        "input_key": f"{r.method}|{r.url}|{len(r.body)}",
                        "method": r.method,
                        "url": r.url,
                        "source": r.source,
                        "jsonl_record": r.to_nuclei_jsonl_obj(),
                    }
                    for r in ctx_obj.records
                    if r.has_query_params or r.has_body or r.has_non_root_path
                ]
                planned = [
                    TemplateExecutionEntry(
                        template_id=row[0], relative_path=row[1], content_hash=row[2],
                        protocols=["http"], severity=row[3], tags=["dast"],
                        policy_version=ver_row[1], engine_validation_status="validated",
                        is_dast=True, requires_headless=False, requires_interactsh=False,
                        requires_authentication=False, requires_variables=[],
                    )
                    for row in dast_rows
                ]
                if not tgt_entries:
                    return [], 0, sdir_run
                t_ids = [e.template_id for e in planned]
                t_paths = {e.template_id: e.relative_path for e in planned}
                t_hashes = {e.template_id: e.content_hash for e in planned}
                group = PlannedExecutionGroup(
                    group_id=f"grp-dast-{run_suffix}",
                    protocols=["http"],
                    input_type="dast_jsonl_requests",
                    nuclei_input_mode="jsonl",
                    is_dast=True,
                    requires_headless=False,
                    requires_auth_context=False,
                    template_ids=t_ids,
                    template_hashes=t_hashes,
                    template_paths=t_paths,
                    target_inputs=tgt_entries,
                    template_count=len(t_ids),
                    target_count=len(tgt_entries),
                    planned_pairs_count=len(t_ids) * len(tgt_entries),
                    required_flags=[
                        "-pt", "http", "-dast", "-im", "jsonl", "-ni", "-dut", "-duc", "-nc", "-silent",
                        "-etags", "bruteforce,dos,fuzz,intrusive,local",
                    ],
                    revalidation_required=True,
                )
                contract = NucleiExecutionContract(
                    contract_id=f"exec-ind-{sid}",
                    scan_job_id=sid,
                    scan_mode=ScanMode.INDEPENDENT.value,
                    context=ExecutionContext(
                        scan_job_id=sid,
                        scan_mode=ScanMode.INDEPENDENT.value,
                        owner_id="1",
                        primary_target=eval_host,
                        authorized_scopes=[eval_host],
                        repository_version_id=LIVE_VERSION_ID,
                        session_dir=sdir_run,
                        authorization_mode="public",
                    ),
                    repository_version_id=LIVE_VERSION_ID,
                    upstream_templates_version="v10.5.1",
                    upstream_templates_commit=ver_row[2] or "",
                    repository_snapshot_hash=ver_row[0],
                    classification_policy_version=ver_row[1],
                    nuclei_engine_version=NUCLEI_ENGINE_VERSION,
                    nuclei_image_digest=NUCLEI_ENGINE_DIGEST,
                    nuclei_docker_image=NUCLEI_DOCKER_IMAGE,
                    authorized_target_scope={"primary_target": eval_host, "authorized_scopes": [eval_host]},
                    eligible_templates_total=len(planned),
                    planned_templates=planned,
                    blocked_templates=[],
                    planned_execution_groups=[group],
                    execution_requirements={"oast_available": False, "allow_intrusive": False, "headless_needed_by_plan": False},
                    snapshot_dir_hint=LIVE_SNAP_DIR,
                    compatible_targets_and_inputs={"dast_jsonl_requests": tgt_entries},
                    source_sequential_plan=None,
                )
                policy = ExecutionBatchPolicy(
                    rate_limit=50, concurrency=10, bulk_size=10, request_timeout_seconds=10,
                    batch_timeout_seconds=180, total_execution_timeout_seconds=240,
                    require_egress_isolation=True,
                    isolated_egress_network=eg_net,
                    egress_controller=handle.spec,
                    work_base_dir=sdir_run,
                )
                monkeypatch.setattr("core.nuclei_execution_engine._verify_execution_host", lambda h, c, **kw: (True, "test_synthetic_ext"))
                monkeypatch.setattr("core.nuclei_shared.os.path.isdir", lambda p: True)
                engine = NucleiExecutionEngine(
                    headless_service=type("HL", (), {"check_readiness": lambda *a, **kw: type("R", (), {"ready": True, "blocking_reasons": []})()})()
                )
                res = engine.execute(contract, policy=policy, db=db, verify_template_hashes=True, verify_live_headless=False)
                print(f"NUCLEI_DAST_{run_suffix}: status={res.status} errors={res.errors} findings={len(res.findings or [])} verified={res.template_accounting.verified_executed_templates_count}")
                return list(res.findings or []), int(res.template_accounting.verified_executed_templates_count), sdir_run

            nuc_bef_findings, nuc_bef_exec, d1 = _run_nuclei_dast_with_ctx(ctx_before, "bef")
            nuc_aft_findings, nuc_aft_exec, d2 = _run_nuclei_dast_with_ctx(ctx_after, "aft")
            shutil.rmtree(d1, ignore_errors=True)
            shutil.rmtree(d2, ignore_errors=True)
        finally:
            try:
                if created_scan_ids:
                    db.execute(text("DELETE FROM scan_sessions WHERE scan_id = ANY(:sids)"), {"sids": created_scan_ids})
                db.execute(text("DELETE FROM targets WHERE domain_name=:d"), {"d": eval_host})
                db.commit()
            except Exception:
                db.rollback()
            db.close()

        def _map_nuclei_findings_to_gt(items: List[Dict[str, Any]]) -> Tuple[Set[str], Set[str]]:
            gt_hits: Set[str] = set()
            fp_hits: Set[str] = set()
            for it in items:
                u = str(it.get("url") or it.get("matched_at") or "")
                tid = str(it.get("template_id") or it.get("id") or "")
                if "/health" in u or "/static-info" in u:
                    fp_hits.add(f"{tid}:{u}")
                    continue
                if tid == "sqli-error-based" and "/item" in u:
                    gt_hits.add("GT1_SQLi")
                elif tid == "reflected-xss" and "/search" in u:
                    gt_hits.add("GT3_ReflectedXSS")
                elif tid == "open-redirect" and "/goto" in u:
                    gt_hits.add("GT5_OpenRedirect")
                elif "/api/v1/lookup" in u and tid in ("reflected-xss", "sqli-error-based"):
                    gt_hits.add("GT6_OpenAPI_Unlinked")
            return gt_hits, fp_hits

        gt_wap = {"GT1_SQLi", "GT2_TimeSQLi", "GT3_ReflectedXSS", "GT4_StoredXSS", "GT5_OpenRedirect", "GT6_OpenAPI_Unlinked"}
        gt_nuc = {"GT1_SQLi", "GT3_ReflectedXSS", "GT5_OpenRedirect", "GT6_OpenAPI_Unlinked"}
        gt_all = gt_wap

        wap_b_hits, wap_b_fp = _map_wapiti_findings_to_gt(wap_before_findings)
        wap_a_hits, wap_a_fp = _map_wapiti_findings_to_gt(wap_after_findings)
        nuc_b_hits, nuc_b_fp = _map_nuclei_findings_to_gt(nuc_bef_findings)
        nuc_a_hits, nuc_a_fp = _map_nuclei_findings_to_gt(nuc_aft_findings)

        comb_b_hits = wap_b_hits | nuc_b_hits
        comb_a_hits = wap_a_hits | nuc_a_hits

        eval_summary = {
            "wapiti_before": _score(wap_b_hits, gt_wap, wap_b_fp),
            "wapiti_after": _score(wap_a_hits, gt_wap, wap_a_fp),
            "nuclei_dast_before": {**_score(nuc_b_hits, gt_nuc, nuc_b_fp), "verified_dast_executed": nuc_bef_exec},
            "nuclei_dast_after": {**_score(nuc_a_hits, gt_nuc, nuc_a_fp), "verified_dast_executed": nuc_aft_exec},
            "combined_before": _score(comb_b_hits, gt_all, wap_b_fp | nuc_b_fp),
            "combined_after": _score(comb_a_hits, gt_all, wap_a_fp | nuc_a_fp),
            "wapiti_extract_stats": extract_stats,
        }
        print("\n=== CONTROLLED_LAB_EVALUATION_SUMMARY ===")
        print(json.dumps(eval_summary, indent=2))

        # Core effectiveness assertions
        assert len(wap_a_hits) > len(wap_b_hits), f"Expected Wapiti After > Before: {eval_summary}"
        assert "GT2_TimeSQLi" in wap_a_hits and "GT2_TimeSQLi" not in wap_b_hits
        assert "GT4_StoredXSS" in wap_a_hits and "GT4_StoredXSS" not in wap_b_hits
        assert "GT6_OpenAPI_Unlinked" in wap_a_hits
        assert len(nuc_a_hits) > len(nuc_b_hits), f"Expected Nuclei DAST After > Before: {eval_summary}"
        assert nuc_aft_exec == 3 and nuc_bef_exec == 0
        assert len(comb_a_hits) > len(comb_b_hits)
        assert not wap_a_fp and not nuc_a_fp
    finally:
        if handle is not None:
            stop_external_egress_controller(handle)
        subprocess.run([docker_cmd, "rm", "-f", app_ctr], capture_output=True)
        subprocess.run([docker_cmd, "network", "rm", eval_net], capture_output=True)
        subprocess.run([docker_cmd, "network", "rm", eg_net], capture_output=True)
        shutil.rmtree(wap_before_dir, ignore_errors=True)
        shutil.rmtree(wap_after_dir, ignore_errors=True)
        shutil.rmtree(nuc_sess_dir, ignore_errors=True)


def test_08_sequential_pipeline_order_and_wapiti_failure_resilience():
    """Verify comprehensive Stage 3 executes Wapiti -> DAST Inventory -> Nuclei -> Unify, and Nuclei runs even if Wapiti fails."""
    from core.execution_engine import run_stage3_pipeline

    planner = SecurityScanPlanner()
    with tempfile.TemporaryDirectory() as tmp:
        comp_plan = planner.generate_joint_scan_plan(
            session_dir=tmp,
            origins=["https://app.example.com"],
            wapiti_profile="comprehensive",
            skip_legacy_nuclei_plan=True,
        )
        assert comp_plan["coordination_policy"]["execution_order"] == ["wapiti", "nuclei"]
        assert comp_plan["wapiti_plan"]["execution_policy"]["sequential_before"] == "nuclei"

        safe_plan = planner.generate_joint_scan_plan(
            session_dir=tmp,
            origins=["https://app.example.com"],
            wapiti_profile="safe",
        )
        assert safe_plan["coordination_policy"]["execution_order"] == ["nuclei", "wapiti"]

    # Scenario A: Normal Wapiti -> Nuclei order with separate raw results consolidated together
    with tempfile.TemporaryDirectory() as sdir:
        call_order: List[str] = []
        unified_inputs: Dict[str, Any] = {}

        def fake_wapiti(sess, sid, urls, profile="comprehensive"):
            call_order.append("wapiti")
            return True, [{"id": "WAP-1", "title": "SQLi", "severity": "CRITICAL", "url": "https://app.example.com/item?id=1"}]

        def fake_nuclei(sess, sid, scan_profile="comprehensive", use_comprehensive_planner=True):
            call_order.append("nuclei")
            return True, [{"id": "NUC-1", "title": "Reflected XSS", "severity": "MEDIUM", "url": "https://app.example.com/search?q=x"}]

        def fake_unify(sess, sid, nuc_f, wap_f):
            call_order.append("unify")
            unified_inputs["nuclei"] = nuc_f
            unified_inputs["wapiti"] = wap_f
            return nuc_f + wap_f

        class _DummyDB:
            def __enter__(self): return self
            def __exit__(self, *a): pass

        with patch("core.execution_engine.get_session_dir", return_value=sdir), \
             patch("core.execution_engine.get_status", return_value={"target_domain": "app.example.com"}), \
             patch("core.execution_engine.get_session_execution_context", return_value={"authorization_mode": "public"}), \
             patch("core.execution_engine.validate_target_decision"), \
             patch("core.execution_engine.update_status"), \
             patch("core.execution_engine.load_scoped_urls", return_value={"in_scope_urls": ["https://app.example.com"], "third_party_urls": [], "excluded_count": 0, "in_scope_count": 1, "third_party_count": 0}), \
             patch("core.execution_engine.prepare_nuclei_targets", return_value=["https://app.example.com"]), \
             patch("core.execution_engine.run_wapiti_dast", side_effect=fake_wapiti), \
             patch("core.execution_engine.run_nuclei", side_effect=fake_nuclei), \
             patch("core.execution_engine.unify_and_save_vulnerabilities", side_effect=fake_unify), \
             patch("core.execution_engine.SessionLocal", return_value=_DummyDB()), \
             patch("core.execution_engine.ingest_scan_from_directory"), \
             patch("core.execution_engine.complete_scan_session"):
            res = run_stage3_pipeline("seq_order_test_01")

        assert call_order == ["wapiti", "nuclei", "unify"]
        assert len(unified_inputs["wapiti"]) == 1 and len(unified_inputs["nuclei"]) == 1
        assert res["wapiti_findings_count"] == 1 and res["nuclei_findings_count"] == 1

    # Scenario B: Wapiti exception MUST NOT block Nuclei execution
    with tempfile.TemporaryDirectory() as sdir:
        call_order_fail: List[str] = []

        def broken_wapiti(*a, **kw):
            call_order_fail.append("wapiti_boom")
            raise RuntimeError("wapiti container crashed")

        def ok_nuclei(*a, **kw):
            call_order_fail.append("nuclei")
            return True, [{"id": "NUC-2", "title": "Info", "severity": "INFO", "url": "https://app.example.com"}]

        class _DummyDB2:
            def __enter__(self): return self
            def __exit__(self, *a): pass

        with patch("core.execution_engine.get_session_dir", return_value=sdir), \
             patch("core.execution_engine.get_status", return_value={"target_domain": "app.example.com"}), \
             patch("core.execution_engine.get_session_execution_context", return_value={"authorization_mode": "public"}), \
             patch("core.execution_engine.validate_target_decision"), \
             patch("core.execution_engine.update_status"), \
             patch("core.execution_engine.load_scoped_urls", return_value={"in_scope_urls": ["https://app.example.com"], "third_party_urls": [], "excluded_count": 0, "in_scope_count": 1, "third_party_count": 0}), \
             patch("core.execution_engine.prepare_nuclei_targets", return_value=["https://app.example.com"]), \
             patch("core.execution_engine.run_wapiti_dast", side_effect=broken_wapiti), \
             patch("core.execution_engine.run_nuclei", side_effect=ok_nuclei), \
             patch("core.execution_engine.unify_and_save_vulnerabilities", return_value=[]), \
             patch("core.execution_engine.SessionLocal", return_value=_DummyDB2()), \
             patch("core.execution_engine.ingest_scan_from_directory"), \
             patch("core.execution_engine.complete_scan_session"):
            res_fail = run_stage3_pipeline("seq_resilience_test_02")

        assert call_order_fail == ["wapiti_boom", "nuclei"]
        assert res_fail["nuclei_findings_count"] == 1
        assert res_fail["wapiti_findings_count"] == 0
        fallback_meta = json.load(open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8"))
        assert fallback_meta["status"] == "failed"
