"""
YemScan — Task 03 Focused Wapiti Optimization Tests.

Strictly isolated: synthetic Wapiti JSON/SQLite fixtures, ephemeral scan dirs,
and mocked container execution. Never scans external targets.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from unittest.mock import patch

import pytest
from celery.exceptions import SoftTimeLimitExceeded

from core import authorized_http_helper as helper_mod
from core import stage3_vulnerabilities as s3_mod
from core import wapiti_session_extractor as wap_ext


def _make_wapiti_sqlite(sess_dir: str) -> None:
    os.makedirs(sess_dir, exist_ok=True)
    db_path = os.path.join(sess_dir, "session.db")
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE responses (response_id INTEGER PRIMARY KEY, url TEXT, status_code INTEGER);
            CREATE TABLE paths (
                path_id INTEGER PRIMARY KEY, path TEXT, method TEXT, enctype TEXT,
                depth INTEGER, referer TEXT, evil INTEGER, response_id INTEGER
            );
            CREATE TABLE params (
                param_id INTEGER PRIMARY KEY, path_id INTEGER, position INTEGER,
                type TEXT, name TEXT, value1 TEXT, meta TEXT
            );
            CREATE TABLE payloads (
                evil_path_id INTEGER, module TEXT, category TEXT, level INTEGER,
                parameter TEXT, info TEXT, type TEXT, wstg TEXT, response_id INTEGER
            );
            INSERT INTO responses VALUES (1, 'http://juice-shop:3000/api/users?id=1', 200);
            INSERT INTO responses VALUES (2, 'http://juice-shop:3000/rest/user/login', 401);
            INSERT INTO responses VALUES (3, 'http://juice-shop:3000/main.js', 200);
            INSERT INTO responses VALUES (4, 'http://juice-shop:3000/b2b/v2/orders', 201);
            INSERT INTO responses VALUES (6, 'http://juice-shop:3000/api/export.js?format=json', 200);
            INSERT INTO responses VALUES (7, 'http://juice-shop:3000/api/report.js', 200);
            INSERT INTO responses VALUES (8, 'http://juice-shop:3000/static/app.css', 200);
            INSERT INTO paths VALUES (1, 'http://juice-shop:3000/api/users', 'GET', '', 1, '', 0, 1);
            INSERT INTO paths VALUES (2, 'http://juice-shop:3000/rest/user/login', 'POST', 'application/json', 1, '', 0, 2);
            INSERT INTO paths VALUES (3, 'http://juice-shop:3000/main.js', 'GET', '', 1, '', 0, 3);
            INSERT INTO paths VALUES (4, 'http://juice-shop:3000/b2b/v2/orders', 'POST', 'application/json', 1, '', 0, 4);
            INSERT INTO paths VALUES (5, 'http://juice-shop:3000/api/users?id=%27%20OR%201=1', 'GET', '', 2, '', 1, 1);
            INSERT INTO paths VALUES (6, 'http://juice-shop:3000/api/export.js?format=json', 'GET', '', 1, '', 0, 6);
            INSERT INTO paths VALUES (7, 'http://juice-shop:3000/api/report.js', 'POST', 'application/json', 1, '', 0, 7);
            INSERT INTO paths VALUES (8, 'http://juice-shop:3000/static/app.css', 'GET', '', 1, '', 0, 8);
            INSERT INTO params VALUES (1, 1, 0, 'GET', 'id', '1', '');
            INSERT INTO params VALUES (2, 2, 0, 'POST', '__RAW__', '{"email":"a@b.c","password":"pw"}', '');
            INSERT INTO params VALUES (3, 4, 0, 'POST', '__RAW__', '{"orderLinesData":[]}', '');
            INSERT INTO params VALUES (6, 6, 0, 'GET', 'format', 'json', '');
            INSERT INTO params VALUES (7, 7, 0, 'POST', '__RAW__', '{"format":"pdf"}', '');
            INSERT INTO payloads VALUES (5, 'sql', 'SQL Injection', 4, 'id', 'err', 'vulnerability', '[]', 1);
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_t03_01_openapi_helper_no_raw_stdout_leak_on_unparseable_output():
    fetcher = helper_mod.AuthorizedHttpFetcher(
        origin="http://juice-shop:3000",
        authorized_scopes=["juice-shop"],
        exec_ctx={
            "authorization_mode": "local_lab",
            "network_mode": "yemenscan_lab_net",
            "authorized_hosts": ["juice-shop"],
            "authorized_ports": [3000],
        },
    )
    leaky_partial = (
        '{"url": "http://juice-shop:3000/main.js", "ok": true, "status_code": 200, '
        '"headers": {"set-cookie": "session=SECRET_COOKIE_VALUE"'
    )
    with patch("core.runner.is_docker_available", return_value=True), \
         patch("core.runner.run_docker_tool", return_value=(False, leaky_partial)) as mock_run, \
         patch("core.target_validator.verify_lab_network_isolation", return_value=(True, "ok", None)):
        def _side(*a, **kw):
            if isinstance(kw.get("exec_meta"), dict):
                kw["exec_meta"]["timed_out"] = True
            return False, leaky_partial
        mock_run.side_effect = _side
        res = fetcher._execute_isolated_lab_batch(["http://juice-shop:3000/main.js"])
    out = res["http://juice-shop:3000/main.js"]
    assert out.ok is False
    assert "SECRET_COOKIE_VALUE" not in str(out.error_reason)
    assert "set-cookie" not in str(out.error_reason).lower()
    assert out.error_category != "unknown_cause"


def test_t03_02_wapiti_inputs_exclude_static_assets_and_tag_kinds():
    with tempfile.TemporaryDirectory() as sdir:
        sess = os.path.join(sdir, ".wapiti_sess_1")
        _make_wapiti_sqlite(sess)
        with patch("core.wapiti_session_extractor.is_safe_host_or_ip", return_value=(True, None)):
            items, stats = wap_ext.extract_original_wapiti_inputs(
                sess_sub_dir=sess,
                target_origin="http://juice-shop:3000",
                authorized_scopes=["juice-shop"],
                target_domain="juice-shop",
                swagger_paths={"/b2b/v2/orders"},
                verify_lab_network=False,
                exec_ctx={"authorization_mode": "public"},
            )
        urls = [it["url"] for it in items]
        assert "http://juice-shop:3000/main.js" not in urls
        assert "http://juice-shop:3000/static/app.css" not in urls
        assert stats.get("static_assets_skipped", 0) == 2
        kinds = {it["method"] + " " + it["path"]: it.get("input_kind") for it in items}
        assert kinds.get("GET /api/users") == "query_url"
        assert kinds.get("POST /rest/user/login") == "json_body"
        assert kinds.get("POST /b2b/v2/orders") == "swagger_operation"
        assert kinds.get("GET /api/export.js") == "query_url"
        assert kinds.get("POST /api/report.js") == "json_body"
        assert stats["evil_attack_paths_excluded"] == 1


def test_t03_03_parse_wapiti_anomalies_unverified_and_redacted():
    with tempfile.TemporaryDirectory() as sdir:
        raw_path = os.path.join(sdir, "wapiti_raw_1.json")
        raw = {
            "vulnerabilities": {},
            "anomalies": {
                "Internal Server Error": [{
                    "method": "GET",
                    "path": "/rest/user/login",
                    "parameter": "QUERY_STRING",
                    "level": 3,
                    "module": "sql",
                    "info": "The server responded with a 500 HTTP error code while attempting to inject a payload",
                    "http_request": "GET /rest/user/login?id=1%27 HTTP/1.1\r\nHost: juice-shop:3000\r\nCookie: session=REAL_LOOKING_SECRET\r\n\r\n",
                    "curl_command": "curl -H 'Cookie: session=REAL_LOOKING_SECRET' 'http://juice-shop:3000/rest/user/login?id=1%27'",
                }]
            },
            "additionals": {},
            "classifications": {},
            "infos": {},
        }
        with open(raw_path, "w", encoding="utf-8") as rf:
            json.dump(raw, rf)
        findings, counts = s3_mod.parse_wapiti_json_output(raw_path, "http://juice-shop:3000")
        assert counts.get("anomalies_parsed") == 1
        assert len(findings) == 1
        f = findings[0]
        assert f["is_wapiti_anomaly"] is True
        assert f["severity"] == "INFORMATIONAL"
        assert f["verification_status"] == "unverified_http500_anomaly"
        blob = json.dumps(f)
        assert "REAL_LOOKING_SECRET" not in blob


def _write_fake_wapiti_raw(raw_path: str, origin: str, marker: str) -> None:
    os.makedirs(os.path.dirname(raw_path), exist_ok=True)
    with open(raw_path, "w", encoding="utf-8") as rf:
        json.dump({
            "vulnerabilities": {
                "Clickjacking Protection": [{
                    "method": "GET",
                    "path": "/",
                    "parameter": "",
                    "level": 1,
                    "module": "http_headers",
                    "info": f"Missing X-Frame-Options ({marker})",
                    "http_request": f"GET / HTTP/1.1\r\nHost: {origin}\r\n\r\n",
                    "detail": {"response": {"status_code": 200, "headers": {"content-type": "text/html"}, "body": "<html></html>"}},
                }]
            },
            "anomalies": {},
            "additionals": {},
            "classifications": {},
            "infos": {"crawled_pages_nbr": 3},
        }, rf)


def test_t03_04_wapiti_origin_checkpoint_resume_and_partial_preservation():
    with tempfile.TemporaryDirectory() as sdir:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": "wap-test-1", "target_domain": "juice-shop"}, sf)
        origins = ["http://juice-shop:3000", "http://api.juice-shop:3000"]
        calls = []

        executed_first = []

        def _fake_docker_ok(**kw):
            idx = len(executed_first) + 1
            orig = kw["args"][1]
            executed_first.append(orig)
            calls.append(orig)
            _write_fake_wapiti_raw(os.path.join(sdir, f"wapiti_raw_{idx}.json"), orig, f"run{idx}")
            return True, "ok"

        with patch.object(s3_mod, "verify_wapiti_image_identity", return_value=True), \
             patch.object(s3_mod, "update_status"), \
             patch.object(s3_mod, "report_lifecycle_progress"), \
             patch.object(s3_mod, "run_docker_tool", side_effect=_fake_docker_ok), \
             patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None):
            # Interrupt second origin with SoftTimeLimitExceeded
            def _fail_second(**kw):
                if not calls:
                    return _fake_docker_ok(**kw)
                orig = kw["args"][1]
                calls.append(orig)
                raise SoftTimeLimitExceeded("slice end")

            with patch.object(s3_mod, "run_docker_tool", side_effect=_fail_second):
                with pytest.raises(SoftTimeLimitExceeded):
                    s3_mod.run_wapiti_dast(sdir, "wap-test-1", origins, profile="comprehensive")

            with open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8") as mf:
                meta1 = json.load(mf)
            assert meta1.get("completed_origins_count") == 1
            assert meta1.get("status") in ("partial", "timed_out")
            assert os.path.isdir(os.path.join(sdir, "wapiti_origins"))

            # Resume: origin 1 must be restored from per-origin checkpoint; only origin 2 runs
            calls.clear()
            ok, findings = s3_mod.run_wapiti_dast(sdir, "wap-test-1", origins, profile="comprehensive", resume=True)
            assert ok is True
            expected_second = [o for o in origins if o != executed_first[0]]
            assert calls == expected_second, f"Completed origin was re-run: {calls}"
            assert len(findings) == 2
            with open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8") as mf:
                meta2 = json.load(mf)
            assert meta2["status"] == "completed"
            assert meta2["completed_origins_count"] == 2
            assert meta2["resumed_origins_count"] == 1


def test_t03_05_pipeline_collects_completed_origin_on_cancel_and_native_resume():
    from core import pipeline as pipeline_mod
    from core.runner import ScanCancelledException

    with tempfile.TemporaryDirectory() as sdir:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": "wap-test-2", "target_domain": "juice-shop"}, sf)
        origins = ["http://a.example.com", "http://b.example.com"]
        seen_args = []

        with patch.object(s3_mod, "verify_wapiti_image_identity", return_value=True), \
             patch.object(s3_mod, "update_status"), \
             patch.object(s3_mod, "report_lifecycle_progress"), \
             patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None):
            def _cancel_on_second(**kw):
                seen_args.append(list(kw["args"]))
                orig = kw["args"][1]
                if orig == "http://a.example.com":
                    _write_fake_wapiti_raw(os.path.join(sdir, "wapiti_raw_1.json"), orig, "first")
                    return True, "ok"
                raise ScanCancelledException("user_requested")

            with patch.object(s3_mod, "run_docker_tool", side_effect=_cancel_on_second):
                with pytest.raises(ScanCancelledException):
                    s3_mod.run_wapiti_dast(sdir, "wap-test-2", origins, profile="comprehensive")

            # Simulate interrupted origin keeping its SQLite session for native --resume-crawl
            os.makedirs(os.path.join(sdir, ".wapiti_sess_2"), exist_ok=True)
            with open(os.path.join(sdir, ".wapiti_sess_2.meta.json"), "r", encoding="utf-8") as smf:
                smeta = json.load(smf)
            assert smeta["origin"] == "http://b.example.com"

            nuc_f, wap_f, prov = pipeline_mod._collect_verified_findings_for_terminal_publish(
                sdir, "wap-test-2", None, {"wapiti": "cancelled"}
            )
            assert len(wap_f) == 1, f"Completed origin findings lost on cancel: {prov}"
            assert prov["wapiti_source"] == "metadata_verified_disk"

            def _ok_resume(**kw):
                seen_args.append(list(kw["args"]))
                orig = kw["args"][1]
                _write_fake_wapiti_raw(os.path.join(sdir, "wapiti_raw_2.json"), orig, "resumed")
                return True, "ok"

            with patch.object(s3_mod, "run_docker_tool", side_effect=_ok_resume):
                ok, findings = s3_mod.run_wapiti_dast(sdir, "wap-test-2", origins, profile="comprehensive", resume=True)
            assert ok is True and len(findings) == 2
            assert "--resume-crawl" in seen_args[-1]
            assert "--flush-session" not in seen_args[-1]


def test_t03_06_unify_wapiti_anomaly_not_counted_or_enriched_as_vulnerability():
    from core.vuln_normalizer import compute_operational_finding_stats

    with tempfile.TemporaryDirectory() as sdir:
        raw_path = os.path.join(sdir, "wapiti_raw_1.json")
        raw = {
            "vulnerabilities": {
                "Clickjacking Protection": [{
                    "method": "GET",
                    "path": "/rest/user/login",
                    "parameter": "",
                    "level": 1,
                    "module": "http_headers",
                    "info": "Missing X-Frame-Options",
                    "http_request": "GET /rest/user/login HTTP/1.1\r\nHost: juice-shop:3000\r\n\r\n",
                }]
            },
            "anomalies": {
                "Internal Server Error": [{
                    "method": "POST",
                    "path": "/rest/user/login",
                    "parameter": "email",
                    "level": 3,
                    "module": "sql",
                    "info": "The server responded with a 500 HTTP error code while attempting to inject a payload",
                    "http_request": "POST /rest/user/login HTTP/1.1\r\nHost: juice-shop:3000\r\n\r\nemail=x",
                }]
            },
            "additionals": {},
            "classifications": {},
            "infos": {},
        }
        with open(raw_path, "w", encoding="utf-8") as rf:
            json.dump(raw, rf)
        parsed, counts = s3_mod.parse_wapiti_json_output(raw_path, "http://juice-shop:3000")
        assert counts["anomalies_parsed"] == 1
        assert len(parsed) == 2
        assert all(f.get("finding_category") == "informational" for f in parsed if f.get("is_wapiti_anomaly"))

        unified = s3_mod.unify_and_save_vulnerabilities(
            sdir, "wap-anom-test", [], parsed,
            write_canonical=False, update_session_status=False, allow_network_probes=False,
        )
        anoms = [u for u in unified if u.get("is_wapiti_anomaly")]
        vulns = [u for u in unified if not u.get("is_wapiti_anomaly")]
        assert len(anoms) == 1 and len(vulns) == 1
        a = anoms[0]
        assert a["severity"] == "INFORMATIONAL"
        assert a["finding_category"] == "informational"
        assert a["cwe_id"] is None and a["cwe_ids"] == []
        assert a["owasp_category"] is None and a["owasp_2025_categories"] == []
        assert a["verification_status"] == "unverified_http500_anomaly"

        stats = compute_operational_finding_stats(unified)
        assert stats["vulnerability_count"] == 1
        assert stats["informational_count"] == 1


def test_t03_07_wapiti_headless_readiness_gating_and_safe_profile_guard():
    with tempfile.TemporaryDirectory() as sdir:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": "wap-hl-1", "target_domain": "juice-shop"}, sf)
        seen_args = []

        def _fake_run(**kw):
            seen_args.append(list(kw["args"]))
            _write_fake_wapiti_raw(os.path.join(sdir, "wapiti_raw_1.json"), kw["args"][1], "hl")
            return True, "ok"

        with patch.object(s3_mod, "verify_wapiti_image_identity", return_value=True), \
             patch.object(s3_mod, "update_status"), \
             patch.object(s3_mod, "report_lifecycle_progress"), \
             patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None):
            # 1. Ready -> --headless hidden enabled in comprehensive profile
            with patch.object(s3_mod, "verify_wapiti_headless_readiness", return_value={"ready": True, "browser": "firefox"}), \
                 patch.object(s3_mod, "run_docker_tool", side_effect=_fake_run):
                s3_mod.run_wapiti_dast(sdir, "wap-hl-1", ["http://juice-shop:3000"], profile="comprehensive")
            assert "--headless" in seen_args[-1] and "both" in seen_args[-1]
            with open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8") as mf:
                assert json.load(mf)["headless_crawl_enabled"] is True

            # 2. Probe failure -> honest fallback without claiming headless success
            seen_args.clear()
            with patch.object(s3_mod, "verify_wapiti_headless_readiness", return_value={"ready": False, "reason": "firefox_launch_failed_rc_1"}), \
                 patch.object(s3_mod, "run_docker_tool", side_effect=_fake_run):
                s3_mod.run_wapiti_dast(sdir, "wap-hl-1", ["http://juice-shop:3000"], profile="comprehensive")
            assert "--headless" not in seen_args[-1]
            with open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8") as mf:
                meta = json.load(mf)
            assert meta["headless_crawl_enabled"] is False
            assert meta["headless_crawl_readiness"]["reason"] == "firefox_launch_failed_rc_1"

            # 3. Safe read-only profile never enables headless (button clicks bypass no-form-submission)
            seen_args.clear()
            with patch.object(s3_mod, "verify_wapiti_headless_readiness") as mock_probe, \
                 patch.object(s3_mod, "run_docker_tool", side_effect=_fake_run):
                s3_mod.run_wapiti_dast(sdir, "wap-hl-1", ["http://juice-shop:3000"], profile="safe")
            mock_probe.assert_not_called()
            assert "--headless" not in seen_args[-1]
            assert "--no-form-submission" in seen_args[-1]

        # 4. Public authorized comprehensive profile enables headless once readiness probe passes
        with tempfile.TemporaryDirectory() as pub_dir:
            with open(os.path.join(pub_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({"scan_id": "wap-hl-pub", "target_domain": "example.com"}, sf)
            seen_args.clear()
            with patch.object(s3_mod, "verify_wapiti_image_identity", return_value=True), \
                 patch.object(s3_mod, "verify_wapiti_headless_readiness", return_value={"ready": True, "browser": "firefox"}), \
                 patch.object(s3_mod, "update_status"), \
                 patch.object(s3_mod, "report_lifecycle_progress"), \
                 patch("core.wapiti_session_extractor.discover_in_scope_openapi_spec_for_origin", return_value=None), \
                 patch.object(s3_mod, "run_docker_tool", side_effect=_fake_run):
                s3_mod.run_wapiti_dast(pub_dir, "wap-hl-pub", ["http://example.com"], profile="comprehensive")
            assert "--headless" in seen_args[-1] and "both" in seen_args[-1]
