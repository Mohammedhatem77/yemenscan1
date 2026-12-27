"""
YemScan — Stage 3 Automated Test Suite (Tasks 3.0 to 3.5):
  - Task 3.0: Live Stage Timeline tool statuses, real stage_output_counts, monotonic progress guard,
              and deferred atomic findings publication until after Nuclei + Normalizer.
  - Task 3.1: OpenAPI 2.0 / 3.x persistence & extraction into Unified DAST Input Inventory
              (GET/POST/PUT/PATCH/DELETE, query, path, header, JSON/form requestBody, $ref, scope guard).
  - Task 3.2: Conservative Mirror-Origin unification (deterministic 301/308 HTTP->HTTPS redirect +
              identical HTTPX fingerprint on same host; zero merging on mismatch or missing evidence;
              preservation of TLS/network endpoints and transparent metadata).
  - Task 3.3: Refined auth_vars_readiness operational safety rules (bounded <=10s time-delay SQLi
              allowed vs >10s/benchmark/unbounded blocked; destructive cmd/SQL/upload/gadget/priv-esc
              strictly blocked; safe SSTI math & passive/read-only probes allowed).
  - Task 3.4: Nuclei batch priority ordering (DAST first -> tech-matched -> critical->high->medium->low->info)
              with 100% eligible template preservation (no tech/severity narrowing).
  - Task 3.5: Adaptive lifecycle budget scaling (Wapiti container timeout, consumed_seconds added to ceiling
              post-discovery, 24h env override, adaptive nuclei_total_timeout), Nuclei per-batch resume
              checkpointing, and pre-batch host SSRF deduplication.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

from core import session as sess_mod
from core.auth_vars_readiness import (
    AuthVarsContext,
    analyze_template_auth_and_vars,
    evaluate_template_auth_and_vars,
)
from core.dast_readiness import DastInputCollector
from core.nuclei_execution_engine import (
    BatchExecutionEvidence,
    BatchExecutionStatus,
    ExecutionBatchPolicy,
    ExecutionBatchSpec,
    ExecutionContext,
    ExecutionRunStatus,
    MAX_SAFE_TOTAL_TIMEOUT_SECONDS,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    _compute_batch_resume_fingerprint,
    _verify_execution_host,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE, NUCLEI_ENGINE_DIGEST, NUCLEI_ENGINE_VERSION
from core.scan_lifecycle import compute_adaptive_lifecycle_budget
from core.security_scan_planner import (
    SecurityScanPlanner,
    classify_canonical_vs_redirect_targets,
    deduplicate_mirror_origins,
)
from core.stage3_vulnerabilities import (
    _build_comprehensive_batch_policy,
    clean_nuclei_session_artifacts,
)
from core.wapiti_session_extractor import extract_dast_inputs_from_openapi_spec


# ---------------------------------------------------------------------------
# Task 3.0 — Monotonic Progress Guard & Stage Output Counts
# ---------------------------------------------------------------------------

def test_30_monotonic_progress_guard_and_stage_output_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("example.com")

    sess_mod.update_status(
        scan_id,
        status="running",
        stage="phase1_discovery",
        tool="naabu",
        progress=20,
        tool_status={"naabu": "success"},
        stage_output_counts={"naabu": 5},
    )
    # Attempt to regress backwards to 10 inside same active running state -> clamped to 20
    sess_mod.update_status(
        scan_id,
        progress=10,
        tool="subfinder",
        tool_status={"subfinder": "empty"},
        stage_output_counts={"subfinder": 0},
    )
    st = sess_mod.get_status(scan_id)
    assert st["progress_percentage"] == 20
    assert st["tool_statuses"]["naabu"] == "success"
    assert st["tool_statuses"]["subfinder"] == "empty"
    assert st["stage_output_counts"]["naabu"] == 5
    assert st["stage_output_counts"]["subfinder"] == 0

    # Forward monotonic updates succeed
    sess_mod.update_status(
        scan_id,
        tool="wapiti",
        progress=62,
        tool_status={"wapiti": "success"},
        stage_output_counts={"wapiti": 14},
        stats_update={"wapiti_preliminary_findings_count": 14},
    )
    st2 = sess_mod.get_status(scan_id)
    assert st2["progress_percentage"] == 62
    assert st2["stage_output_counts"]["wapiti"] == 14
    assert st2["stats"]["wapiti_preliminary_findings_count"] == 14
    # Final vulnerabilities_count must remain 0 until Normalizer publishes atomically
    assert st2["stats"]["vulnerabilities_count"] == 0

    # force_transition allows explicit reset when required
    sess_mod.update_status(scan_id, progress=5, force_transition=True)
    assert sess_mod.get_status(scan_id)["progress_percentage"] == 5


def test_30_pipeline_updates_wapiti_and_kiterunner_immediately_before_nuclei(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("example.com")
    sdir = sess_mod.get_session_dir(scan_id)

    observed_during_nuclei: Dict[str, Any] = {}

    def fake_subfinder(dom, sd, sid):
        return True, ["api.example.com"]

    def fake_naabu(targets, sd, sid, **kw):
        return True, ["example.com:443"]

    def fake_httpx(sd, sid):
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("https://example.com\n")
        return True, ["https://example.com"], ["https://example.com"]

    def fake_kiterunner(urls, sd, sid):
        return True, [{"url": "https://example.com/api/v1/items", "method": "GET"}]

    def fake_wapiti(sd, sid, urls, **kw):
        return True, [{"finding_id": "wap-1", "name": "Missing HSTS", "url": "https://example.com"}]

    def fake_nuclei(sd, sid, **kw):
        # Snapshot status.json BEFORE Nuclei finishes!
        observed_during_nuclei.update(sess_mod.get_status(sid) or {})
        return True, [{"template_id": "nuc-1", "name": "Test Info", "matched_at": "https://example.com", "severity": "info"}]

    from core import pipeline as pipe_mod

    with patch.object(pipe_mod, "run_subfinder", fake_subfinder), \
         patch.object(pipe_mod, "run_naabu", fake_naabu), \
         patch.object(pipe_mod, "run_httpx", fake_httpx), \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", fake_kiterunner), \
         patch.object(pipe_mod, "run_wapiti_dast", fake_wapiti), \
         patch.object(pipe_mod, "run_nuclei", fake_nuclei), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://example.com"]), \
         patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://example.com"], "third_party_urls": [], "excluded_count": 0}), \
         patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[{"id": "u1"}, {"id": "u2"}]), \
         patch("core.origin_recon.run_origin_recon", return_value={"is_behind_waf": False}):
        out = pipe_mod.run_full_pipeline("example.com", scan_id)

    assert out["status"] == "completed"
    # Verify Kiterunner & Wapiti were ALREADY marked completed with real counts while Nuclei was executing!
    ts = observed_during_nuclei.get("tool_statuses") or {}
    sc = observed_during_nuclei.get("stage_output_counts") or {}
    assert ts.get("assessment") == "success"
    assert ts.get("subfinder") == "success"
    assert ts.get("naabu") == "success"
    assert ts.get("httpx") == "success"
    assert ts.get("scope") == "success"
    assert ts.get("kiterunner") == "success"
    assert ts.get("wapiti") == "success"
    assert ts.get("nuclei") == "running"
    assert sc.get("subfinder") == 1
    assert sc.get("naabu") == 1
    assert sc.get("httpx") == 1
    assert sc.get("kiterunner") == 1
    assert sc.get("wapiti") == 1
    assert observed_during_nuclei["stats"]["wapiti_preliminary_findings_count"] == 1
    # Deferred atomic publish: final vulnerabilities_count is STILL 0 while Nuclei runs
    assert observed_during_nuclei["stats"]["vulnerabilities_count"] == 0
    assert observed_during_nuclei["progress_percentage"] == 63

    # Final state: 100% and normalizer published 2 unified findings
    final_st = sess_mod.get_status(scan_id)
    assert final_st["progress_percentage"] == 100
    assert final_st["tool_statuses"]["normalizer"] == "completed"
    assert final_st["stage_output_counts"]["normalizer"] == 2


# ---------------------------------------------------------------------------
# Task 3.1 — OpenAPI 2.0 / 3.x Spec Persistence & DAST Extraction
# ---------------------------------------------------------------------------

def test_31_extract_dast_inputs_openapi_3x_and_20():
    oa3_spec = {
        "openapi": "3.0.3",
        "servers": [
            {"url": "https://app.example.com/api/v1"},
            {"url": "https://evil-external.org/api"},
        ],
        "components": {
            "schemas": {
                "Item": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "example": "widget"},
                        "qty": {"type": "integer"},
                        "active": {"type": "boolean"},
                        "api_token": {"type": "string", "example": "SECRET_VAL"},
                    },
                }
            }
        },
        "paths": {
            "/items/{item_id}": {
                "parameters": [
                    {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {
                    "parameters": [
                        {"name": "filter", "in": "query", "schema": {"type": "string", "example": "open"}},
                        {"name": "X-Tenant", "in": "header", "schema": {"type": "string", "default": "acme"}},
                        {"name": "Authorization", "in": "header", "schema": {"type": "string", "example": "Bearer SECRET"}},
                    ]
                },
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Item"}
                            }
                        }
                    }
                },
                "patch": {
                    "requestBody": {
                        "content": {
                            "application/x-www-form-urlencoded": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"status": {"type": "string", "example": "draft"}},
                                }
                            }
                        }
                    }
                },
                "delete": {},
            }
        },
    }
    recs, stats = extract_dast_inputs_from_openapi_spec(
        oa3_spec,
        origin="https://app.example.com",
        authorized_scopes=["example.com", "*.example.com"],
        allow_mutating_methods=True,
    )
    assert stats["out_of_scope_servers_skipped"] == 1
    methods = {r["method"] for r in recs}
    assert methods == {"GET", "PUT", "PATCH", "DELETE"}
    get_rec = next(r for r in recs if r["method"] == "GET")
    assert get_rec["url"] == "https://app.example.com/api/v1/items/1?filter=open"
    assert get_rec["headers"].get("X-Tenant") == "acme"
    assert "Authorization" not in get_rec["headers"]
    assert get_rec["has_query_params"] is True

    put_rec = next(r for r in recs if r["method"] == "PUT")
    body_obj = json.loads(put_rec["body"])
    assert body_obj["name"] == "widget"
    assert body_obj["qty"] == 1
    assert body_obj["active"] is True
    assert body_obj["api_token"] == "REDACTED_SENSITIVE_VALUE"
    assert "evil-external.org" not in json.dumps(recs)

    # OpenAPI 2.0 (Swagger)
    oa2_spec = {
        "swagger": "2.0",
        "basePath": "/v2",
        "paths": {
            "/search": {
                "post": {
                    "parameters": [
                        {"name": "q", "in": "query", "type": "string", "default": "flight"},
                        {"name": "payload", "in": "body", "schema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
                    ]
                }
            }
        },
    }
    recs2, stats2 = extract_dast_inputs_from_openapi_spec(
        oa2_spec,
        origin="https://app.example.com",
        authorized_scopes=["example.com"],
    )
    assert len(recs2) == 1
    assert recs2[0]["url"] == "https://app.example.com/v2/search?q=flight"
    assert json.loads(recs2[0]["body"]) == {"limit": 1}
    assert stats2["json_body_records"] == 1


def test_31_dast_collector_ingests_saved_openapi_spec_from_session(tmp_path):
    sdir = tmp_path / "sess_oa"
    spec_dir = sdir / "discovered_openapi_specs"
    spec_dir.mkdir(parents=True)

    (sdir / "active_urls.json").write_text(
        json.dumps({"url": "https://app.example.com", "scheme": "https", "host": "app.example.com", "port": 443, "status_code": 200, "scope_tag": "in_scope_full"}) + "\n",
        encoding="utf-8",
    )
    spec_path = spec_dir / "wapiti_swagger_1.json"
    spec_path.write_text(json.dumps({
        "openapi": "3.0.1",
        "paths": {
            "/api/products": {
                "get": {
                    "parameters": [{"name": "search", "in": "query", "schema": {"type": "string", "example": "apple"}}]
                },
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "properties": {"title": {"type": "string", "example": "ok"}}}
                            }
                        }
                    }
                },
                "delete": {},
            }
        },
    }), encoding="utf-8")
    (sdir / "wapiti_metadata.json").write_text(json.dumps({
        "swagger_specs_used": [{
            "origin": "https://app.example.com",
            "spec_file": "discovered_openapi_specs/wapiti_swagger_1.json",
        }]
    }), encoding="utf-8")

    # Safe mode excludes DELETE but ingests GET with query params + POST with JSON body
    ctx_safe = DastInputCollector.from_sequential_session(
        session_dir=str(sdir),
        authorized_scopes=["example.com", "*.example.com"],
        allow_mutating_methods=False,
    )
    assert ctx_safe.has_query_params is True
    assert ctx_safe.has_body is True
    assert ctx_safe.recommended_input_mode == "jsonl"
    assert any("search=apple" in r.url for r in ctx_safe.records)
    assert any(r.method == "POST" and r.has_body for r in ctx_safe.records)
    assert any(rej["method"] == "DELETE" for rej in ctx_safe.rejected_mutating_methods)


# ---------------------------------------------------------------------------
# Task 3.2 — Conservative Mirror-Origin Unification
# ---------------------------------------------------------------------------

def test_32_mirror_origins_skyway_positive_and_negative_cases():
    skyway_records = [
        {
            "url": "https://skyway-trave.onrender.com",
            "scheme": "https", "host": "skyway-trave.onrender.com", "port": 443,
            "status_code": 200, "title": "SkyWay Travel — Book Flights & Hotels Worldwide",
            "webserver": "cloudflare", "tech": ["Cloudflare", "HTTP/3", "PHP:8.1.2"], "content_length": 8277,
        },
        {
            "url": "http://skyway-trave.onrender.com",
            "scheme": "http", "host": "skyway-trave.onrender.com", "port": 80,
            "status_code": 200, "title": "SkyWay Travel — Book Flights & Hotels Worldwide",
            "webserver": "cloudflare", "tech": ["Cloudflare", "HTTP/3", "PHP:8.1.2"], "content_length": 8277,
            "final_url": "https://skyway-trave.onrender.com/", "chain_status_codes": [301, 200],
        },
        {
            "url": "https://skyway-trave.onrender.com:8443",
            "scheme": "https", "host": "skyway-trave.onrender.com", "port": 8443,
            "status_code": 403, "title": "Blocked",
            "webserver": "cloudflare", "tech": ["Cloudflare", "HTTP/3"], "content_length": 221308,
        },
        {
            "url": "http://skyway-trave.onrender.com:8080",
            "scheme": "http", "host": "skyway-trave.onrender.com", "port": 8080,
            "status_code": 403, "title": "Blocked",
            "webserver": "cloudflare", "tech": ["Cloudflare", "HTTP/3"], "content_length": 221308,
        },
    ]
    origins = [r["url"] for r in skyway_records]
    res = deduplicate_mirror_origins(origins, skyway_records)
    # :443 and :8443 remain SEPARATE; http:80 unified into https:443; http:8080 unified into https:8443
    assert set(res["canonical_origins"]) == {
        "https://skyway-trave.onrender.com",
        "https://skyway-trave.onrender.com:8443",
    }
    assert res["mirror_to_canonical"]["http://skyway-trave.onrender.com"] == "https://skyway-trave.onrender.com"
    assert res["mirror_to_canonical"]["http://skyway-trave.onrender.com:8080"] == "https://skyway-trave.onrender.com:8443"
    assert res["http_redirect_transport_check_origins"] == ["http://skyway-trave.onrender.com"]
    assert len(res["deduplicated_mirror_origins"]) == 2

    # Layer 1 classifier recognizes chain_status_codes=[301, 200] properly
    cls = classify_canonical_vs_redirect_targets(origins, skyway_records)
    assert "http://skyway-trave.onrender.com" in cls["redundant_redirect_origins"]

    # Negative case 1: different content_length / tech / status -> MUST NOT merge
    diff_records = [
        {"url": "https://a.example.com", "scheme": "https", "host": "a.example.com", "port": 443, "status_code": 200, "title": "App", "webserver": "nginx", "tech": ["React"], "content_length": 5000},
        {"url": "https://a.example.com:8443", "scheme": "https", "host": "a.example.com", "port": 8443, "status_code": 200, "title": "App", "webserver": "nginx", "tech": ["React"], "content_length": 5001},
        {"url": "https://b.example.com", "scheme": "https", "host": "b.example.com", "port": 443, "status_code": 200, "title": "App", "webserver": "nginx", "tech": ["React"], "content_length": 5000},
        {"url": "https://a.example.com:9000", "scheme": "https", "host": "a.example.com", "port": 9000},  # Missing fingerprint evidence
    ]
    res_neg = deduplicate_mirror_origins([r["url"] for r in diff_records], diff_records)
    assert len(res_neg["canonical_origins"]) == 4
    assert res_neg["deduplicated_mirror_origins"] == []


# ---------------------------------------------------------------------------
# Task 3.3 — Refined auth_vars_readiness Safety Policy
# ---------------------------------------------------------------------------

def test_33_time_delay_and_unresolved_active_safety_boundaries():
    ctx = AuthVarsContext.for_sequential_scan("https://example.com", ["example.com"])

    # Safe bounded time-delay probes (<= 10s) -> ALLOWED
    for safe_sql in ("' OR sleep(5)--", "' OR pg_sleep(6)--", "'; WAITFOR DELAY '0:0:6'--"):
        req = analyze_template_auth_and_vars(
            doc={"id": "safe-td", "http": [{"method": "GET", "path": [f"{{{{BaseURL}}}}/?q={safe_sql}"]}]},
            template_id="safe-td",
            relative_path="http/vulnerabilities/safe-td.yaml",
            protocols=["http"],
            tags=["sqli"],
        )
        ok, rs, _ = evaluate_template_auth_and_vars(req, ctx, target="https://example.com", authorized_scopes=["example.com"])
        assert ok is True, (safe_sql, rs)

    # Unsafe time-delay probes (>10s, benchmark CPU DoS, dynamic delay) -> BLOCKED
    for bad_sql in ("' OR sleep(16)--", "' OR pg_sleep(15)--", "'; WAITFOR DELAY '0:0:15'--", "BENCHMARK(1000000,MD5(1))", "sleep({{delay}})"):
        req = analyze_template_auth_and_vars(
            doc={"id": "bad-td", "http": [{"method": "GET", "path": [f"{{{{BaseURL}}}}/?q={bad_sql}"]}]},
            template_id="bad-td",
            relative_path="http/vulnerabilities/bad-td.yaml",
            protocols=["http"],
            tags=["sqli"],
        )
        ok, rs, _ = evaluate_template_auth_and_vars(req, ctx, target="https://example.com", authorized_scopes=["example.com"])
        assert ok is False and "operational_policy_time_delay_payload" in rs, (bad_sql, rs)

    # Safe SSTI math probe -> ALLOWED
    ssti_req = analyze_template_auth_and_vars(
        doc={"id": "safe-ssti", "http": [{"raw": ["POST /render HTTP/1.1\nHost: {{Hostname}}\n\nqueryString={{7*7}}\n"]}]},
        template_id="safe-ssti",
        relative_path="http/cves/safe-ssti.yaml",
        protocols=["http"],
        tags=["cve", "rce", "ssti"],
    )
    ok_ssti, rs_ssti, _ = evaluate_template_auth_and_vars(ssti_req, ctx, target="https://example.com", authorized_scopes=["example.com"])
    assert ok_ssti is True, rs_ssti

    # Destructive payloads MUST remain STRICTLY BLOCKED
    destructive = [
        ("rce-cmd", ["rce"], "POST /x HTTP/1.1\nHost: {{Hostname}}\n\nquery=--open-files-in-pager=cat%20/etc/passwd\n", "operational_policy_active_command_execution"),
        ("rce-echo", ["rce"], "POST /x HTTP/1.1\nHost: {{Hostname}}\n\nant=echo md5('x')\n", "operational_policy_active_command_execution"),
        ("priv-esc", ["priv-esc"], 'POST /x HTTP/1.1\nHost: {{Hostname}}\n\n{"rank_math_capabilities":["admin"]}\n', "operational_policy_file_or_state_mutation"),
        ("deser-php", ["deserialization"], 'POST /x HTTP/1.1\nHost: {{Hostname}}\n\ndata=O:8:"stdClass":0:{}\n', "operational_policy_active_deserialization"),
        ("cmd-var", ["rce"], "POST /x HTTP/1.1\nHost: {{Hostname}}\n\ncmd={{cmd}}\n", "operational_policy_unresolved_active_safety"),
        ("sql-drop", ["sqli"], "POST /x HTTP/1.1\nHost: {{Hostname}}\n\nq='; DROP TABLE users;--\n", "operational_policy_mutating_sql_payload"),
    ]
    for tid, tgs, raw_req, exp_reason in destructive:
        req = analyze_template_auth_and_vars(
            doc={"id": tid, "http": [{"raw": [raw_req]}]},
            template_id=tid,
            relative_path=f"http/cves/{tid}.yaml",
            protocols=["http"],
            tags=tgs,
        )
        ok, rs, _ = evaluate_template_auth_and_vars(req, ctx, target="https://example.com", authorized_scopes=["example.com"])
        assert ok is False and any(r.startswith(exp_reason) for r in rs), (tid, rs)


# ---------------------------------------------------------------------------
# Task 3.4 — Nuclei Priority Ordering (Zero Templates Dropped)
# ---------------------------------------------------------------------------

def test_34_batch_priority_ordering_preserves_all_templates(tmp_path):
    from tests.test_sequential_execution_planner import (
        _StubHeadlessExecutor,
        _build_isolated_lab_catalog,
        _create_lab_session_dir,
    )
    from core.headless_readiness import HeadlessReadinessService
    from core.sequential_execution_planner import SequentialExecutionPlanner
    from models.template_catalog import NucleiTemplate

    db, eng, ver_id, snap = _build_isolated_lab_catalog(str(tmp_path), status="active")
    sdir = _create_lab_session_dir(
        str(tmp_path),
        target_domain="example.com",
        ports=["example.com:443"],
        httpx_records=[{
            "url": "https://example.com",
            "scheme": "https",
            "host": "example.com",
            "port": 443,
            "status_code": 200,
            "tech": ["PHP:8.1.2"],
            "scope_tag": "in_scope_full",
        }],
    )
    try:
        # Ensure we have low/info/high/critical/php-matched HTTP templates
        import hashlib, uuid
        specs = [
            ("http-info-generic", "info", ["http", "misc"]),
            ("http-critical-generic", "critical", ["http", "cve"]),
            ("http-high-php", "high", ["http", "php", "cve"]),
            ("http-low-php", "low", ["http", "php"]),
        ]
        for tid, sev, tgs in specs:
            rel = f"http/test/{tid}.yaml"
            fp = os.path.join(snap, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            content = f"id: {tid}\ninfo:\n  name: {tid}\n  severity: {sev}\n  tags: {','.join(tgs)}\nhttp:\n  - method: GET\n    path:\n      - '{{{{BaseURL}}}}/'\n"
            Path(fp).write_text(content, encoding="utf-8")
            db.add(NucleiTemplate(
                id=uuid.uuid4(),
                repository_version_id=ver_id,
                template_id=tid,
                name=tid,
                description="",
                severity=sev,
                tags=tgs,
                protocols=["http"],
                cve_ids=[],
                cwe_ids=[],
                relative_path=rel,
                content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={},
                policy_details={
                    "policy_version": "v1.2.0",
                    "headless_requirement": False,
                    "oast_requirement": False,
                    "authentication_requirements": False,
                    "required_variables": [],
                    "engine_validation": {"status": "validated", "reason": None},
                },
            ))
        db.commit()

        hl_svc = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
        planner = SequentialExecutionPlanner(db=db, headless_readiness_service=hl_svc)
        plan = planner.build_execution_plan(
            session_dir=sdir,
            repository_version_id=ver_id,
            scan_job_id="scan-prio-test",
            target="example.com",
            require_active_version=True,
            verify_snapshot=False,
            verify_server_headless=False,
            owner_id="1",
        )
        assert plan.coverage_statistics["batch_priority_order"] == "dast_first_then_tech_matched_then_severity"
        assert plan.coverage_statistics["httpx_tech_narrowing_applied"] is False
        assert plan.coverage_statistics["severity_exclusion_applied"] is False

        http_grp = next(g for g in plan.planned_execution_groups if g.protocols == ["http"] and not g.is_dast)
        # All 4 templates present, tech-matched (php) first sorted by severity, then non-tech sorted by severity
        order = [t for t in http_grp.template_ids if t in {s[0] for s in specs}]
        assert order == ["http-high-php", "http-low-php", "http-critical-generic", "http-info-generic"]
    finally:
        db.close()
        eng.dispose()


# ---------------------------------------------------------------------------
# Task 3.5 — Adaptive Budget, Per-Batch Resume & Host SSRF Deduplication
# ---------------------------------------------------------------------------

def test_35_adaptive_budget_adds_consumed_and_scales_nuclei(tmp_path, monkeypatch):
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    assert cfg["nuclei_total_timeout"] >= 21600

    sdir = tmp_path / "sess_budget"
    sdir.mkdir()
    (sdir / "active_urls.txt").write_text("https://a.example.com\nhttps://b.example.com\n", encoding="utf-8")
    (sdir / "api_endpoints.json").write_text(json.dumps([{"url": f"https://a.example.com/api/{i}"} for i in range(8)]), encoding="utf-8")

    # Slice 2 after Wapiti consumed 7800s -> ceiling MUST expand to preserve Nuclei budget
    b_slice2 = compute_adaptive_lifecycle_budget(
        cfg,
        session_dir=str(sdir),
        completed_stages=["subfinder", "naabu", "httpx", "wapiti"],
        continuations_used=1,
        consumed_seconds=7800,
    )
    assert b_slice2["total_adaptive_ceiling"] > 14400
    assert b_slice2["remaining_global_budget"] >= cfg["nuclei_total_timeout"]
    assert b_slice2["can_continue"] is True

    # Env override to 24h (86400s) works seamlessly
    monkeypatch.setenv("YEMENSCAN_SCAN_ABSOLUTE_MAX_SECONDS", "86400")
    b_24h = compute_adaptive_lifecycle_budget(
        cfg,
        session_dir=str(sdir),
        completed_stages=["subfinder", "naabu", "httpx", "wapiti"],
        continuations_used=1,
        consumed_seconds=36000,
    )
    assert b_24h["total_adaptive_ceiling"] <= 86400
    assert b_24h["remaining_global_budget"] > 10000

    # Batch policy scales total_execution_timeout_seconds up to MAX_SAFE_TOTAL_TIMEOUT_SECONDS
    pol = _build_comprehensive_batch_policy(cfg, str(sdir), is_lab=False, eff_network_mode=None, planned_pairs_hint=53000)
    assert 21600 <= pol.total_execution_timeout_seconds <= MAX_SAFE_TOTAL_TIMEOUT_SECONDS


def test_35_per_batch_checkpoint_resume_and_clean_guard(tmp_path):
    from tests.test_nuclei_execution_engine import _build_active_sequential_setup
    from tests.test_sequential_execution_planner import _StubHeadlessExecutor
    from core.headless_readiness import HeadlessReadinessService
    from core.nuclei_execution_engine import (
        ContainerRunResult,
        NucleiExecutionEngine,
        SharedCancellationCoordinator,
    )

    db, eng, ver_id, snap_dir, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(str(tmp_path))
    try:
        contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
        pol = ExecutionBatchPolicy(
            max_templates_per_batch=1,
            batch_timeout_seconds=60,
            total_execution_timeout_seconds=300,
            require_egress_isolation=False,
        )
        total_planned_tids = len(contract.planned_templates)
        assert total_planned_tids >= 2

        executed_batch_ids_run1: List[str] = []
        executed_batch_ids_run2: List[str] = []

        def _write_clean_batch_artifacts(req):
            out_dir = req.output_dir
            tfile = os.path.join(req.input_dir, "tpls.txt")
            tlines = [ln.strip() for ln in open(tfile, encoding="utf-8") if ln.strip()]
            trace_lines = []
            find_lines = []
            for idx, tl in enumerate(tlines):
                target_u = "https://app.example.com"
                trace_lines.append(json.dumps({"template": tl, "type": req.required_protocols[0] if req.required_protocols else "http", "input": target_u, "matched": True}))
                find_lines.append(json.dumps({
                    "template-id": os.path.splitext(os.path.basename(tl))[0],
                    "matched-at": f"{target_u}/p{idx}",
                    "info": {"name": f"Finding {os.path.basename(tl)}", "severity": "info"},
                }))
            Path(os.path.join(out_dir, "trace.log")).write_text("\n".join(trace_lines) + "\n", encoding="utf-8")
            Path(os.path.join(out_dir, "findings.jsonl")).write_text("\n".join(find_lines) + "\n", encoding="utf-8")
            Path(os.path.join(out_dir, "err.log")).write_text("", encoding="utf-8")
            return ContainerRunResult(
                returncode=0,
                stdout="",
                stderr=json.dumps({"templates": str(len(tlines)), "requests": "1", "matched": str(len(find_lines))}) + "\n",
                timed_out=False,
                cancelled=False,
                duration_seconds=0.1,
            )

        class _InterruptAfter1Backend:
            def execute_batch(self, req, coordinator):
                executed_batch_ids_run1.append(req.batch_id)
                res = _write_clean_batch_artifacts(req)
                if len(executed_batch_ids_run1) == 1:
                    return res
                return ContainerRunResult(returncode=137, stdout="", stderr="", timed_out=False, cancelled=True, error_message="soft_timeout_sim", duration_seconds=0.1)

        engine1 = NucleiExecutionEngine(
            backend=_InterruptAfter1Backend(),
            headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            cancellation=SharedCancellationCoordinator(enable_redis=False),
        )
        res1 = engine1.execute(
            contract,
            policy=pol,
            db=db,
            verify_template_hashes=False,
            verify_live_headless=False,
            resume_checkpoints=False,
        )
        assert res1.status == ExecutionRunStatus.CANCELLED
        assert len(executed_batch_ids_run1) == 2
        cp_dir = os.path.join(sdir, "nuclei_batch_checkpoints")
        assert os.path.isdir(cp_dir)
        assert os.path.isfile(os.path.join(cp_dir, "index.json"))
        # clean_nuclei_session_artifacts(preserve_batch_checkpoints=True) keeps checkpoints!
        clean_nuclei_session_artifacts(sdir, preserve_batch_checkpoints=True)
        assert os.path.isdir(cp_dir)

        class _CompleteRemainingBackend:
            def execute_batch(self, req, coordinator):
                executed_batch_ids_run2.append(req.batch_id)
                return _write_clean_batch_artifacts(req)

        engine2 = NucleiExecutionEngine(
            backend=_CompleteRemainingBackend(),
            headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            cancellation=SharedCancellationCoordinator(enable_redis=False),
        )
        res2 = engine2.execute(
            contract,
            policy=pol,
            db=db,
            verify_template_hashes=False,
            verify_live_headless=False,
            resume_checkpoints=True,
        )
        # Batch 1 MUST be skipped (resumed from checkpoint), only remaining batches executed!
        assert executed_batch_ids_run1[0] not in executed_batch_ids_run2
        assert len(executed_batch_ids_run2) == len(res2.batch_results) - 1
        assert res2.status == ExecutionRunStatus.COMPLETED
        assert res2.template_accounting.execution_evidence_complete is True
        assert res2.template_accounting.verified_executed_templates_count == total_planned_tids
        assert len(res2.findings) >= 1

        # Tampered checkpoint snapshot hash MUST be rejected and all batches re-executed
        for fn in os.listdir(cp_dir):
            if fn.startswith("batch_") and fn.endswith(".json"):
                fp = os.path.join(cp_dir, fn)
                d = json.loads(Path(fp).read_text(encoding="utf-8"))
                d["repository_snapshot_hash"] = "tampered_hash"
                Path(fp).write_text(json.dumps(d), encoding="utf-8")
        executed_batch_ids_run3: List[str] = []

        class _AllRunBackend:
            def execute_batch(self, req, coordinator):
                executed_batch_ids_run3.append(req.batch_id)
                return _write_clean_batch_artifacts(req)

        engine3 = NucleiExecutionEngine(
            backend=_AllRunBackend(),
            headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            cancellation=SharedCancellationCoordinator(enable_redis=False),
        )
        res3 = engine3.execute(contract, policy=pol, db=db, verify_template_hashes=False, verify_live_headless=False, resume_checkpoints=True)
        assert len(executed_batch_ids_run3) == len(res3.batch_results)
        assert res3.status == ExecutionRunStatus.COMPLETED
    finally:
        db.close()
        eng.dispose()


def test_35_verify_trusted_ownership_deduplicates_host_ssrf_checks(tmp_path):
    from tests.test_nuclei_execution_engine import _build_active_sequential_setup
    from tests.test_sequential_execution_planner import _StubHeadlessExecutor
    from core.headless_readiness import HeadlessReadinessService
    from core.nuclei_execution_engine import ExecutionSecurityValidator

    db, eng, ver_id, snap_dir, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(str(tmp_path))
    try:
        contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
        # Repeat same host 50 times across target_inputs in group 0, clear other groups
        grp = contract.planned_execution_groups[0]
        grp.target_inputs = [
            {"input": f"https://app.example.com/p{i}", "input_key": f"k{i}", "url": f"https://app.example.com/p{i}"}
            for i in range(50)
        ]
        contract.planned_execution_groups = [grp]
        validator = ExecutionSecurityValidator(headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)))
        calls: List[str] = []

        def spy_verify(host, ctx_arg, cached_exec_ctx=None):
            calls.append(host)
            return True, ""

        with patch("core.nuclei_execution_engine._verify_execution_host", side_effect=spy_verify):
            validator._verify_trusted_ownership_and_scopes(contract, db)
        assert calls == ["app.example.com"]
    finally:
        db.close()
        eng.dispose()


def test_35_resume_preserves_batch_checkpoints_kiterunner_and_logs_skip(tmp_path):
    from tests.test_nuclei_execution_engine import _build_active_sequential_setup
    from tests.test_sequential_execution_planner import _StubHeadlessExecutor
    from core.headless_readiness import HeadlessReadinessService
    from core.nuclei_execution_engine import (
        ContainerRunResult,
        NucleiExecutionEngine,
        SharedCancellationCoordinator,
    )
    from core.pipeline import _try_resume_kiterunner_stage
    from core.stage3_vulnerabilities import prepare_nuclei_targets

    # 1) prepare_nuclei_targets preserves checkpoints on resume=True and wipes on resume=False
    sess = tmp_path / "sess_prep"
    sess.mkdir()
    (sess / "active_urls.txt").write_text("https://app.example.com\n", encoding="utf-8")
    cp_dir = sess / "nuclei_batch_checkpoints"
    cp_dir.mkdir()
    (cp_dir / "index.json").write_text(json.dumps({"completed_batches": 8, "total_batches": 33}), encoding="utf-8")
    (cp_dir / "batch_abc.json").write_text("{}", encoding="utf-8")

    prepare_nuclei_targets(str(sess), preserve_batch_checkpoints=True)
    assert (cp_dir / "index.json").is_file()
    assert (cp_dir / "batch_abc.json").is_file()

    prepare_nuclei_targets(str(sess), preserve_batch_checkpoints=False)
    assert not cp_dir.exists()

    # 2) _try_resume_kiterunner_stage rejects partial by default, preserves honest partial in Phase 3
    kr_dir = tmp_path / "sess_kr"
    kr_dir.mkdir()
    kr_meta = kr_dir / "kiterunner_metadata.json"
    kr_eps = kr_dir / "api_endpoints.json"
    orig_eps = [{"url": "https://app.example.com/api/v1/users", "method": "GET"}]
    kr_meta.write_text(json.dumps({"execution_status": "partial", "partial_execution": True, "timed_out": True}), encoding="utf-8")
    kr_eps.write_text(json.dumps(orig_eps), encoding="utf-8")
    orig_raw = kr_eps.read_text(encoding="utf-8")

    with patch("core.pipeline.update_status") as mock_upd:
        r_done, _, _, _ = _try_resume_kiterunner_stage(str(kr_dir), "scan-kr-1", str(kr_meta), str(kr_eps))
        assert r_done is False
        mock_upd.assert_not_called()

        r_done2, r_ok2, r_eps2, r_st2 = _try_resume_kiterunner_stage(
            str(kr_dir),
            "scan-kr-1",
            str(kr_meta),
            str(kr_eps),
            allow_partial_when_phase3_started=True,
        )
        assert r_done2 is True
        assert r_ok2 is True
        assert r_eps2 == orig_eps
        assert r_st2 == "partial"
        assert kr_eps.read_text(encoding="utf-8") == orig_raw
        assert mock_upd.call_args.kwargs["tool_status"] == {"kiterunner": "partial"}
        assert mock_upd.call_args.kwargs["stage_output_counts"] == {"kiterunner": 1}

    # 3) Resuming NucleiExecutionEngine emits explicit skip + continuation handoff logs
    db, eng, ver_id, snap_dir, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(str(tmp_path / "eng_logs"))
    try:
        contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
        pol = ExecutionBatchPolicy(
            max_templates_per_batch=1,
            batch_timeout_seconds=60,
            total_execution_timeout_seconds=300,
            require_egress_isolation=False,
        )
        run1_batches: List[str] = []
        run2_batches: List[str] = []

        def _emit_ok(req):
            tfile = os.path.join(req.input_dir, "tpls.txt")
            tlines = [ln.strip() for ln in open(tfile, encoding="utf-8") if ln.strip()]
            trace_lines = [
                json.dumps({"template": tl, "type": req.required_protocols[0] if req.required_protocols else "http", "input": "https://app.example.com", "matched": False})
                for tl in tlines
            ]
            Path(os.path.join(req.output_dir, "trace.log")).write_text("\n".join(trace_lines) + "\n", encoding="utf-8")
            Path(os.path.join(req.output_dir, "findings.jsonl")).write_text("", encoding="utf-8")
            Path(os.path.join(req.output_dir, "err.log")).write_text("", encoding="utf-8")
            return ContainerRunResult(
                returncode=0,
                stdout="",
                stderr=json.dumps({"templates": str(len(tlines)), "requests": "1", "matched": "0"}) + "\n",
                timed_out=False,
                cancelled=False,
                duration_seconds=0.1,
            )

        class _StopAfter1:
            def execute_batch(self, req, coordinator):
                run1_batches.append(req.batch_id)
                if len(run1_batches) == 1:
                    return _emit_ok(req)
                return ContainerRunResult(returncode=137, stdout="", stderr="", cancelled=True, error_message="sim_stop", duration_seconds=0.1)

        class _FinishRest:
            def execute_batch(self, req, coordinator):
                run2_batches.append(req.batch_id)
                return _emit_ok(req)

        NucleiExecutionEngine(
            backend=_StopAfter1(),
            headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            cancellation=SharedCancellationCoordinator(enable_redis=False),
        ).execute(contract, policy=pol, db=db, verify_template_hashes=False, verify_live_headless=False, resume_checkpoints=False)

        logged_msgs: List[str] = []
        with patch("core.nuclei_execution_engine.update_status", side_effect=lambda *a, **kw: logged_msgs.append(str(kw.get("log_message") or ""))):
            res2 = NucleiExecutionEngine(
                backend=_FinishRest(),
                headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
                cancellation=SharedCancellationCoordinator(enable_redis=False),
            ).execute(contract, policy=pol, db=db, verify_template_hashes=False, verify_live_headless=False, resume_checkpoints=True)

        assert res2.status == ExecutionRunStatus.COMPLETED
        assert run1_batches[0] not in run2_batches
        assert len(run2_batches) == len(res2.batch_results) - 1
        assert any("[Resume] تم تخطي دفعة Nuclei 1/" in m for m in logged_msgs)
        assert any("[Resume] تم استرجاع 1 دفعة مكتملة من نقاط الحفظ؛ استكمال التنفيذ مباشرةً من الدفعة 2/" in m for m in logged_msgs)
    finally:
        db.close()
        eng.dispose()


def test_35_db_disconnect_retry_and_headless_probe_timeout(tmp_path):
    from types import SimpleNamespace
    from sqlalchemy.exc import OperationalError
    from tests.test_nuclei_execution_engine import _build_active_sequential_setup
    from tests.test_sequential_execution_planner import _StubHeadlessExecutor
    from core.headless_readiness import HeadlessEnvironmentConfig, HeadlessReadinessService
    from core.nuclei_execution_engine import ExecutionAuthorizationError, ExecutionSecurityValidator

    # 1) Headless defaults raised to prevent premature timeout under Docker load
    hcfg = HeadlessEnvironmentConfig()
    assert hcfg.startup_timeout_seconds >= 30
    assert hcfg.probe_timeout_seconds >= 150

    # 2) Transient OperationalError triggers rollback + single retry and succeeds
    db, eng, ver_id, snap_dir, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(str(tmp_path / "db_retry"))
    try:
        contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
        ctx_req = ExecutionContext(
            **{**ctx.__dict__, "require_db_scan_session": True},
        )
        contract_req = NucleiExecutionContract.from_sequential_plan(plan, ctx_req)
        validator = ExecutionSecurityValidator(headless_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)))

        real_execute = db.execute
        real_rollback = db.rollback
        state = {"calls": 0, "rollbacks": 0, "fail_always": False}

        class _ScalarResult:
            def scalar_one_or_none(self):
                return SimpleNamespace(owner_id=ctx.owner_id, status="running")

        def _flaky_execute(*args, **kwargs):
            state["calls"] += 1
            if state["fail_always"] or state["calls"] == 1:
                raise OperationalError("SELECT 1", {}, Exception("server closed the connection unexpectedly"))
            return _ScalarResult()

        def _spy_rollback():
            state["rollbacks"] += 1
            return real_rollback()

        with patch.object(db, "execute", side_effect=_flaky_execute), \
             patch.object(db, "rollback", side_effect=_spy_rollback):
            validator._verify_trusted_ownership_and_scopes(contract_req, db)
        assert state["calls"] == 2
        assert state["rollbacks"] == 1

        # 3) Persistent disconnect still fails closed with ExecutionAuthorizationError
        state["calls"] = 0
        state["rollbacks"] = 0
        state["fail_always"] = True
        with patch.object(db, "execute", side_effect=_flaky_execute), \
             patch.object(db, "rollback", side_effect=_spy_rollback):
            with pytest.raises(ExecutionAuthorizationError):
                validator._verify_trusted_ownership_and_scopes(contract_req, db)
        assert state["calls"] == 2
        assert state["rollbacks"] == 1
    finally:
        db.close()
        eng.dispose()


def test_36_headless_batch_partition_cap_preserves_coverage_and_small_batches():
    from types import SimpleNamespace
    from core.nuclei_execution_engine import BatchPlanner, ExecutionBatchPolicy

    pol = ExecutionBatchPolicy()
    assert pol.max_headless_templates_per_batch == 25
    assert pol.max_headless_pairs_per_batch == 350

    def _mk_group(gid, n_tpls, n_tgts, headless):
        tids = [f"t-{i:03d}" for i in range(n_tpls)]
        return SimpleNamespace(
            group_id=gid,
            protocols=["http", "headless"] if headless else ["http"],
            input_type="http",
            nuclei_input_mode="list",
            is_dast=True,
            requires_headless=headless,
            requires_auth_context=False,
            template_ids=tids,
            template_paths={t: f"http/{t}.yaml" for t in tids},
            template_hashes={t: f"h_{t}" for t in tids},
            target_inputs=[{"input": f"https://app.example.com/p{j}", "input_key": f"k{j}", "url": f"https://app.example.com/p{j}"} for j in range(n_tgts)],
            required_flags=["-headless"] if headless else [],
        )

    # 1) Large headless group (187 x 63 = 11,781 pairs) splits into <=350-pair batches with zero loss
    g_big_hl = _mk_group("grp-hl-big", 187, 63, True)
    b_big_hl = BatchPlanner.plan_batches([g_big_hl], pol)
    assert len(b_big_hl) > 1
    assert all(b.planned_pairs_count <= 350 for b in b_big_hl)
    assert all(b.template_count <= 25 for b in b_big_hl)
    seen_pairs = {(p[0], p[1]) for b in b_big_hl for p in b.iter_pairs()}
    assert len(seen_pairs) == 187 * 63

    # 2) Small headless groups (2 x 63 and 1 x 132) remain identical to preserve existing checkpoints
    b_small_2x63 = BatchPlanner.plan_batches([_mk_group("grp-hl-2x63", 2, 63, True)], pol)
    assert len(b_small_2x63) == 1
    assert b_small_2x63[0].template_count == 2 and b_small_2x63[0].target_count == 63

    b_small_1x132 = BatchPlanner.plan_batches([_mk_group("grp-hl-1x132", 1, 132, True)], pol)
    assert [b.target_count for b in b_small_1x132] == [100, 32]

    # 3) Non-headless group stays unaffected (up to max_pairs_per_batch=5000)
    b_non_hl = BatchPlanner.plan_batches([_mk_group("grp-http", 187, 63, False)], pol)
    assert all(b.template_count == 187 for b in b_non_hl)
    assert max(b.planned_pairs_count for b in b_non_hl) > 350


def test_36_lease_ttl_and_batch_checkpoint_findings_on_error_or_interrupted(tmp_path):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from core.pipeline import _collect_verified_findings_for_terminal_publish
    from core.scan_lifecycle import (
        DEFAULT_LEASE_TTL,
        ExecutionManifestStore,
        LeaseHeartbeatManager,
        ScanExecutionLease,
        reconcile_stranded_scan_status,
    )
    from core.stage3_vulnerabilities import load_verified_nuclei_batch_checkpoint_findings

    assert DEFAULT_LEASE_TTL >= 300.0
    fake_lease = type("FL", (), {"ttl_seconds": DEFAULT_LEASE_TTL})()
    hb = LeaseHeartbeatManager(lease=fake_lease)
    assert hb.renew_interval <= 30.0

    # Prepare session with 1 valid completed checkpoint and 2 invalid ones
    scan_id = "scan_cp_pub_test"
    sdir = tmp_path / scan_id
    sdir.mkdir()
    cp_dir = sdir / "nuclei_batch_checkpoints"
    cp_dir.mkdir()

    valid_fp = "a" * 32
    valid_finding = {
        "id": "sqli-error-based",
        "template_id": "sqli-error-based",
        "title": "SQL Injection",
        "name": "SQL Injection",
        "severity": "critical",
        "url": "https://app.example.com/item?id=1",
        "matched_at": "https://app.example.com/item?id=1",
        "matcher_name": "mysql-err",
        "tool": "nuclei",
        "source": "nuclei",
    }
    (cp_dir / f"batch_{valid_fp[:24]}.json").write_text(json.dumps({
        "schema_version": "1.0",
        "batch_fingerprint": valid_fp,
        "batch_id": "grp-001--b001",
        "evidence": {"status": "completed", "evidence_complete": True},
        "findings": [valid_finding],
    }), encoding="utf-8")

    # Incomplete evidence MUST be rejected
    inc_fp = "b" * 32
    (cp_dir / f"batch_{inc_fp[:24]}.json").write_text(json.dumps({
        "schema_version": "1.0",
        "batch_fingerprint": inc_fp,
        "evidence": {"status": "completed", "evidence_complete": False},
        "findings": [{**valid_finding, "id": "bad-incomplete", "template_id": "bad-incomplete"}],
    }), encoding="utf-8")

    # Filename/fingerprint mismatch MUST be rejected
    (cp_dir / f"batch_{'c' * 24}.json").write_text(json.dumps({
        "schema_version": "1.0",
        "batch_fingerprint": "d" * 32,
        "evidence": {"status": "completed", "evidence_complete": True},
        "findings": [{**valid_finding, "id": "bad-mismatch", "template_id": "bad-mismatch"}],
    }), encoding="utf-8")

    loaded = load_verified_nuclei_batch_checkpoint_findings(str(sdir))
    assert [f["template_id"] for f in loaded] == ["sqli-error-based"]

    vn, vw, prov = _collect_verified_findings_for_terminal_publish(
        session_dir=str(sdir),
        scan_id=scan_id,
        att_id="att_1",
        tool_statuses={"nuclei": "failed", "wapiti": "skipped"},
    )
    assert len(vn) == 1
    assert vn[0]["template_id"] == "sqli-error-based"
    assert prov["nuclei_source"] == "batch_checkpoints_verified_disk"
    assert prov["nuclei_batch_checkpoints_merged"] == 1

    # reconcile_stranded_scan_status publishes verified partial findings while keeping status="interrupted"
    (sdir / "status.json").write_text(json.dumps({
        "scan_id": scan_id,
        "target_domain": "app.example.com",
        "status": "running",
        "progress_percentage": 77,
        "active_fencing_token": 1,
        "tool_statuses": {"nuclei": "running", "wapiti": "skipped"},
        "stats": {},
        "logs": [],
    }), encoding="utf-8")
    manifest = ExecutionManifestStore.load(str(sdir), scan_id=scan_id)
    manifest["current_fencing_token"] = 1
    manifest["active_attempt_id"] = "att_1"
    manifest["attempts"] = {"att_1": {"attempt_id": "att_1", "fencing_token": 1, "status": "ownership_lost"}}
    ExecutionManifestStore.save(str(sdir), manifest)

    ingest_calls = []

    def _fake_ingest(db, sid, **kw):
        ingest_calls.append({"sid": sid, **kw})
        return {"ok": True}

    @contextmanager
    def _fake_db_factory():
        yield SimpleNamespace(query=lambda *a: SimpleNamespace(filter=lambda *b: SimpleNamespace(first=lambda: None)))

    with patch.object(ScanExecutionLease, "is_actively_locked", return_value=False), \
         patch("core.session.get_session_dir", return_value=str(sdir)):
        rec = reconcile_stranded_scan_status(
            str(sdir),
            scan_id,
            expected_attempt_id="att_1",
            expected_fencing_token=1,
            primary_cause="ownership_lost",
            primary_reason="redis_lease_expired_or_deleted",
            db_session_factory=_fake_db_factory,
            ingest_fn=_fake_ingest,
        )

    assert rec["reconciled"] is True, rec
    assert rec["status"] == "interrupted"
    assert rec["published_partial_findings_count"] == 1
    assert len(ingest_calls) == 1
    assert ingest_calls[0]["override_final_status"] == "interrupted"
    st_after = json.loads((sdir / "status.json").read_text(encoding="utf-8"))
    assert st_after["status"] == "interrupted"
    assert st_after["stats"]["vulnerabilities_count"] == 1
    assert st_after["stats"]["nuclei_preliminary_findings_count"] == 1
    assert st_after["stage_output_counts"]["nuclei"] == 1
