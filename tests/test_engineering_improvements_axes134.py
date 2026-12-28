"""
Focused verification tests for YemenScan Engineering Improvements:
  - Axis 1: Nuclei HTTP batch size default 450 & env clamping (MAX_SAFE_TEMPLATES_PER_BATCH=1000 preserved)
  - Axis 3: SPA/JS bundle analyzer, synthetic OpenAPI merge, DastInputCollector ingestion & patch syntax
  - Axis 4.3: -pt tcp mapping & explicit external_egress exclusion for raw-socket network/javascript
"""

import json
import os
import py_compile
import pytest

from core.dast_readiness import DastInputCollector
from core.nuclei_execution_engine import (
    BatchPlanner,
    ExecutionBatchPolicy,
    ExecutionBatchSpec,
    ExecutionContext,
    MAX_SAFE_TEMPLATES_PER_BATCH,
    RuntimeEnvironmentManager,
)
from core.security_scan_planner import SecurityScanPlanner
from core.sequential_execution_planner import (
    PlannedExecutionGroup,
    SequentialAssetInventory,
    SequentialExecutionPlanner,
)
from core.stage3_vulnerabilities import (
    DEFAULT_COMPREHENSIVE_HTTP_BATCH_SIZE,
    _build_comprehensive_batch_policy,
)
from core.wapiti_session_extractor import (
    build_synthetic_openapi_spec,
    discover_spa_inputs_from_js_bundles,
)


# ---------------------------------------------------------------------------
# Axis 1: Batch size = 450 (env-configurable, clamped to [50, 1000])
# ---------------------------------------------------------------------------

def test_axis1_default_batch_size_and_cap(tmp_path, monkeypatch):
    monkeypatch.delenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", raising=False)
    assert MAX_SAFE_TEMPLATES_PER_BATCH == 1000
    assert DEFAULT_COMPREHENSIVE_HTTP_BATCH_SIZE == 450

    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    pol = _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None)
    assert pol.max_templates_per_batch == 450

    # Clamping checks
    monkeypatch.setenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", "10")
    assert _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None).max_templates_per_batch == 50

    monkeypatch.setenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", "5000")
    assert _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None).max_templates_per_batch == 1000

    monkeypatch.setenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", "not-a-number")
    assert _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None).max_templates_per_batch == 450

    monkeypatch.setenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", "300")
    assert _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None).max_templates_per_batch == 300


def test_axis1_batch_planner_splits_1000_templates_into_450_chunks(tmp_path, monkeypatch):
    monkeypatch.delenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE", raising=False)
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    pol = _build_comprehensive_batch_policy(cfg, str(tmp_path), is_lab=False, eff_network_mode=None)

    tids = [f"tpl-{i:04d}" for i in range(1000)]
    grp = PlannedExecutionGroup(
        group_id="grp-http-1000",
        protocols=["http"],
        input_type="web_origin_list",
        nuclei_input_mode="list",
        is_dast=False,
        requires_headless=False,
        requires_auth_context=False,
        template_ids=tids,
        template_hashes={t: "a" * 64 for t in tids},
        template_paths={t: f"http/{t}.yaml" for t in tids},
        target_inputs=[
            {"input": "https://example.com", "input_key": "origin|https://example.com", "url": "https://example.com"},
            {"input": "https://example.com:8443", "input_key": "origin|https://example.com:8443", "url": "https://example.com:8443"},
        ],
        template_count=1000,
        target_count=2,
        planned_pairs_count=2000,
        required_flags=["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-ni"],
    )
    batches = BatchPlanner.plan_batches([grp], pol)
    sizes = [b.template_count for b in batches]
    assert sizes == [450, 450, 100]
    assert all(s <= 450 for s in sizes)
    seen = [t for b in batches for t in b.template_ids]
    assert len(seen) == 1000 and len(set(seen)) == 1000


# ---------------------------------------------------------------------------
# Axis 3: SPA JS analyzer, Synthetic OpenAPI Merge, DastInputCollector
# ---------------------------------------------------------------------------

def test_axis3a_spa_js_bundle_analyzer_extracts_apis_params_and_routes():
    html = """
    <html><head>
      <script src="https://evil-thirdparty.example/tracker.js"></script>
      <script src="/runtime.js"></script>
      <script src="/main.js"></script>
    </head><body><app-root></app-root></body></html>
    """
    main_js = r"""
    const routes = [
      { path: 'login', component: LoginComponent },
      { path: 'search', component: SearchComponent },
      { path: 'administration', component: AdminComponent }
    ];
    class ApiService {
      search(q) { return this.http.get(`${this.host}/rest/products/search?q=${q}`); }
      login(email, password) { return this.http.post('/rest/user/login', { email: email, password: password }); }
      updateUser(id) { return this.http.put('/api/users/1', { role: 'admin' }); }
      delUser(id) { return this.http.delete('/api/users/1'); }
      redir() { return '/redirect?to=https://example.invalid/'; }
      files() { return '/ftp'; }
      keys() { return '/encryptionkeys'; }
      logo() { return '/assets/public/logo.png'; }
    }
    """
    pages = {
        "http://127.0.0.1:3000/": (200, {"content-type": "text/html"}, html),
        "http://127.0.0.1:3000/runtime.js": (200, {"content-type": "application/javascript"}, "/* runtime */"),
        "http://127.0.0.1:3000/main.js": (200, {"content-type": "application/javascript"}, main_js),
    }
    fetched = []

    def fake_get(url, timeout, verify_ssl):
        fetched.append(url)
        return pages.get(url)

    records, spa_routes, stats = discover_spa_inputs_from_js_bundles(
        origin="http://127.0.0.1:3000",
        authorized_scopes=["127.0.0.1"],
        allow_loopback_for_tests=True,
        http_get_fn=fake_get,
        allow_mutating_methods=False,
    )
    assert "https://evil-thirdparty.example/tracker.js" not in fetched
    assert stats["root_fetched"] is True
    assert stats["js_bundles_fetched"] == 2
    assert stats["mutating_methods_dropped"] >= 2

    methods_paths = {(r["method"], r["path"]) for r in records}
    assert ("GET", "/rest/products/search") in methods_paths
    assert ("POST", "/rest/user/login") in methods_paths
    assert ("GET", "/redirect") in methods_paths
    assert ("GET", "/ftp") in methods_paths
    assert ("GET", "/encryptionkeys") in methods_paths
    # Mutating methods strictly dropped on allow_mutating_methods=False
    assert ("PUT", "/api/users/1") not in methods_paths
    assert ("DELETE", "/api/users/1") not in methods_paths
    # Static image skipped
    assert ("GET", "/assets/public/logo.png") not in methods_paths

    search_rec = next(r for r in records if r["path"] == "/rest/products/search" and r["method"] == "GET")
    assert search_rec["has_query_params"] is True
    assert "q=" in search_rec["url"]

    login_rec = next(r for r in records if r["path"] == "/rest/user/login" and r["method"] == "POST")
    assert login_rec["has_body"] is True
    body_obj = json.loads(login_rec["body"])
    assert "email" in body_obj and "password" in body_obj

    assert "login" in spa_routes and "search" in spa_routes


def test_axis3b_synthetic_openapi_merge_preserves_post_and_blocks_mutations():
    base_doc = {
        "openapi": "3.0.0",
        "info": {"title": "Base", "version": "1.0.0"},
        "servers": [{"url": "/"}],
        "paths": {
            "/b2b/v2/orders": {"post": {"responses": {"200": {"description": "OK"}}}},
        },
    }
    kr_eps = [
        {"method": "POST", "url": "http://juice-shop:3000/rest/user/login", "classification": "Uncertain"},
        {"method": "PUT", "url": "http://juice-shop:3000/api/users/42", "classification": "Uncertain"},
        {"method": "DELETE", "url": "http://juice-shop:3000/api/users/42", "classification": "Uncertain"},
        {"method": "GET", "url": "http://juice-shop:3000/rest/products/search", "classification": "Confirmed"},
        {"method": "GET", "url": "http://juice-shop:3000/rejected-ep", "classification": "Rejected"},
        {"method": "GET", "url": "https://other.example/leak", "classification": "Confirmed"},
    ]
    spa_inputs = [
        {
            "method": "POST",
            "url": "http://juice-shop:3000/rest/user/login",
            "body": json.dumps({"email": "test@example.invalid", "password": "test"}),
        },
        {
            "method": "GET",
            "url": "http://juice-shop:3000/rest/products/search?q=test",
        },
    ]
    merged = build_synthetic_openapi_spec(
        origin="http://juice-shop:3000",
        base_openapi_doc=base_doc,
        kiterunner_endpoints=kr_eps,
        spa_js_inputs=spa_inputs,
        allow_mutating_methods=False,
    )
    assert merged is not None
    paths = merged["paths"]
    assert "/b2b/v2/orders" in paths
    assert "post" in paths["/rest/user/login"]
    login_props = paths["/rest/user/login"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
    assert "email" in login_props and "password" in login_props
    assert "/api/users/42" not in paths  # PUT/DELETE dropped
    assert "/rejected-ep" not in paths
    assert "/leak" not in paths
    q_names = [p["name"] for p in paths["/rest/products/search"]["get"]["parameters"]]
    assert "q" in q_names


def test_axis3b_dast_collector_ingests_spa_json_and_kr_body(tmp_path):
    with open(tmp_path / "spa_discovered_inputs.json", "w", encoding="utf-8") as sf:
        json.dump(
            {
                "schema_version": "1.0",
                "source": "spa_js_analyzer",
                "inputs": [
                    {
                        "url": "http://127.0.0.1:3000/rest/products/search?q=test",
                        "method": "GET",
                        "origin": "http://127.0.0.1:3000",
                        "has_query_params": True,
                        "discovery_source": "spa_js_analyzer",
                    },
                    {
                        "url": "http://127.0.0.1:3000/api/users/1",
                        "method": "PUT",
                        "body": '{"role":"user"}',
                        "origin": "http://127.0.0.1:3000",
                        "discovery_source": "spa_js_analyzer",
                    },
                ],
            },
            sf,
        )
    with open(tmp_path / "api_endpoints.json", "w", encoding="utf-8") as kf:
        json.dump(
            [
                {
                    "url": "http://127.0.0.1:3000/rest/user/login",
                    "method": "POST",
                    "body": '{"email":"test@example.invalid","password":"test"}',
                    "headers": {"Content-Type": "application/json"},
                    "classification": "Confirmed",
                }
            ],
            kf,
        )
    ctx = DastInputCollector.from_sequential_session(
        session_dir=str(tmp_path),
        authorized_scopes=["127.0.0.1"],
        allow_loopback_for_tests=True,
        allow_mutating_methods=False,
    )
    assert any(r.has_query_params and "/rest/products/search" in r.url for r in ctx.records)
    assert any(r.method == "POST" and r.has_body and "/rest/user/login" in r.url for r in ctx.records)
    assert not any(r.method == "PUT" for r in ctx.records)
    assert any(m["method"] == "PUT" for m in ctx.rejected_mutating_methods)


def test_axis3c_wapiti_patch_compiles():
    patch_file = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "patches",
        "apply_wapiti_safe_patch.py",
    )
    py_compile.compile(patch_file, doraise=True)
    src = open(patch_file, encoding="utf-8").read()
    assert "_dismiss_spa_overlays" in src
    assert "_extract_spa_hash_urls" in src
    assert 'enctype.split(";")[0].strip().lower() == "application/json"' in src


# ---------------------------------------------------------------------------
# Axis 4.3: External egress protocol exclusion & -pt tcp CLI mapping
# ---------------------------------------------------------------------------

def test_axis43_external_egress_excludes_raw_socket_protocols_only():
    pub_inv = SequentialAssetInventory(
        primary_target="example.com",
        target_type="domain",
        authorized_scopes=["example.com"],
        web_origins=["https://example.com"],
        https_origins=["https://example.com"],
        domain_targets=["example.com"],
        domain_web_origins=["https://example.com"],
        tls_endpoints=["example.com:443"],
        network_endpoints=["example.com:443", "example.com:8080"],
        endpoints_by_host={"example.com": ["example.com:443", "example.com:8080"]},
        is_local_lab=False,
    )
    # Public with external egress active
    _, _, err_net = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"network"}, pub_inv, proto_compat={"port_mode": "any_port"}, external_egress_isolation_active=True
    )
    assert err_net == "incompatible_protocol_external_egress_unsupported:network"

    _, _, err_js = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"javascript"}, pub_inv, proto_compat={"port_mode": "any_port", "js_requires_network": True}, external_egress_isolation_active=True
    )
    assert err_js == "incompatible_protocol_external_egress_unsupported:javascript"

    _, _, err_hjs_net = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"http", "javascript"}, pub_inv, proto_compat={"port_mode": "any_port", "js_requires_network": True}, external_egress_isolation_active=True
    )
    assert err_hjs_net == "incompatible_protocol_external_egress_unsupported:http_javascript"

    # Pure HTTP-based http+javascript stays allowed!
    itype, items, err_hjs_http = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"http", "javascript"}, pub_inv, proto_compat={"js_requires_network": False}, external_egress_isolation_active=True
    )
    assert err_hjs_http is None and itype == "web_origin_list" and len(items) == 1

    # When external egress is NOT active, network still plans normally
    itype_n, items_n, err_n_off = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"network"}, pub_inv, proto_compat={"port_mode": "any_port"}, external_egress_isolation_active=False
    )
    assert err_n_off is None and itype_n == "network_host_port_list" and len(items_n) == 2

    # local_lab is unaffected
    lab_inv = SequentialAssetInventory(
        primary_target="juice-shop",
        target_type="lab_host",
        authorized_scopes=["juice-shop"],
        web_origins=["http://juice-shop:3000"],
        network_endpoints=["juice-shop:3000"],
        endpoints_by_host={"juice-shop": ["juice-shop:3000"]},
        is_local_lab=True,
    )
    itype_l, _, err_l = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"network"}, lab_inv, proto_compat={"port_mode": "any_port"}, external_egress_isolation_active=True
    )
    assert err_l is None and itype_l == "network_host_port_list"


def test_axis43_runtime_maps_network_protocol_to_tcp_flag(tmp_path):
    snap = tmp_path / "snap"
    (snap / "network").mkdir(parents=True)
    tpl = snap / "network" / "demo.yaml"
    tpl.write_text("id: demo-net\ntcp:\n  - host: ['{{Hostname}}']\n", encoding="utf-8")
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()

    import hashlib
    h = hashlib.sha256(tpl.read_bytes()).hexdigest()
    batch = ExecutionBatchSpec(
        batch_id="grp-021-network-list--b001",
        parent_group_id="grp-021-network-list",
        batch_index=1,
        protocols=["network"],
        input_type="network_host_port_list",
        nuclei_input_mode="list",
        is_dast=False,
        requires_headless=False,
        requires_auth_context=False,
        template_ids=["demo-net"],
        template_paths={"demo-net": "network/demo.yaml"},
        template_hashes={"demo-net": h},
        target_inputs=[{"input": "127.0.0.1:8080", "input_key": "net|127.0.0.1:8080", "endpoint": "127.0.0.1:8080"}],
        required_flags=["-pt", "network", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-ni"],
        template_count=1,
        target_count=1,
        planned_pairs_count=1,
    )
    ctx = ExecutionContext(
        scan_job_id="scan_test_net_pt",
        scan_mode="sequential",
        owner_id="1",
        primary_target="127.0.0.1",
        authorized_scopes=["127.0.0.1"],
        repository_version_id="ver-1",
        session_dir=str(tmp_path),
        allow_loopback_for_tests=True,
    )
    mgr = RuntimeEnvironmentManager()
    req = mgr.build_container_request(
        batch=batch,
        runnable_inputs=batch.target_inputs,
        context=ctx,
        policy=ExecutionBatchPolicy(require_egress_isolation=False),
        trusted_snapshot_dir=str(snap),
        in_dir=str(in_dir),
        out_dir=str(out_dir),
        egress_verification=None,
    )
    cmd = req.docker_command
    pt_idx = cmd.index("-pt")
    assert cmd[pt_idx + 1] == "tcp"
    assert "network" not in cmd[pt_idx + 1].split(",")
