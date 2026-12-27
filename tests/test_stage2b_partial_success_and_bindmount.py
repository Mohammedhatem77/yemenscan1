"""
Targeted tests for Stage 2b:
  - Task 2b.1: Zero per-file bind-mount stat loops via `precomputed_stat_map` & single
    `os.scandir()` live-disk scan (`scan_snapshot_live_stat_map`), keeping full Tamper Safety.
  - Task 2b.2: Root-cause fixes for all 596 unverified templates in juice-shop scan:
      * `-ud /opt/nuclei-templates` (no `-lfa`) for `helpers/` wordlists
      * Authority-only hardcoded destination host detection (`rdap-whois`)
      * `global-matchers: true` exclusion
      * Malformed concatenated raw HTTP (`CVE-2021-45968`) exclusion
      * Nested external vars in `variables:` and `payloads:` (`CVE-2026-69084`, `CVE-2025-54125`, `rocketchat`)
      * Pure hardcoded-port HTTP filtering (`unifi-nfc-credentials:9780` vs dual-path `apache-mesos-panel`)
      * Keyed DAST parameter filtering (`lfi-keyed`)
      * Dual-path `port closed or filtered` trace accounting in `ResultEvidenceCollector`
      * Comprehensive profile single-threaded target tuning (`c=10, bs=10, rl=35, timeout=15, retries=2`)
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from unittest.mock import MagicMock, patch

import pytest

from core import nuclei_repository_service as repo_svc
from core.auth_vars_readiness import (
    _AUTH_VARS_CACHE_SCHEMA_VERSION,
    AuthVarsContext,
    AuthVarsReadinessService,
    _classify_destination_authority,
    analyze_template_auth_and_vars,
    evaluate_template_auth_and_vars,
)
from core.dast_readiness import (
    _DAST_CACHE_SCHEMA_VERSION,
    DastInputContext,
    DastInputRecord,
    DastReadinessService,
    analyze_dast_template_doc,
    evaluate_dast_template_inputs,
)
from core.nuclei_execution_engine import (
    ALLOWED_ENGINE_CLI_FLAGS,
    FORBIDDEN_ENGINE_CLI_FLAGS,
    ContainerRunResult,
    ExecutionBatchPolicy,
    ExecutionBatchSpec,
    ExecutionContext,
    ExecutionSecurityError,
    ExecutionSecurityValidator,
    NucleiExecutionContract,
    ResultEvidenceCollector,
    RuntimeEnvironmentManager,
)
from core.security_scan_planner import SecurityScanPlanner
from core.sequential_execution_planner import (
    PlanIntegrityError,
    SequentialAssetInventory,
    SequentialExecutionPlanner,
)


def test_schema_versions_bumped_for_stage2b():
    assert _AUTH_VARS_CACHE_SCHEMA_VERSION >= "1.1"
    assert _DAST_CACHE_SCHEMA_VERSION == "1.1"


def test_auth_vars_and_dast_precomputed_stat_map_skips_os_stat(tmp_path):
    snap = tmp_path / "snap"
    (snap / "dast").mkdir(parents=True)
    tpl = snap / "dast" / "t1.yaml"
    tpl.write_text(
        "id: t1\ninfo:\n  name: T1\n  severity: info\n"
        "http:\n  - method: GET\n    path:\n      - '{{BaseURL}}'\n    fuzzing:\n      - part: query\n",
        encoding="utf-8",
    )
    old_ts = time.time() - 10.0
    os.utime(tpl, (old_ts, old_ts))
    stat_map = repo_svc.scan_snapshot_live_stat_map(str(snap))
    assert "dast/t1.yaml" in stat_map

    cache_dir = tmp_path / "rcache"
    with (
        patch("core.auth_vars_readiness._READINESS_CACHE_DIR", str(cache_dir)),
        patch("core.auth_vars_readiness._GLOBAL_AUTH_VARS_CACHE", {}),
        patch("core.dast_readiness._DAST_READINESS_CACHE_DIR", str(cache_dir)),
        patch("core.dast_readiness._GLOBAL_DAST_CACHE", {}),
    ):
        av1 = AuthVarsReadinessService(snapshot_dir=str(snap), precomputed_stat_map=stat_map)
        r1 = av1.inspect_template("t1", "dast/t1.yaml", protocols=["http"], tags=["dast"])
        av1.flush_disk_cache()

        da1 = DastReadinessService(snapshot_dir=str(snap), precomputed_stat_map=stat_map)
        d1 = da1.inspect_template("t1", "dast/t1.yaml", protocols=["http"], tags=["dast"])
        da1.flush_disk_cache()

        # Simulate fresh process hitting disk cache with ZERO os.stat calls on the template file
        real_stat = os.stat
        stat_calls = []

        def _spy_stat(path, *args, **kwargs):
            if "t1.yaml" in str(path):
                stat_calls.append(str(path))
            return real_stat(path, *args, **kwargs)

        with (
            patch("core.auth_vars_readiness._GLOBAL_AUTH_VARS_CACHE", {}),
            patch("core.dast_readiness._GLOBAL_DAST_CACHE", {}),
            patch("core.auth_vars_readiness.os.stat", side_effect=_spy_stat),
            patch("core.dast_readiness.os.stat", side_effect=_spy_stat),
            patch("core.auth_vars_readiness.load_template_auth_vars_requirements", side_effect=AssertionError("Must hit cache")),
            patch("core.dast_readiness.load_dast_template_requirements", side_effect=AssertionError("Must hit cache")),
        ):
            av2 = AuthVarsReadinessService(snapshot_dir=str(snap), precomputed_stat_map=stat_map)
            r2 = av2.inspect_template("t1", "dast/t1.yaml", protocols=["http"], tags=["dast"])
            da2 = DastReadinessService(snapshot_dir=str(snap), precomputed_stat_map=stat_map)
            d2 = da2.inspect_template("t1", "dast/t1.yaml", protocols=["http"], tags=["dast"])
            assert r2.template_id == r1.template_id
            assert d2.required_fuzz_parts == d1.required_fuzz_parts
            assert stat_calls == []


def test_post_egress_integrity_live_scandir_fast_path_and_tamper_detection(tmp_path):
    """For >64 templates, uses ONE `os.scandir()` pass and STILL catches tampering on disk!"""
    snap = tmp_path / "snap_big"
    snap.mkdir()
    old_ts = time.time() - 10.0
    entries = []
    for i in range(70):
        rel = f"tpl_{i:03d}.yaml"
        p = snap / rel
        p.write_text(f"id: tpl-{i:03d}\n", encoding="utf-8")
        os.utime(p, (old_ts, old_ts))
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        e = MagicMock()
        e.template_id = f"tpl-{i:03d}"
        e.relative_path = rel
        e.content_hash = h
        entries.append(e)

    expected_snap_hash, _, _ = repo_svc.compute_deterministic_snapshot_hash(str(snap))
    fake_ver = MagicMock(id="ver-big", repository_path=str(snap), snapshot_hash=expected_snap_hash)
    cache_file = tmp_path / ".snap_cache.json"

    ctx = ExecutionContext(
        scan_job_id="job-big",
        scan_mode="sequential",
        owner_id="1",
        primary_target="example.com",
        authorized_scopes=["example.com"],
        repository_version_id="ver-big",
        session_dir=str(tmp_path),
    )
    contract = MagicMock(spec=NucleiExecutionContract)
    contract.context = ctx
    contract.repository_version_id = "ver-big"
    contract.repository_snapshot_hash = expected_snap_hash
    contract.planned_templates = entries
    contract.planned_execution_groups = []
    contract.execution_requirements = {}

    validator = ExecutionSecurityValidator()
    with (
        patch.object(repo_svc, "_SNAPSHOT_VERIFY_CACHE_FILE", str(cache_file)),
        patch.object(repo_svc, "_VERIFIED_SNAPSHOT_CACHE", {}),
        patch.object(repo_svc, "_DISK_CACHE_LOADED", False),
        patch.object(repo_svc, "get_version", return_value=fake_ver),
    ):
        ok, _ = repo_svc.verify_snapshot_integrity("ver-big", db=MagicMock())
        assert ok is True

        # Clean run must pass using single live scandir fast path (no per-file hashing)
        with patch("core.nuclei_execution_engine._compute_sha256_file_local", side_effect=AssertionError("Should not re-hash unchanged files")):
            validator.verify_post_egress_integrity(
                contract=contract,
                trusted_snapshot_dir=str(snap),
                verify_template_hashes=True,
                verify_full_snapshot_tree=False,
                verify_live_headless=False,
            )

        # Tamper a single file AFTER verify_snapshot_integrity -> MUST raise PlanIntegrityError!
        victim = snap / "tpl_042.yaml"
        os.chmod(victim, stat.S_IWRITE | stat.S_IREAD)
        victim.write_text("id: tpl-042\n# TAMPERED CONTENT\n", encoding="utf-8")
        with pytest.raises(PlanIntegrityError, match="hash mismatch"):
            validator.verify_post_egress_integrity(
                contract=contract,
                trusted_snapshot_dir=str(snap),
                verify_template_hashes=True,
                verify_full_snapshot_tree=False,
                verify_live_headless=False,
            )


def test_ud_flag_allowed_and_lfa_remains_forbidden_in_container_request(tmp_path):
    assert "-ud" in ALLOWED_ENGINE_CLI_FLAGS
    assert "-lfa" in FORBIDDEN_ENGINE_CLI_FLAGS
    assert "-allow-local-file-access" in FORBIDDEN_ENGINE_CLI_FLAGS

    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "http.yaml").write_text("id: h1\n", encoding="utf-8")
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()

    mgr = RuntimeEnvironmentManager()
    batch = ExecutionBatchSpec(
        batch_id="b1",
        parent_group_id="g1",
        batch_index=1,
        protocols=["http"],
        input_type="web_origin_list",
        nuclei_input_mode="list",
        is_dast=False,
        requires_headless=False,
        requires_auth_context=False,
        template_ids=["h1"],
        template_paths={"h1": "http.yaml"},
        template_hashes={"h1": "abc"},
        target_inputs=[{"input": "http://127.0.0.1:3000", "input_key": "k1"}],
        required_flags=["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-ni"],
        template_count=1,
        target_count=1,
        planned_pairs_count=1,
    )
    ctx = ExecutionContext(
        scan_job_id="j1",
        scan_mode="sequential",
        owner_id="1",
        primary_target="http://127.0.0.1:3000",
        authorized_scopes=["127.0.0.1"],
        repository_version_id="v1",
        session_dir=str(tmp_path),
        allow_loopback_for_tests=True,
    )
    req = mgr.build_container_request(
        batch=batch,
        context=ctx,
        policy=ExecutionBatchPolicy(),
        trusted_snapshot_dir=str(snap),
        in_dir=str(in_dir),
        out_dir=str(out_dir),
        runnable_inputs=batch.target_inputs,
        verified_stat_map={"http.yaml": (7, 1)},
    )
    cmd = req.docker_command
    assert "-ud" in cmd
    assert cmd[cmd.index("-ud") + 1] == "/opt/nuclei-templates"
    assert "-lfa" not in cmd
    assert "-allow-local-file-access" not in cmd

    # Traversal must still be rejected even when verified_stat_map is provided
    bad_batch = ExecutionBatchSpec(
        **{**batch.__dict__, "template_ids": ["evil"], "template_paths": {"evil": "../etc/passwd"}}
    )
    with pytest.raises(ExecutionSecurityError):
        mgr._write_batch_files(bad_batch, batch.target_inputs, str(in_dir), str(snap), verified_stat_map={"../etc/passwd": (1, 1)})


def test_classify_destination_authority_rdap_vs_target_urls():
    # Hardcoded external host with {{Host}} in path MUST be caught!
    h1, t1 = _classify_destination_authority("https://www.rdap.net/domain/{{Host}}", {})
    assert h1 == "www.rdap.net"
    assert t1 is False

    # Target URL with external URL in query parameter MUST NOT be falsely flagged!
    h2, t2 = _classify_destination_authority("{{BaseURL}}/redir?url=https://interact.sh", {})
    assert h2 is None
    assert t2 is True

    # Target host with explicit port MUST stay target-bound!
    h3, t3 = _classify_destination_authority("https://{{Host}}:5814/autopass", {})
    assert h3 is None
    assert t3 is True


def test_global_matchers_and_malformed_raw_http_blocked():
    gm_doc = {
        "id": "global-waf-detect",
        "http": [{"global-matchers": True, "matchers": [{"type": "word", "words": ["waf"]}]}],
    }
    gm_req = analyze_template_auth_and_vars(gm_doc, "global-waf-detect", "http/global-matchers/global-waf-detect.yaml", ["http"], ["discovery"])
    assert gm_req.is_global_matcher is True
    ok, reasons, _ = evaluate_template_auth_and_vars(gm_req, authorized_scopes=["example.com"])
    assert ok is False
    assert "incompatible_protocol_global_matchers_disabled" in reasons

    bad_raw_doc = {
        "id": "CVE-2021-45968",
        "http": [{
            "raw": [
                "GET /services/pluginscript/ HTTP/1.1\n"
                "Host: {{Hostname}}\n"
                "GET /services/pluginscript/..;/..;/ HTTP/1.1\n"
                "Host: {{Hostname}}\n"
            ]
        }],
    }
    bad_req = analyze_template_auth_and_vars(bad_raw_doc, "CVE-2021-45968", "http/cves/2021/CVE-2021-45968.yaml", ["http"], ["cve"])
    assert bad_req.has_malformed_raw_http is True
    ok2, reasons2, _ = evaluate_template_auth_and_vars(bad_req, authorized_scopes=["example.com"])
    assert ok2 is False
    assert "incompatible_protocol_malformed_raw_request" in reasons2


def test_nested_external_vars_in_variables_and_payloads_detected():
    doc_var = {
        "id": "CVE-2026-69084",
        "variables": {"auth_code": "{{password}}"},
        "http": [{"raw": ["POST /api/login HTTP/1.1\nHost: {{Hostname}}\n\n{\"authCode\":\"{{auth_code}}\"}"]}],
    }
    req_var = analyze_template_auth_and_vars(doc_var, "CVE-2026-69084", "http/cves/2026/CVE-2026-69084.yaml", ["http"], ["cve"])
    assert "password" in req_var.external_required_vars
    assert req_var.requires_external_auth is True

    doc_pl = {
        "id": "CVE-2025-54125",
        "http": [{
            "method": "GET",
            "path": ["{{BaseURL}}{{path}}"],
            "payloads": {"path": ["/bin/view/XWiki/{{username}}?xpage=xml"]},
        }],
    }
    req_pl = analyze_template_auth_and_vars(doc_pl, "CVE-2025-54125", "http/cves/2025/CVE-2025-54125.yaml", ["http"], ["cve"])
    assert "username" in req_pl.external_required_vars
    assert req_pl.requires_external_auth is True


def test_http_explicit_only_ports_vs_dual_path():
    unifi_doc = {
        "id": "unifi-nfc-credentials",
        "http": [{"raw": ["@Host: {{Host}}:9780\nGET /api/v1/keys HTTP/1.1\nHost: {{Hostname}}\n"]}],
    }
    unifi_req = analyze_template_auth_and_vars(unifi_doc, "unifi-nfc-credentials", "http/vulnerabilities/unifi/unifi-nfc-credentials.yaml", ["http"], ["unifi"])
    assert unifi_req.http_explicit_only_ports == [9780]

    mesos_doc = {
        "id": "apache-mesos-panel",
        "http": [{"method": "GET", "path": ["{{BaseURL}}", "{{BaseURL}}:5050"]}],
    }
    mesos_req = analyze_template_auth_and_vars(mesos_doc, "apache-mesos-panel", "http/exposed-panels/apache/apache-mesos-panel.yaml", ["http"], ["panel"])
    assert mesos_req.http_explicit_only_ports == []

    inv_3000 = SequentialAssetInventory(
        primary_target="http://juice-shop:3000",
        target_type="lab_host",
        authorized_scopes=["juice-shop"],
        is_local_lab=True,
        web_origins=["http://juice-shop:3000"],
        network_endpoints=["juice-shop:3000"],
    )
    mt, tgts, err = SequentialExecutionPlanner._resolve_non_dast_targets(
        protos={"http"},
        inventory=inv_3000,
        http_explicit_only_ports=unifi_req.http_explicit_only_ports,
    )
    assert mt is None and tgts == []
    assert err == "incompatible_protocol_port_mismatch:http:required_ports=9780"

    # Dual-path template MUST remain planned!
    mt2, tgts2, err2 = SequentialExecutionPlanner._resolve_non_dast_targets(
        protos={"http"},
        inventory=inv_3000,
        http_explicit_only_ports=mesos_req.http_explicit_only_ports,
    )
    assert err2 is None and mt2 == "web_origin_list" and len(tgts2) == 1

    # When port 9780 IS open, unifi MUST be planned!
    inv_9780 = SequentialAssetInventory(
        primary_target="http://host.example.com:9780",
        target_type="domain",
        authorized_scopes=["host.example.com"],
        web_origins=["http://host.example.com:9780"],
        network_endpoints=["host.example.com:9780"],
    )
    mt3, tgts3, err3 = SequentialExecutionPlanner._resolve_non_dast_targets(
        protos={"http"},
        inventory=inv_9780,
        http_explicit_only_ports=unifi_req.http_explicit_only_ports,
    )
    assert err3 is None and mt3 == "web_origin_list" and len(tgts3) == 1


def test_keyed_dast_filter_opt_in_and_default_compat():
    doc = {
        "id": "lfi-keyed",
        "http": [{
            "fuzzing": [
                {"parts": ["query", "body"], "keys": ["file", "path"], "fuzz": ["../../etc/passwd"]},
                {"parts": ["query", "body"], "values": [r"\.html$"], "fuzz": ["../../etc/passwd"]},
            ]
        }],
    }
    dreq = analyze_dast_template_doc(doc, "lfi-keyed", "dast/vulnerabilities/lfi/lfi-keyed.yaml", ["http"], ["dast"])
    assert dreq.all_fuzz_blocks_key_or_value_filtered is True

    rec_unmatched = DastInputRecord(
        url="http://example.com/api?limit=20&sort=asc",
        method="GET", scheme="http", host="example.com", port=80, path="/api",
        has_non_root_path=True, query_params={"limit": ["20"], "sort": ["asc"]},
        has_query_params=True, headers={}, has_custom_headers=False,
        body="", has_body=False, cookies={}, has_cookies=False, source="wapiti", in_scope=True,
    )
    ctx_unmatched = DastInputContext(records=[rec_unmatched])

    # Default (backwards compatible) still returns True
    ok_def, _ = evaluate_dast_template_inputs(dreq, ctx_unmatched, enforce_key_value_filters=False)
    assert ok_def is True

    # Opt-in sequential filter blocks honestly
    ok_seq, r_seq = evaluate_dast_template_inputs(dreq, ctx_unmatched, enforce_key_value_filters=True)
    assert ok_seq is False
    assert r_seq == ["dast_missing_matching_parameter_keys"]

    rec_matched = DastInputRecord(
        url="http://example.com/download?file=report.pdf",
        method="GET", scheme="http", host="example.com", port=80, path="/download",
        has_non_root_path=True, query_params={"file": ["report.pdf"]},
        has_query_params=True, headers={}, has_custom_headers=False,
        body="", has_body=False, cookies={}, has_cookies=False, source="wapiti", in_scope=True,
    )
    ok_match, _ = evaluate_dast_template_inputs(dreq, DastInputContext(records=[rec_matched]), enforce_key_value_filters=True)
    assert ok_match is True


def test_evidence_collector_dual_path_port_closed_accounting(tmp_path):
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "trace.log").write_text(
        "\n".join([
            # Dual-path: succeeded on open port 3000, closed on fallback port 5050
            json.dumps({"template": "/opt/nuclei-templates/dual.yaml", "error": "none"}),
            json.dumps({"template": "/opt/nuclei-templates/dual.yaml", "error": "port closed or filtered"}),
            # Pure closed port: only closed error -> stays errored
            json.dumps({"template": "/opt/nuclei-templates/closed_only.yaml", "error": "port closed or filtered"}),
            # Hard error + ok -> stays errored
            json.dumps({"template": "/opt/nuclei-templates/hard_err.yaml", "error": "none"}),
            json.dumps({"template": "/opt/nuclei-templates/hard_err.yaml", "error": "context deadline exceeded"}),
        ]) + "\n",
        encoding="utf-8",
    )
    batch = ExecutionBatchSpec(
        batch_id="b1", parent_group_id="g1", batch_index=1, protocols=["http"],
        input_type="web_origin_list", nuclei_input_mode="list", is_dast=False,
        requires_headless=False, requires_auth_context=False,
        template_ids=["dual", "closed_only", "hard_err"],
        template_paths={"dual": "dual.yaml", "closed_only": "closed_only.yaml", "hard_err": "hard_err.yaml"},
        template_hashes={"dual": "1", "closed_only": "2", "hard_err": "3"},
        target_inputs=[{"input": "http://juice-shop:3000", "input_key": "k1"}],
        required_flags=["-pt", "http"], template_count=3, target_count=1, planned_pairs_count=3,
    )
    ctx = ExecutionContext(
        scan_job_id="j1", scan_mode="sequential", owner_id="1",
        primary_target="http://juice-shop:3000", authorized_scopes=["juice-shop"],
        repository_version_id="v1", session_dir=str(tmp_path),
    )
    grp = MagicMock()
    grp.target_inputs = batch.target_inputs
    contract = MagicMock(spec=NucleiExecutionContract)
    contract.context = ctx
    contract.scan_job_id = "j1"
    contract.scan_mode = "sequential"
    contract.repository_version_id = "v1"
    contract.planned_execution_groups = [grp]

    ev, _, _ = ResultEvidenceCollector().collect_batch_evidence(
        batch=batch,
        contract=contract,
        run_res=ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=1.0),
        out_dir=str(out_dir),
        attempts=1,
    )
    assert "dual" in ev.verified_executed_template_ids
    assert "dual" not in ev.verified_errored_template_ids
    assert "closed_only" in ev.verified_errored_template_ids
    assert "hard_err" in ev.verified_errored_template_ids
    assert ev.unverified_template_ids == []


def test_comprehensive_profile_single_threaded_tuning():
    planner = SecurityScanPlanner()
    cfg = planner.get_profile_config("comprehensive")
    assert cfg["nuclei_rate_limit"] == 35
    assert cfg["nuclei_concurrency"] == 10
    assert cfg["nuclei_bulk_size"] == 10
    assert cfg["nuclei_timeout"] == 15
    assert cfg["nuclei_retries"] == 2
