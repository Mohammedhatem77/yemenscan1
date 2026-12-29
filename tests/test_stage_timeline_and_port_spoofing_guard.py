"""Regression tests for:
1. Monotonic `assessment` stage status (never reverting to `running` during post-Subfinder
   origin_recon or resume).
2. Per-host Naabu TCP port-flood / spoofing guard (`detect_and_filter_spoofed_ports` and
   `run_naabu`).
3. Pipeline post-HTTPX reconciliation, clean outage failure, partial spoofing cleanup, and
   self-healing resume (including legacy pre-fix sessions on disk).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List
from unittest.mock import patch

from core import pipeline as pipe_mod
from core import session as sess_mod
from core import stage1_discovery as s1_mod
from core.scan_lifecycle import ExecutionManifestStore, acquire_owned_attempt


def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def _install_status_spy(monkeypatch):
    snapshots: List[Dict[str, Any]] = []
    real_update = sess_mod.update_status

    def spy_update(scan_id, *args, **kwargs):
        res = real_update(scan_id, *args, **kwargs)
        st = sess_mod.get_status(scan_id) or {}
        snapshots.append({
            "progress": st.get("progress_percentage"),
            "current_tool": st.get("current_tool"),
            "status": st.get("status"),
            "tool_statuses": dict(st.get("tool_statuses") or {}),
        })
        return res

    monkeypatch.setattr(sess_mod, "update_status", spy_update)
    monkeypatch.setattr(pipe_mod, "update_status", spy_update)
    monkeypatch.setattr(s1_mod, "update_status", spy_update)
    return snapshots


def test_assessment_stage_remains_monotonic_and_never_reverts_on_origin_recon_or_resume(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("example.com")
    sdir = sess_mod.get_session_dir(scan_id)
    snapshots = _install_status_spy(monkeypatch)

    origin_recon_snapshots: List[Dict[str, Any]] = []

    def fake_subfinder(dom, sd, sid):
        with open(os.path.join(sd, "subdomains.txt"), "w", encoding="utf-8") as f:
            f.write("app.example.com\n")
        _write_json(os.path.join(sd, "subfinder_metadata.json"), {"tool": "subfinder", "status": "completed"})
        return True, ["app.example.com"]

    def fake_origin_recon(dom, additional_subdomains=None):
        st = sess_mod.get_status(scan_id) or {}
        origin_recon_snapshots.append({
            "progress": st.get("progress_percentage"),
            "current_tool": st.get("current_tool"),
            "tool_statuses": dict(st.get("tool_statuses") or {}),
        })
        return {"status": "success", "domain": dom, "is_behind_waf": False, "waf_bypassed": False, "verified_origins": []}

    def fake_naabu(targets, sd, sid, **_kw):
        with open(os.path.join(sd, "ports.txt"), "w", encoding="utf-8") as f:
            f.write("example.com:443\n")
        _write_json(os.path.join(sd, "naabu_metadata.json"), {"tool": "naabu", "status": "completed", "valid_count": 1})
        return True, ["example.com:443"]

    def fake_httpx(sd, sid):
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("https://example.com\n")
        _write_json(os.path.join(sd, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": 1})
        return True, [{"url": "https://example.com", "status_code": 200}], ["https://example.com"]

    with patch.object(pipe_mod, "run_subfinder", side_effect=fake_subfinder), \
         patch("core.origin_recon.run_origin_recon", side_effect=fake_origin_recon), \
         patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
         patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
         patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://example.com"], "third_party_urls": [], "excluded_count": 0}), \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", return_value=(True, [])), \
         patch.object(pipe_mod, "run_wapiti_dast", return_value=(True, [])), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://example.com"]), \
         patch.object(pipe_mod, "run_nuclei", return_value=(True, [])), \
         patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
        out = pipe_mod.run_full_pipeline("example.com", scan_id)

    assert out["status"] == "completed"
    assert len(origin_recon_snapshots) == 1
    assert origin_recon_snapshots[0]["progress"] == 11
    assert origin_recon_snapshots[0]["current_tool"] == "origin_recon"
    assert origin_recon_snapshots[0]["tool_statuses"].get("assessment") == "success"

    saw_assessment_success = False
    saw_subfinder = False
    for snap in snapshots:
        ts = snap["tool_statuses"]
        if ts.get("subfinder"):
            saw_subfinder = True
        if ts.get("assessment") == "success":
            saw_assessment_success = True
        if saw_assessment_success or saw_subfinder:
            assert ts.get("assessment") != "running", f"assessment reverted to running at snapshot: {snap}"

    # Verify resume also never reverts assessment to running when prior stages exist
    snapshots.clear()
    with patch.object(pipe_mod, "run_subfinder", side_effect=fake_subfinder), \
         patch("core.origin_recon.run_origin_recon", side_effect=fake_origin_recon), \
         patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
         patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
         patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://example.com"], "third_party_urls": [], "excluded_count": 0}), \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", return_value=(True, [])), \
         patch.object(pipe_mod, "run_wapiti_dast", return_value=(True, [])), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://example.com"]), \
         patch.object(pipe_mod, "run_nuclei", return_value=(True, [])), \
         patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
        out_resume = pipe_mod.run_full_pipeline("example.com", scan_id, resume=True)

    assert out_resume["status"] == "completed"
    assert all(snap["tool_statuses"].get("assessment") != "running" for snap in snapshots)


def test_naabu_spoofing_guard_trims_flooded_host_and_preserves_normal_siblings(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("skyway-trave.onrender.com")
    sdir = sess_mod.get_session_dir(scan_id)

    # Simulate 904 open ports on spoofed host + 1 legitimate non-web port (22) on sibling host
    flood_ports = list(range(1, 905))
    raw_lines = [
        json.dumps({"host": "skyway-trave.onrender.com", "ip": "216.24.57.16", "port": p})
        for p in flood_ports
    ]
    raw_lines.append(json.dumps({"host": "api.skyway-trave.onrender.com", "ip": "216.24.57.19", "port": 22}))
    raw_jsonl = "\n".join(raw_lines) + "\n"

    def fake_docker(*args, **kwargs):
        with open(os.path.join(sdir, "naabu_raw.jsonl"), "w", encoding="utf-8") as rf:
            rf.write(raw_jsonl)
        return True, raw_jsonl

    with patch("core.stage1_discovery.run_docker_tool", side_effect=fake_docker):
        ok, ports = s1_mod.run_naabu(
            ["skyway-trave.onrender.com", "api.skyway-trave.onrender.com"],
            sdir,
            scan_id,
        )

    assert ok is True
    assert "api.skyway-trave.onrender.com:22" in ports
    for random_port in (139, 514, 631, 666, 777):
        assert f"skyway-trave.onrender.com:{random_port}" not in ports
    for web_cand in (80, 443, 8080, 8443):
        if web_cand in flood_ports:
            assert f"skyway-trave.onrender.com:{web_cand}" in ports

    with open(os.path.join(sdir, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
        meta = json.load(mf)
    assert meta["port_spoofing_detected"] is True
    assert meta["unfiltered_valid_count"] == 905
    assert meta["spoofed_ports_filtered_count"] == 905 - len(ports)
    assert len(meta["spoofed_hosts"]) == 1
    assert meta["spoofed_hosts"][0]["host"] == "skyway-trave.onrender.com"
    assert meta["spoofed_hosts"][0]["raw_open_count"] == 904
    assert meta["valid_count"] == len(ports)


def test_naabu_spoofing_guard_does_not_filter_normal_lab_or_explicit_ports(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))

    # 1. Normal host with 17 realistic mixed ports
    scan_norm = sess_mod.create_scan_session("ust.edu.ye")
    sdir_norm = sess_mod.get_session_dir(scan_norm)
    normal_ports = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 2002, 2004, 3306, 5666, 8089]
    raw_norm = "\n".join(json.dumps({"host": "ust.edu.ye", "port": p}) for p in normal_ports) + "\n"

    def fake_norm(*args, **kwargs):
        with open(os.path.join(sdir_norm, "naabu_raw.jsonl"), "w", encoding="utf-8") as rf:
            rf.write(raw_norm)
        return True, raw_norm

    with patch("core.stage1_discovery.run_docker_tool", side_effect=fake_norm):
        ok, ports = s1_mod.run_naabu(["ust.edu.ye"], sdir_norm, scan_norm)

    assert ok is True
    assert len(ports) == 17
    with open(os.path.join(sdir_norm, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
        meta_norm = json.load(mf)
    assert meta_norm["port_spoofing_detected"] is False
    assert meta_norm["spoofed_ports_filtered_count"] == 0

    # 2. Local lab mode with >=100 ports must NOT trigger public spoofing filter
    many_ports = [f"juice-shop:{p}" for p in range(3000, 3150)]
    kept_lab, info_lab = s1_mod.detect_and_filter_spoofed_ports(
        many_ports, scanned_mode="top-1000", scanned_ports_volume=1000, is_lab=True
    )
    assert info_lab["port_spoofing_detected"] is False
    assert len(kept_lab) == 150

    # 3. Explicit authorized ports mode must NOT trigger spoofing filter
    kept_exp, info_exp = s1_mod.detect_and_filter_spoofed_ports(
        many_ports, scanned_mode="explicit-authorized-ports", scanned_ports_volume=150, is_lab=False
    )
    assert info_exp["port_spoofing_detected"] is False
    assert len(kept_exp) == 150


def test_pipeline_spoofing_outage_fails_cleanly_and_self_heals_on_resume(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("skyway-trave.onrender.com")
    sdir = sess_mod.get_session_dir(scan_id)

    call_counts = {"subfinder": 0, "naabu": 0, "httpx": 0}
    network_state = {"outage": True}

    def fake_subfinder(dom, sd, sid):
        call_counts["subfinder"] += 1
        with open(os.path.join(sd, "subdomains.txt"), "w", encoding="utf-8") as f:
            pass
        _write_json(os.path.join(sd, "subfinder_metadata.json"), {"tool": "subfinder", "status": "completed", "valid_count": 0})
        return True, []

    def fake_naabu(targets, sd, sid, **_kw):
        call_counts["naabu"] += 1
        if network_state["outage"]:
            raw_ports = list(range(1, 905))
            raw_jsonl = "\n".join(json.dumps({"host": "skyway-trave.onrender.com", "ip": "216.24.57.16", "port": p}) for p in raw_ports) + "\n"
        else:
            raw_ports = [53, 80, 443, 8080, 8443]
            raw_jsonl = "\n".join(json.dumps({"host": "skyway-trave.onrender.com", "ip": "216.24.57.16", "port": p}) for p in raw_ports) + "\n"

        def inner_docker(*args, **kwargs):
            with open(os.path.join(sd, "naabu_raw.jsonl"), "w", encoding="utf-8") as rf:
                rf.write(raw_jsonl)
            return True, raw_jsonl

        with patch("core.stage1_discovery.run_docker_tool", side_effect=inner_docker):
            return s1_mod.run_naabu(targets, sd, sid)

    def fake_httpx(sd, sid):
        call_counts["httpx"] += 1
        if network_state["outage"]:
            with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
                pass
            _write_json(os.path.join(sd, "active_urls.json"), [])
            _write_json(os.path.join(sd, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": 0})
            return True, [], []
        urls = [
            "https://skyway-trave.onrender.com",
            "http://skyway-trave.onrender.com",
            "https://skyway-trave.onrender.com:8443",
            "http://skyway-trave.onrender.com:8080",
        ]
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            for u in urls:
                f.write(u + "\n")
        _write_json(os.path.join(sd, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": len(urls)})
        return True, [{"url": u, "status_code": 200} for u in urls], urls

    # Attempt 1: Network outage with 904 spoofed TCP ports and 0 live HTTPX URLs
    ExecutionManifestStore.record_dispatch(
        session_dir=sdir, scan_id=scan_id, domain="skyway-trave.onrender.com",
        task_id="task-att-1", scan_profile="comprehensive", resume=False,
    )
    acq1, id1, lease1, _ = acquire_owned_attempt(
        scan_id=scan_id, session_dir=sdir, task_id="task-att-1",
        owner="pytest-worker", domain="skyway-trave.onrender.com", ttl_seconds=120.0,
    )
    assert acq1

    try:
        with patch.object(pipe_mod, "run_subfinder", side_effect=fake_subfinder), \
             patch("core.origin_recon.run_origin_recon", return_value={"is_behind_waf": True, "waf_provider": "Cloudflare", "verified_origins": []}), \
             patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
             patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
             patch.object(pipe_mod, "run_kiterunner_or_api_probing") as mock_kr, \
             patch.object(pipe_mod, "run_wapiti_dast") as mock_wap, \
             patch.object(pipe_mod, "run_nuclei") as mock_nuc, \
             patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
            out1 = pipe_mod.run_full_pipeline(
                "skyway-trave.onrender.com",
                scan_id,
                attempt_context=id1,
                db_ingest_fn=(None, lambda *a, **kw: None),
            )
    finally:
        lease1.release()

    mock_kr.assert_not_called()
    mock_wap.assert_not_called()
    mock_nuc.assert_not_called()
    assert out1["status"] == "failed"
    assert out1["terminal_reason"] == "network_port_spoofing_detected"

    st1 = sess_mod.get_status(scan_id) or {}
    assert st1["stats"]["open_ports_count"] == 0
    assert st1["stats"]["live_urls_count"] == 0
    assert st1["resume_eligible"] is True
    with open(os.path.join(sdir, "ports.txt"), "r", encoding="utf-8") as pf:
        assert [l.strip() for l in pf if l.strip()] == []
    cp_map1 = ExecutionManifestStore.load(sdir, scan_id=scan_id).get("checkpoints") or {}
    assert "naabu" not in cp_map1
    assert "httpx" not in cp_map1
    assert "subfinder" in cp_map1

    # Attempt 2: Network recovers -> resume reuses Subfinder, re-runs Naabu & HTTPX, completes
    network_state["outage"] = False
    ExecutionManifestStore.record_dispatch(
        session_dir=sdir, scan_id=scan_id, domain="skyway-trave.onrender.com",
        task_id="task-att-2", scan_profile="comprehensive", resume=True,
    )
    acq2, id2, lease2, _ = acquire_owned_attempt(
        scan_id=scan_id, session_dir=sdir, task_id="task-att-2",
        owner="pytest-worker", domain="skyway-trave.onrender.com", ttl_seconds=120.0,
    )
    assert acq2

    try:
        with patch.object(pipe_mod, "run_subfinder", side_effect=fake_subfinder), \
             patch("core.origin_recon.run_origin_recon", return_value={"is_behind_waf": True, "waf_provider": "Cloudflare", "verified_origins": []}), \
             patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
             patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
             patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://skyway-trave.onrender.com"], "third_party_urls": [], "excluded_count": 0}), \
             patch.object(pipe_mod, "run_kiterunner_or_api_probing", return_value=(True, [])), \
             patch.object(pipe_mod, "run_wapiti_dast", return_value=(True, [])), \
             patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://skyway-trave.onrender.com"]), \
             patch.object(pipe_mod, "run_nuclei", return_value=(True, [])), \
             patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
            out2 = pipe_mod.run_full_pipeline(
                "skyway-trave.onrender.com",
                scan_id,
                resume=True,
                attempt_context=id2,
                db_ingest_fn=(None, lambda *a, **kw: None),
            )
    finally:
        lease2.release()

    assert out2["status"] == "completed"
    assert call_counts["subfinder"] == 1
    assert call_counts["naabu"] == 2
    assert call_counts["httpx"] == 2
    st2 = sess_mod.get_status(scan_id) or {}
    assert st2["stats"]["open_ports_count"] == 5
    assert st2["stats"]["live_urls_count"] == 4


def test_pipeline_partial_spoofing_reconciles_ports_with_httpx_and_completes(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("skyway-trave.onrender.com")
    sdir = sess_mod.get_session_dir(scan_id)

    def fake_naabu(targets, sd, sid, **_kw):
        raw_ports = list(range(1, 659))
        raw_jsonl = "\n".join(json.dumps({"host": "skyway-trave.onrender.com", "ip": "216.24.57.16", "port": p}) for p in raw_ports) + "\n"

        def inner_docker(*args, **kwargs):
            with open(os.path.join(sd, "naabu_raw.jsonl"), "w", encoding="utf-8") as rf:
                rf.write(raw_jsonl)
            return True, raw_jsonl

        with patch("core.stage1_discovery.run_docker_tool", side_effect=inner_docker):
            return s1_mod.run_naabu(targets, sd, sid)

    def fake_httpx(sd, sid):
        urls = ["https://skyway-trave.onrender.com"]
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("https://skyway-trave.onrender.com\n")
        with open(os.path.join(sd, "httpx_raw.jsonl"), "w", encoding="utf-8") as hf:
            hf.write(json.dumps({"url": "https://skyway-trave.onrender.com:443", "input": "skyway-trave.onrender.com:443", "status_code": 200}) + "\n")
        _write_json(os.path.join(sd, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": 1})
        return True, [{"url": "https://skyway-trave.onrender.com", "status_code": 200}], urls

    with patch.object(pipe_mod, "run_subfinder", return_value=(True, [])), \
         patch("core.origin_recon.run_origin_recon", return_value={"is_behind_waf": True, "waf_provider": "Cloudflare", "verified_origins": []}), \
         patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
         patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
         patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://skyway-trave.onrender.com"], "third_party_urls": [], "excluded_count": 0}), \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", return_value=(True, [])), \
         patch.object(pipe_mod, "run_wapiti_dast", return_value=(True, [])), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://skyway-trave.onrender.com"]), \
         patch.object(pipe_mod, "run_nuclei", return_value=(True, [])), \
         patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
        out = pipe_mod.run_full_pipeline("skyway-trave.onrender.com", scan_id)

    assert out["status"] == "completed"
    with open(os.path.join(sdir, "ports.txt"), "r", encoding="utf-8") as pf:
        reconciled = [l.strip() for l in pf if l.strip()]
    assert reconciled == ["skyway-trave.onrender.com:443"]

    st = sess_mod.get_status(scan_id) or {}
    assert st["stats"]["open_ports_count"] == 1
    cp_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(sdir, "naabu", ["naabu_metadata.json", "ports.txt"])
    assert cp_ok is True


def test_legacy_pre_fix_spoofed_session_self_heals_on_resume(tmp_path, monkeypatch):
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session("skyway-trave.onrender.com")
    sdir = sess_mod.get_session_dir(scan_id)

    # Seed legacy pre-fix session: 944 ports in ports.txt, NO port_spoofing_detected in metadata, 0 active_urls
    with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as f:
        pass
    _write_json(os.path.join(sdir, "subfinder_metadata.json"), {"tool": "subfinder", "status": "completed", "valid_count": 0})
    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as f:
        for p in range(1, 945):
            f.write(f"skyway-trave.onrender.com:{p}\n")
    _write_json(
        os.path.join(sdir, "naabu_metadata.json"),
        {"tool": "naabu", "status": "completed", "scanned_ports_mode": "top-1000", "valid_count": 944},
    )
    with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as f:
        pass
    _write_json(os.path.join(sdir, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": 0})
    _write_json(os.path.join(sdir, "waf_bypass.json"), {"is_behind_waf": True, "waf_provider": "Cloudflare", "verified_origins": []})

    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "subfinder", "att_1", 1, "empty", ["subfinder_metadata.json", "subdomains.txt"], {"count": 0}
    )
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "naabu", "att_1", 1, "success", ["naabu_metadata.json", "ports.txt"], {"count": 944}
    )
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "httpx", "att_1", 1, "empty", ["httpx_metadata.json", "active_urls.txt"], {"count": 0}
    )

    called = {"subfinder": 0, "naabu": 0, "httpx": 0}

    def fake_sub(*args, **kwargs):
        called["subfinder"] += 1
        return True, []

    def fake_naabu(targets, sd, sid, **_kw):
        called["naabu"] += 1
        clean_ports = ["skyway-trave.onrender.com:80", "skyway-trave.onrender.com:443"]
        with open(os.path.join(sd, "ports.txt"), "w", encoding="utf-8") as f:
            for p in clean_ports:
                f.write(p + "\n")
        _write_json(os.path.join(sd, "naabu_metadata.json"), {"tool": "naabu", "status": "completed", "valid_count": 2, "port_spoofing_detected": False})
        return True, clean_ports

    def fake_httpx(sd, sid):
        called["httpx"] += 1
        urls = ["https://skyway-trave.onrender.com", "http://skyway-trave.onrender.com"]
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            for u in urls:
                f.write(u + "\n")
        _write_json(os.path.join(sd, "httpx_metadata.json"), {"tool": "httpx", "status": "completed", "live_service_count": 2})
        return True, [{"url": u, "status_code": 200} for u in urls], urls

    with patch.object(pipe_mod, "run_subfinder", side_effect=fake_sub), \
         patch.object(pipe_mod, "run_naabu", side_effect=fake_naabu), \
         patch.object(pipe_mod, "run_httpx", side_effect=fake_httpx), \
         patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": ["https://skyway-trave.onrender.com"], "third_party_urls": [], "excluded_count": 0}), \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", return_value=(True, [])), \
         patch.object(pipe_mod, "run_wapiti_dast", return_value=(True, [])), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://skyway-trave.onrender.com"]), \
         patch.object(pipe_mod, "run_nuclei", return_value=(True, [])), \
         patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[]):
        out = pipe_mod.run_full_pipeline("skyway-trave.onrender.com", scan_id, resume=True)

    assert out["status"] == "completed"
    assert called["subfinder"] == 0  # Subfinder checkpoint preserved
    assert called["naabu"] == 1      # Stale 944-port checkpoint invalidated & re-run
    assert called["httpx"] == 1      # Stale 0-URL checkpoint invalidated & re-run
    st = sess_mod.get_status(scan_id) or {}
    assert st["stats"]["open_ports_count"] == 2
    assert st["stats"]["live_urls_count"] == 2
