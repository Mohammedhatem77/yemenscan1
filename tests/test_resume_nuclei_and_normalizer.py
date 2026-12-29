"""Regression tests for Nuclei resume checkpoint preservation, Normalizer status accuracy,
and Kiterunner retry gating when Phase 3 is complete vs. in progress.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List
from unittest.mock import patch

import pytest

from core import pipeline as pipe_mod
from core import session as sess_mod
from core.scan_lifecycle import ExecutionManifestStore, acquire_owned_attempt


def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def _sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _seed_completed_session_with_partial_kiterunner(
    tmp_path,
    monkeypatch,
    *,
    domain: str = "example.com",
    include_nuclei_completed: bool = True,
    include_nuclei_batch_checkpoints: bool = False,
    prior_kr_endpoints: List[Dict[str, Any]] | None = None,
    prior_attempt_id: str = "att_1_prior",
    prior_fencing_token: int = 1,
) -> tuple[str, str, Dict[str, str]]:
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(tmp_path))
    scan_id = sess_mod.create_scan_session(domain)
    sdir = sess_mod.get_session_dir(scan_id)

    # Phase 1 & 2 completed artifacts
    with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"api.{domain}\n")
    _write_json(os.path.join(sdir, "subfinder_metadata.json"), {"status": "completed", "count": 1})

    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{domain}:443\n")
    _write_json(os.path.join(sdir, "naabu_metadata.json"), {"status": "completed", "count": 1})

    with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"https://{domain}\n")
    _write_json(os.path.join(sdir, "httpx_metadata.json"), {"status": "completed", "count": 1})

    # Partial Kiterunner
    _write_json(
        os.path.join(sdir, "kiterunner_metadata.json"),
        {"tool": "kiterunner", "status": "partial", "execution_status": "partial", "partial_execution": True, "timed_out": False},
    )
    _write_json(os.path.join(sdir, "api_endpoints.json"), list(prior_kr_endpoints or []))

    # Completed Wapiti
    wap_findings = [{"finding_id": "wap-1", "name": "Missing HSTS", "url": f"https://{domain}"}]
    _write_json(os.path.join(sdir, "wapiti_metadata.json"), {"tool": "wapiti", "status": "completed", "attempt_id": prior_attempt_id})
    _write_json(os.path.join(sdir, "wapiti_findings.json"), wap_findings)

    # Record checkpoints in manifest
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "subfinder", prior_attempt_id, prior_fencing_token, "success",
        ["subfinder_metadata.json", "subdomains.txt"], {"count": 1},
    )
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "naabu", prior_attempt_id, prior_fencing_token, "success",
        ["naabu_metadata.json", "ports.txt"], {"count": 1},
    )
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "httpx", prior_attempt_id, prior_fencing_token, "success",
        ["httpx_metadata.json", "active_urls.txt"], {"count": 1},
    )
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "wapiti", prior_attempt_id, prior_fencing_token, "success",
        ["wapiti_metadata.json", "wapiti_findings.json"], {"count": len(wap_findings)},
    )

    hashes: Dict[str, str] = {}
    if include_nuclei_completed:
        nuc_findings = [
            {
                "template_id": "nuc-info-1",
                "name": "Test Info Finding",
                "matched_at": f"https://{domain}",
                "severity": "info",
            }
        ]
        nuc_meta = {
            "tool": "nuclei",
            "status": "completed",
            "execution_evidence_complete": True,
            "eligible_templates_count": 100,
            "planned_templates_count": 80,
            "blocked_templates_count": 20,
            "submitted_templates_count": 80,
            "verified_executed_templates_count": 79,
            "verified_errored_templates_count": 1,
            "unverified_execution_templates_count": 0,
            "matched_templates_count": 1,
            "detected_findings_count": 1,
            "loaded_by_engine_aggregate": 80,
            "planned_pairs_count": 80,
            "submitted_pairs_count": 80,
            "unprocessed_batches_count": 0,
            "runtime_blocked_templates_count": 0,
            "total_errors_count": 1,
            "errors": ["minor timeout"],
            "attempt_id": prior_attempt_id,
            "fencing_token": prior_fencing_token,
        }
        nuc_meta_path = os.path.join(sdir, "nuclei_metadata.json")
        nuc_find_path = os.path.join(sdir, "nuclei_findings.json")
        _write_json(nuc_meta_path, nuc_meta)
        _write_json(nuc_find_path, nuc_findings)
        ExecutionManifestStore.record_stage_checkpoint(
            sdir, "nuclei", prior_attempt_id, prior_fencing_token, "success",
            ["nuclei_metadata.json", "nuclei_findings.json"], {"count": len(nuc_findings)},
        )
        hashes["nuclei_metadata.json"] = _sha256(nuc_meta_path)
        hashes["nuclei_findings.json"] = _sha256(nuc_find_path)

    if include_nuclei_batch_checkpoints:
        cp_dir = os.path.join(sdir, "nuclei_batch_checkpoints")
        os.makedirs(cp_dir, exist_ok=True)
        _write_json(
            os.path.join(cp_dir, "index.json"),
            {"completed_batches": 5, "total_batches": 10},
        )

    return scan_id, sdir, hashes


def _common_patches(domain: str = "example.com"):
    return (
        patch.object(pipe_mod, "load_scoped_urls", return_value={"in_scope_urls": [f"https://{domain}"], "third_party_urls": [], "excluded_count": 0}),
        patch.object(pipe_mod, "unify_and_save_vulnerabilities", return_value=[{"id": "u1", "effective_severity": "info"}]),
        patch("core.origin_recon.run_origin_recon", return_value={"is_behind_waf": False}),
    )


def test_resume_preserves_completed_nuclei_and_retries_only_kiterunner(tmp_path, monkeypatch):
    scan_id, sdir, orig_hashes = _seed_completed_session_with_partial_kiterunner(tmp_path, monkeypatch)

    # Acquire a new fenced attempt context to verify nuclei_execution_summary preservation
    ExecutionManifestStore.record_dispatch(
        session_dir=sdir,
        scan_id=scan_id,
        domain="example.com",
        task_id="task-resume-2",
        scan_profile="comprehensive",
        resume=True,
    )
    acquired, identity, lease, _ = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=sdir,
        task_id="task-resume-2",
        owner="pytest-worker",
        domain="example.com",
        ttl_seconds=120.0,
    )
    assert acquired and identity is not None and lease is not None

    called = {"kr": 0, "wap": 0, "nuc": 0}

    def fake_kr(urls, sd, sid):
        called["kr"] += 1
        _write_json(
            os.path.join(sd, "kiterunner_metadata.json"),
            {"tool": "kiterunner", "status": "completed", "execution_status": "completed", "partial_execution": False, "timed_out": False},
        )
        _write_json(os.path.join(sd, "api_endpoints.json"), [])
        return True, []

    def fake_wap(*args, **kwargs):
        called["wap"] += 1
        return True, []

    def fake_nuc(*args, **kwargs):
        called["nuc"] += 1
        return True, []

    p1, p2, p3 = _common_patches()
    try:
        with p1, p2, p3, \
             patch.object(pipe_mod, "run_kiterunner_or_api_probing", fake_kr), \
             patch.object(pipe_mod, "run_wapiti_dast", fake_wap), \
             patch.object(pipe_mod, "run_nuclei", fake_nuc):
            out = pipe_mod.run_full_pipeline(
                "example.com",
                scan_id,
                resume=True,
                attempt_context=identity,
                db_ingest_fn=(None, lambda *a, **kw: None),
            )
    finally:
        lease.release()

    assert called == {"kr": 1, "wap": 0, "nuc": 0}
    assert out["status"] == "completed"

    # Original Nuclei checkpoint artifacts must remain completely untouched on disk
    nuc_meta_path = os.path.join(sdir, "nuclei_metadata.json")
    nuc_find_path = os.path.join(sdir, "nuclei_findings.json")
    assert os.path.isfile(nuc_meta_path)
    assert os.path.isfile(nuc_find_path)
    assert _sha256(nuc_meta_path) == orig_hashes["nuclei_metadata.json"]
    assert _sha256(nuc_find_path) == orig_hashes["nuclei_findings.json"]

    final_st = sess_mod.get_status(scan_id)
    assert final_st["status"] == "completed"
    assert final_st["tool_statuses"]["nuclei"] == "success"
    assert final_st["tool_statuses"]["normalizer"] == "completed"

    # Attempt-scoped execution summary should be preserved in status.json and scan_metadata.json
    st_summary = final_st["stats"]["nuclei_execution_summary"]
    assert st_summary is not None
    assert st_summary["attempt_id"] == identity.attempt_id
    assert st_summary["verified_executed_templates_count"] == 79
    with open(os.path.join(sdir, "scan_metadata.json"), "r", encoding="utf-8") as mf:
        smeta = json.load(mf)
    assert smeta["nuclei_execution_summary"]["attempt_id"] == identity.attempt_id
    assert smeta["nuclei_execution_summary"]["planned_templates_count"] == 80


def test_normalizer_completed_when_only_kiterunner_remains_partial(tmp_path, monkeypatch):
    scan_id, sdir, orig_hashes = _seed_completed_session_with_partial_kiterunner(tmp_path, monkeypatch)

    called = {"kr": 0, "nuc": 0}

    def fake_kr_still_partial(urls, sd, sid):
        called["kr"] += 1
        _write_json(
            os.path.join(sd, "kiterunner_metadata.json"),
            {"tool": "kiterunner", "status": "partial", "execution_status": "partial", "partial_execution": True, "timed_out": False},
        )
        _write_json(os.path.join(sd, "api_endpoints.json"), [])
        return True, []

    def fake_nuc(*args, **kwargs):
        called["nuc"] += 1
        return True, []

    p1, p2, p3 = _common_patches()
    with p1, p2, p3, \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", fake_kr_still_partial), \
         patch.object(pipe_mod, "run_nuclei", fake_nuc):
        out = pipe_mod.run_full_pipeline("example.com", scan_id, resume=True)

    assert called == {"kr": 1, "nuc": 0}
    assert out["status"] == "partial"
    assert _sha256(os.path.join(sdir, "nuclei_metadata.json")) == orig_hashes["nuclei_metadata.json"]
    assert _sha256(os.path.join(sdir, "nuclei_findings.json")) == orig_hashes["nuclei_findings.json"]

    final_st = sess_mod.get_status(scan_id)
    assert final_st["status"] == "partial"
    assert final_st["tool_statuses"]["kiterunner"] == "partial"
    assert final_st["tool_statuses"]["nuclei"] == "success"
    assert final_st["tool_statuses"]["normalizer"] == "completed"


def test_normalizer_stays_partial_when_nuclei_itself_is_incomplete(tmp_path, monkeypatch):
    scan_id, sdir, _ = _seed_completed_session_with_partial_kiterunner(
        tmp_path, monkeypatch, include_nuclei_completed=False
    )
    # Mark Kiterunner completed so only Nuclei is partial
    _write_json(
        os.path.join(sdir, "kiterunner_metadata.json"),
        {"tool": "kiterunner", "status": "completed", "execution_status": "completed", "partial_execution": False, "timed_out": False},
    )

    def fake_nuc_partial(sd, sid, **kwargs):
        _write_json(
            os.path.join(sd, "nuclei_metadata.json"),
            {"tool": "nuclei", "status": "partial_success", "execution_evidence_complete": False},
        )
        return False, [{"template_id": "nuc-1", "matched_at": "https://example.com", "severity": "info"}]

    p1, p2, p3 = _common_patches()
    with p1, p2, p3, \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://example.com"]), \
         patch.object(pipe_mod, "run_nuclei", fake_nuc_partial):
        out = pipe_mod.run_full_pipeline("example.com", scan_id, resume=True)

    assert out["status"] == "partial"
    final_st = sess_mod.get_status(scan_id)
    assert final_st["tool_statuses"]["nuclei"] == "partial"
    assert final_st["tool_statuses"]["normalizer"] == "partial"


def test_kiterunner_not_retried_when_phase3_midway_batch_checkpoints_exist(tmp_path, monkeypatch):
    scan_id, sdir, _ = _seed_completed_session_with_partial_kiterunner(
        tmp_path,
        monkeypatch,
        include_nuclei_completed=False,
        include_nuclei_batch_checkpoints=True,
    )
    idx_path = os.path.join(sdir, "nuclei_batch_checkpoints", "index.json")
    assert os.path.isfile(idx_path)

    called = {"kr": 0, "nuc": 0, "nuc_resume": None}

    def fake_kr(*args, **kwargs):
        called["kr"] += 1
        return True, []

    def fake_nuc(sd, sid, **kwargs):
        called["nuc"] += 1
        called["nuc_resume"] = kwargs.get("resume")
        assert os.path.isfile(idx_path), "nuclei_batch_checkpoints/index.json must be preserved on resume"
        return True, [{"template_id": "nuc-1", "matched_at": "https://example.com", "severity": "info"}]

    p1, p2, p3 = _common_patches()
    with p1, p2, p3, \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", fake_kr), \
         patch.object(pipe_mod, "run_nuclei", fake_nuc):
        out = pipe_mod.run_full_pipeline("example.com", scan_id, resume=True)

    assert called["kr"] == 0
    assert called["nuc"] == 1
    assert called["nuc_resume"] is True
    assert os.path.isfile(idx_path)
    assert out["status"] == "partial"
    final_st = sess_mod.get_status(scan_id)
    assert final_st["tool_statuses"]["kiterunner"] == "partial"
    assert final_st["tool_statuses"]["nuclei"] == "success"
    assert final_st["tool_statuses"]["normalizer"] == "completed"


def test_kiterunner_new_endpoints_trigger_phase3_rerun(tmp_path, monkeypatch):
    scan_id, sdir, _ = _seed_completed_session_with_partial_kiterunner(
        tmp_path,
        monkeypatch,
        include_nuclei_completed=True,
        prior_kr_endpoints=[],
    )

    called = {"kr": 0, "wap": 0, "nuc": 0, "wap_resume": None, "nuc_resume": None}

    def fake_kr_new_ep(urls, sd, sid):
        called["kr"] += 1
        eps = [{"url": "https://example.com/api/v1/orders", "method": "GET"}]
        _write_json(
            os.path.join(sd, "kiterunner_metadata.json"),
            {"tool": "kiterunner", "status": "completed", "execution_status": "completed", "partial_execution": False, "timed_out": False},
        )
        _write_json(os.path.join(sd, "api_endpoints.json"), eps)
        return True, eps

    def fake_wap(sd, sid, urls, **kwargs):
        called["wap"] += 1
        called["wap_resume"] = kwargs.get("resume")
        return True, [{"finding_id": "wap-2", "name": "Missing CSP", "url": "https://example.com/api/v1/orders"}]

    def fake_nuc(sd, sid, **kwargs):
        called["nuc"] += 1
        called["nuc_resume"] = kwargs.get("resume")
        return True, [{"template_id": "nuc-2", "matched_at": "https://example.com/api/v1/orders", "severity": "info"}]

    p1, p2, p3 = _common_patches()
    with p1, p2, p3, \
         patch.object(pipe_mod, "run_kiterunner_or_api_probing", fake_kr_new_ep), \
         patch.object(pipe_mod, "run_wapiti_dast", fake_wap), \
         patch.object(pipe_mod, "run_nuclei", fake_nuc), \
         patch.object(pipe_mod, "prepare_nuclei_targets", return_value=["https://example.com"]):
        out = pipe_mod.run_full_pipeline("example.com", scan_id, resume=True)

    assert called["kr"] == 1
    assert called["wap"] == 1
    assert called["nuc"] == 1
    assert called["wap_resume"] is False
    assert called["nuc_resume"] is False
    assert out["status"] == "completed"
    final_st = sess_mod.get_status(scan_id)
    assert final_st["tool_statuses"]["kiterunner"] == "success"
    assert final_st["tool_statuses"]["normalizer"] == "completed"
