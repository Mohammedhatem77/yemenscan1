"""Task 04.2 — Targeted unit tests for DAST metadata integrity & source provenance."""

from __future__ import annotations

import json
import os
import tempfile
from unittest.mock import patch

import pytest

from core.dast_readiness import DastInputCollector, DastInputContext
from core.sequential_execution_planner import (
    PlanIntegrityError,
    SequentialAssetCollector,
    SequentialExecutionPlan,
)

_PUBLIC_EXEC_CTX = {
    "authorization_mode": "public",
    "network_mode": None,
    "effective_host": "app.example.com",
}


def _sanitize(raw_ctx: DastInputContext) -> DastInputContext:
    return SequentialAssetCollector._sanitize_dast_context(
        raw_dast_ctx=raw_ctx,
        protected_input_store=None,
        sensitive_unready=[],
        sensitive_dast_refs={},
    )


def test_ac01_ac05_mutating_rejections_preserved_and_redacted():
    with tempfile.TemporaryDirectory() as sdir, patch(
        "core.session.get_session_execution_context", return_value=_PUBLIC_EXEC_CTX
    ):
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as fh:
            json.dump([
                {
                    "url": "https://app.example.com/api/users/42?token=SECRET_KITERUNNER_TOKEN",
                    "method": "DELETE",
                    "classification": "Uncertain",
                }
            ], fh)
        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as fh:
            json.dump({
                "inputs": [
                    {
                        "url": "https://app.example.com/api/orders?api_key=SECRET_WAPITI_KEY",
                        "method": "PUT",
                        "discovery_source": "wapiti_swagger",
                    }
                ]
            }, fh)

        raw = DastInputCollector.from_sequential_session(
            session_dir=sdir,
            authorized_scopes=["app.example.com"],
            target_domain="app.example.com",
            verify_lab_network=False,
        )
        assert len(raw.rejected_mutating_methods) == 2
        clean = _sanitize(raw)
        summary = clean.to_summary_dict()
        assert summary["rejected_mutating_methods_count"] == 2
        assert {m["method"] for m in clean.rejected_mutating_methods} == {"DELETE", "PUT"}
        blob = json.dumps(clean.rejected_mutating_methods)
        assert "SECRET_KITERUNNER_TOKEN" not in blob
        assert "SECRET_WAPITI_KEY" not in blob
        assert "REDACTED" in blob


def test_ac02_ac03_ac04_empty_file_vs_contributing_source_and_unique_counts():
    with tempfile.TemporaryDirectory() as sdir, patch(
        "core.session.get_session_execution_context", return_value=_PUBLIC_EXEC_CTX
    ):
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"url": "https://app.example.com/", "method": "GET"}) + "\n")
        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as fh:
            json.dump({"inputs": []}, fh)

        inv_empty = SequentialAssetCollector.from_session_dir(
            session_dir=sdir,
            target="app.example.com",
            authorized_scopes=["app.example.com"],
        )
        assert inv_empty.tool_sources_present["wapiti"] is True
        empty_sum = inv_empty.dast_context.to_summary_dict()
        assert empty_sum["total_valid_in_scope"] == 1
        assert empty_sum["sources_summary"] == {"httpx": 1}
        assert "wapiti_crawl" not in empty_sum["sources_summary"]
        assert "wapiti_crawl" not in empty_sum["source_observations"]

        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as fh:
            json.dump({
                "inputs": [
                    {"url": "https://app.example.com/", "method": "GET", "discovery_source": "wapiti_crawl"},
                    {
                        "url": "https://app.example.com/b2b/v2/orders",
                        "method": "POST",
                        "body": '{"orderLinesData":[]}',
                        "discovery_source": "wapiti_swagger",
                    },
                ]
            }, fh)
        inv_contrib = SequentialAssetCollector.from_session_dir(
            session_dir=sdir,
            target="app.example.com",
            authorized_scopes=["app.example.com"],
        )
        s = inv_contrib.dast_context.to_summary_dict()
        assert s["total_valid_in_scope"] == 2
        assert sum(s["sources_summary"].values()) == 2
        assert s["sources_summary"] == {"httpx": 1, "wapiti_swagger": 1}
        assert s["source_observations"] == {"httpx": 1, "wapiti_crawl": 1, "wapiti_swagger": 1}
        assert sum(s["source_observations"].values()) == 3


def test_ac04_multi_source_attribution_with_url_textual_variants():
    with tempfile.TemporaryDirectory() as sdir, patch(
        "core.session.get_session_execution_context", return_value=_PUBLIC_EXEC_CTX
    ):
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as fh:
            # Record 1: root without trailing slash; Record 2: uppercase scheme/host variant
            fh.write(json.dumps({"url": "https://app.example.com", "method": "GET"}) + "\n")
            fh.write(json.dumps({"url": "HTTPS://APP.EXAMPLE.COM/api/products/1", "method": "GET"}) + "\n")
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as fh:
            json.dump([
                {"url": "https://app.example.com/api/orders", "method": "GET", "classification": "Confirmed"}
            ], fh)
        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as fh:
            json.dump({
                "inputs": [
                    # Trailing-slash variant of record 1 + exact duplicate of /api/orders
                    {"url": "https://app.example.com/", "method": "GET", "discovery_source": "wapiti_crawl"},
                    {"url": "https://app.example.com/api/orders", "method": "GET", "discovery_source": "wapiti_crawl"},
                    # Lowercase scheme/host duplicate of record 2
                    {"url": "https://app.example.com/api/products/1", "method": "GET", "discovery_source": "wapiti_crawl"},
                ]
            }, fh)

        raw = DastInputCollector.from_sequential_session(
            session_dir=sdir,
            authorized_scopes=["app.example.com"],
            target_domain="app.example.com",
            verify_lab_network=False,
        )
        clean = _sanitize(raw)
        s = clean.to_summary_dict()
        # seen_keys semantics unchanged: 5 distinct raw keys ingested, zero extra duplicates
        assert s["total_valid_in_scope"] == 5
        assert sum(s["sources_summary"].values()) == 5
        assert s["sources_summary"] == {"httpx": 2, "kiterunner": 1, "wapiti_crawl": 2}
        # Every observation attributed to the exact normalized record, no collision or inflation
        assert s["source_observations"] == {"httpx": 2, "kiterunner": 1, "wapiti_crawl": 3}
        assert sum(s["source_observations"].values()) == 6
        products_obs = [
            clean.record_observed_sources.get(id(r))
            for r in clean.records
            if r.url == "https://app.example.com/api/products/1"
        ]
        assert len(products_obs) == 2
        assert {src for obs in products_obs for src in (obs or set())} == {"httpx", "wapiti_crawl"}
        rec_obs = {
            r.url: clean.record_observed_sources.get(id(r))
            for r in clean.records
            if r.url != "https://app.example.com/api/products/1"
        }
        assert rec_obs["https://app.example.com/api/orders"] == {"kiterunner", "wapiti_crawl"}


def test_ac04_two_sources_observe_both_keys_with_the_same_normalized_url():
    urls = ["https://app.example.com", "https://app.example.com/"]
    with tempfile.TemporaryDirectory() as sdir, patch(
        "core.session.get_session_execution_context", return_value=_PUBLIC_EXEC_CTX
    ), patch("core.dast_readiness.is_host_authorized_for_session_assets", return_value=(True, None)):
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as fh:
            for url in urls:
                fh.write(json.dumps({"url": url, "method": "GET"}) + "\n")
        with open(os.path.join(sdir, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as fh:
            # Reverse the order and repeat one observation to check counting.
            json.dump({"inputs": [
                {"url": url, "method": "GET", "discovery_source": "wapiti_crawl"}
                for url in (urls[1], urls[0], urls[1])
            ]}, fh)
        raw = DastInputCollector.from_sequential_session(
            session_dir=sdir,
            authorized_scopes=["app.example.com"],
            target_domain="app.example.com",
            verify_lab_network=False,
        )
        for ctx in (raw, _sanitize(raw)):
            assert len(ctx.records) == 2
            assert ctx.records[0].url == ctx.records[1].url
            assert ctx.sources_summary == {"httpx": 2}
            assert ctx.source_observations == {"httpx": 2, "wapiti_crawl": 2}
            for rec in ctx.records:
                assert ctx.record_observed_sources[id(rec)] == {"httpx", "wapiti_crawl"}


def test_ac05_invalid_url_parse_failure_never_leaks_secret():
    secret = "SECRET_INVALID_URL_TOKEN_987"
    bad_url = f"https://[broken-ipv6/api/users?token={secret}"
    with tempfile.TemporaryDirectory() as sdir, patch(
        "core.session.get_session_execution_context", return_value=_PUBLIC_EXEC_CTX
    ):
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as fh:
            json.dump([
                {"url": bad_url, "method": "DELETE", "classification": "Uncertain"},
                {"url": f"http://[bad-host/items?password={secret}", "method": "GET"},
                {"url": f"http://[bad-host/items/{secret}", "method": "GET"},
            ], fh)
        raw = DastInputCollector.from_sequential_session(
            session_dir=sdir,
            authorized_scopes=["app.example.com"],
            target_domain="app.example.com",
            verify_lab_network=False,
        )
        clean = _sanitize(raw)
        assert len(clean.rejected_invalid) == 2
        assert len(clean.rejected_mutating_methods) == 1
        for item in clean.rejected_invalid + clean.rejected_mutating_methods:
            assert item["url"] == "[REDACTED_INVALID_URL]"
            assert secret not in item.get("reason", "")
        blob = json.dumps(clean.to_summary_dict() | {
            "invalid": clean.rejected_invalid,
            "mut": clean.rejected_mutating_methods,
            "oos": clean.rejected_out_of_scope,
        })
        assert secret not in blob
        assert "REDACTED" in blob


def test_ac06_portable_legacy_manifest_hash_verification():
    plan = SequentialExecutionPlan(
        scan_job_id="scan_synthetic_legacy",
        repository_version_id="ver_synthetic_1",
        upstream_templates_version="v10.5.1",
        upstream_templates_commit="abc123",
        repository_status="active",
        repository_snapshot_hash="snap_hash_1",
        snapshot_verified=True,
        classification_policy_version="v1.2.0",
        nuclei_engine_version="v3.11.1",
        nuclei_image_digest="sha256:deadbeef",
        nuclei_docker_image="projectdiscovery/nuclei:v3.11.1",
        authorized_target_scope={"primary_target": "app.example.com", "authorized_scopes": ["app.example.com"]},
        compatible_targets_and_inputs={
            "dast_input_summary": {
                "total_valid_in_scope": 1,
                "sources_summary": {"httpx": 1},
                "rejected_mutating_methods_count": 0,
            },
            "tool_sources_present": {"httpx": True},
        },
        execution_requirements={"headless_available": True},
        execution_permitted=True,
        staging_blocked=False,
        coverage_statistics={"unique_planned_templates_count": 0},
        planned_templates=[],
        planned_execution_groups=[],
        blocked_templates=[],
    ).finalize()

    legacy_payload = plan.to_manifest_dict()
    assert "source_observations" not in legacy_payload["compatible_targets_and_inputs"]["dast_input_summary"]

    with tempfile.TemporaryDirectory() as sdir:
        mpath = os.path.join(sdir, "nuclei_execution_manifest.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(legacy_payload, fh)
        loaded = SequentialExecutionPlan.load_manifest(mpath)
        assert loaded.manifest_hash == loaded.compute_manifest_hash()

        tampered = dict(legacy_payload)
        tampered["compatible_targets_and_inputs"] = {
            "dast_input_summary": {"total_valid_in_scope": 99}
        }
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(tampered, fh)
        with pytest.raises(PlanIntegrityError):
            SequentialExecutionPlan.load_manifest(mpath)
