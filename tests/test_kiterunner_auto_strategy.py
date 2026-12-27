"""
Targeted Acceptance & Regression Test Suite for Kiterunner Final Automatic
Execution Strategy, Strict Stage-Wide Budgeting, Independent Batch Fault Isolation,
Per-Origin Quarantine Propagation, and Telemetry/Contract Consistency.

Strictly covers Kiterunner orchestration & runner budget enforcement only.
All tests run locally with deterministic mocks plus one limited isolated Docker
lab acceptance test on `yemenscan_lab_net` using `yemscan/kiterunner:v1.0.2-yemscan6`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.execution_engine import run_tool_in_session
from core.standalone_tools.kiterunner_standalone import run_standalone_kiterunner
from core.runner import run_docker_tool
from core.stage2_web_probing import (
    _StageBudgetTracker,
    _classify_kiterunner_batch_failure,
    _extract_quarantined_origins,
    _normalize_origin_key,
    run_kiterunner_or_api_probing,
)

_VERIFIED_IMAGE_BUILD = {
    "verified_image_patches": ["yemscan6-unified-stable"],
    "build_verification_status": "verified_manifest_binary_and_runtime",
    "build_provenance": {
        "verified_build_variant": "yemscan6",
        "companion_wordlist_verified": True,
        "patch_hash_matched": True,
    },
    "companion_wordlist_verified": True,
}


def _healthy_kr_stderr(p1_done: int = 2090, p1_total: int = 2090, p2_done: int = 297, p2_total: int = 297, results: int = 1) -> str:
    lines = [f"100% |██████████| ({p1_done}/{p1_total}, 50 it/s)"]
    if p2_total > 0:
        lines.append(json.dumps({
            "level": "info",
            "routes": results,
            "targets": 1,
            "time": "2026-12-09T12:00:00Z",
            "message": "finished quick scan",
        }))
        lines.append(f"100% |██████████| ({p2_done}/{p2_total}, 50 it/s)")
    lines.append(json.dumps({
        "level": "info",
        "routes": results,
        "targets": 1,
        "time": "2026-12-09T12:00:00Z",
        "message": "scan complete",
    }))
    return "\n".join(lines)


def _json_line(method: str, target: str, path: str, status: int = 200, length: int = 84) -> str:
    return json.dumps({
        "time": "2026-12-09T12:00:00Z",
        "method": method,
        "target": target,
        "path": path,
        "uri": f"{target.rstrip('/')}{path}",
        "status": status,
        "length": length,
        "words": 4,
        "lines": 1,
        "headers": {"content-type": "application/json"},
        "body": '{"ok":true}',
    })


class _FastLocalMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/api/v1/health":
            payload = b'{"status":"healthy","service":"auto-strategy-test"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif p == "/api/v1/orders":
            payload = b'{"orders":[{"id":1,"total":42}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif p == "/swagger.json":
            payload = b'{"openapi":"3.0.1","info":{"title":"Lab","version":"1"},"paths":{}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            payload = b'{"error":"not found"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


class TestKiterunnerAutoStrategy(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kr_auto_strategy_")
        self.scan_id = "kr_auto_test_scan"
        self._base_env = {
            "YEMENSCAN_ENV": "development",
            "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
            "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "3600",
            "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "15",
            "YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS": "120",
            "YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS": "0",
            "YEMENSCAN_KR_ASSET_BATCH_SIZE": "20",
        }

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _start_ephemeral_server(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _FastLocalMockHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    def _read_batch_targets(self, args_list):
        for a in args_list:
            m = re.match(r"^/data/([^\s]+)$", str(a))
            if m:
                fpath = os.path.join(self.test_dir, m.group(1))
                if os.path.exists(fpath):
                    with open(fpath, "r", encoding="utf-8") as bf:
                        return [ln.strip() for ln in bf.read().splitlines() if ln.strip()]
        return []

    def _run_with_mock_docker(
        self,
        targets,
        handler_fn,
        extra_env=None,
        custom_wordlist=None,
        monotonic_fn=None,
    ):
        """Invoke run_kiterunner_or_api_probing with real-signature run_docker_tool replacement."""
        env = dict(self._base_env)
        if extra_env:
            env.update(extra_env)
        with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": self.scan_id, "target_domain": "127.0.0.1"}, sf)

        calls = []

        def _fake_docker(
            image,
            args,
            volume_dir,
            timeout=45,
            container_mount="/data",
            extra_volumes=None,
            scan_id=None,
            extra_hosts=None,
            retries=0,
            idle_timeout=None,
            network_mode=None,
            exec_meta=None,
            enforce_timeout=False,
            total_budget_seconds=None,
        ):
            rec = {
                "image": image,
                "args": list(args),
                "timeout": timeout,
                "retries": retries,
                "enforce_timeout": enforce_timeout,
                "total_budget_seconds": total_budget_seconds,
                "batch_targets": self._read_batch_targets(args),
            }
            calls.append(rec)
            ok, out, meta_update = handler_fn(len(calls) - 1, rec)
            if isinstance(exec_meta, dict) and isinstance(meta_update, dict):
                exec_meta.update(meta_update)
            return ok, out

        patches = [
            patch.dict(os.environ, env, clear=False),
            patch("core.stage2_web_probing.run_docker_tool", new=_fake_docker),
            patch("core.stage2_web_probing._verify_kiterunner_image_build", return_value=dict(_VERIFIED_IMAGE_BUILD)),
            patch("core.stage2_web_probing.update_status"),
            patch("core.stage2_web_probing.is_scan_cancelled", return_value=False),
        ]
        if monotonic_fn is not None:
            patches.append(patch("core.stage2_web_probing.time.monotonic", side_effect=monotonic_fn))

        for p in patches:
            p.start()
        try:
            ok, eps = run_kiterunner_or_api_probing(
                targets, self.test_dir, self.scan_id, custom_wordlist=custom_wordlist
            )
        finally:
            for p in reversed(patches):
                p.stop()

        meta_path = os.path.join(self.test_dir, "kiterunner_metadata.json")
        meta = json.load(open(meta_path, "r", encoding="utf-8")) if os.path.exists(meta_path) else {}
        return ok, eps, meta, calls

    # ------------------------------------------------------------------
    # Test 01 & 02: Default auto_progressive sequence & order
    # ------------------------------------------------------------------
    def test_01_02_default_auto_progressive_sequence_without_env_override(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                args_str = " ".join(rec["args"])
                if idx == 0:
                    self.assertNotIn("--kitebuilder-full-scan", args_str)
                    self.assertIn("routes-small.kite", args_str)
                    return True, _json_line("GET", origin, "/api/v1/health"), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 1.2,
                        "stderr": _healthy_kr_stderr(results=1),
                    }
                if idx == 1:
                    self.assertIn("yemscan-modern-rest.kite", args_str)
                    self.assertIn("--kitebuilder-full-scan", args_str)
                    return True, _json_line("GET", origin, "/swagger.json", length=71), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.4,
                        "stderr": _healthy_kr_stderr(p1_done=117, p1_total=117, p2_done=0, p2_total=0, results=1),
                    }
                if idx == 2:
                    self.assertIn("--kitebuilder-full-scan", args_str)
                    self.assertIn("routes-small.kite", args_str)
                    return True, _json_line("GET", origin, "/api/v1/orders", length=99), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 2.0,
                        "stderr": _healthy_kr_stderr(p1_done=35895, p1_total=35895, p2_done=0, p2_total=0, results=1),
                    }
                self.fail(f"Unexpected extra docker invocation #{idx}: {args_str}")

            old_val = os.environ.pop("YEMENSCAN_KR_PRIMARY_FULL_SCAN", None)
            try:
                ok, eps, meta, calls = self._run_with_mock_docker([origin], handler)
            finally:
                if old_val is not None:
                    os.environ["YEMENSCAN_KR_PRIMARY_FULL_SCAN"] = old_val

            self.assertTrue(ok)
            self.assertEqual(len(calls), 3)
            self.assertEqual(meta["strategy_mode"], "auto_progressive")
            self.assertTrue(meta["base_coverage_complete"])
            self.assertTrue(meta["extended_coverage_complete"])
            self.assertTrue(meta["coverage_complete"])
            self.assertEqual(
                meta["pass_summary"]["executed_passes"],
                ["primary", "companion_modern_rest", "primary_full_scan_extension"],
            )
            self.assertEqual(meta["pass_summary"]["remaining_passes"], [])
            self.assertEqual(len(eps), 3)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 03: No fake native incremental resume & explicit overlap math
    # ------------------------------------------------------------------
    def test_03_no_native_incremental_resume_and_overlap_accounting(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                if idx == 0:
                    return True, _json_line("GET", origin, "/api/v1/health"), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.5,
                        "stderr": _healthy_kr_stderr(2090, 2090, 297, 297, results=1),
                    }
                if idx == 1:
                    return True, "", {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.3,
                        "stderr": _healthy_kr_stderr(117, 117, 0, 0, results=0),
                    }
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 1.1,
                    "stderr": _healthy_kr_stderr(35895, 35895, 0, 0, results=0),
                }

            ok, _, meta, _ = self._run_with_mock_docker([origin], handler)
            self.assertTrue(ok)
            ce = meta["coverage_extension"]
            self.assertFalse(ce["native_incremental_resume_supported"])
            self.assertEqual(ce["strategy"], "telemetry_gated_full_scan_extension")
            self.assertEqual(ce["estimated_overlap_requests"], 2387)
            ea = meta["execution_accounting"]
            self.assertEqual(ea["estimated_overlap_operations"], 2387)
            self.assertEqual(ea["unique_planned_operations_estimate"], ea["planned_operations"] - 2387)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 04: Extension skipped on Primary quarantine
    # ------------------------------------------------------------------
    def test_04_extension_skipped_when_primary_quarantined(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                q_line = json.dumps({
                    "level": "warn",
                    "target": origin,
                    "reason": "consecutive_hits",
                    "message": "target quarantined due to consecutive errors",
                })
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 1.0,
                    "stderr": "\n".join([
                        " 50% |█████     | (1045/2090, 20 it/s)",
                        q_line,
                    ]),
                }

            ok, _, meta, calls = self._run_with_mock_docker([origin], handler)
            self.assertTrue(ok)
            self.assertEqual(meta["execution_status"], "partial")
            self.assertEqual(len(calls), 1)
            self.assertFalse(meta["base_coverage_complete"])
            self.assertFalse(meta["extended_coverage_complete"])
            self.assertFalse(meta["coverage_complete"])
            self.assertFalse(meta["coverage_extension"]["executed"])
            self.assertEqual(meta["coverage_extension"]["skip_reason"], "all_targets_quarantined")
            self.assertIn(origin, meta["batch_execution"]["quarantined_origins"])
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 05: Extension skipped when remaining budget < min threshold
    # ------------------------------------------------------------------
    def test_05_extension_skipped_when_budget_below_threshold(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                if idx == 0:
                    return True, _json_line("GET", origin, "/api/v1/health"), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.5,
                        "stderr": _healthy_kr_stderr(),
                    }
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.2,
                    "stderr": _healthy_kr_stderr(117, 117, 0, 0, results=0),
                }

            ok, _, meta, calls = self._run_with_mock_docker(
                [origin],
                handler,
                extra_env={
                    "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "120",
                    "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "15",
                    "YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS": "120",
                },
            )
            self.assertTrue(ok)
            # Usable budget 105s < 120s min threshold -> Primary + Companion run, Extension skipped
            self.assertEqual(len(calls), 2)
            self.assertTrue(meta["base_coverage_complete"])
            self.assertFalse(meta["extended_coverage_complete"])
            self.assertFalse(meta["coverage_extension"]["executed"])
            self.assertIn("insufficient_remaining_budget", meta["coverage_extension"]["skip_reason"])
            self.assertEqual(meta["execution_status"], "completed")
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 06: Single-batch strict budget never clamped up to 30s floor
    # ------------------------------------------------------------------
    def test_06_single_batch_strict_budget_no_30s_floor(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.1,
                    "stderr": _healthy_kr_stderr(results=0),
                }

            ok, _, meta, calls = self._run_with_mock_docker(
                [origin],
                handler,
                extra_env={
                    # 24s total - 25% capped reserve (6s) = 18s usable (< 30s old floor)
                    "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "24",
                    "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "15",
                },
            )
            self.assertTrue(ok)
            self.assertGreaterEqual(len(calls), 1)
            self.assertLessEqual(calls[0]["timeout"], 18)
            self.assertEqual(calls[0]["total_budget_seconds"], float(calls[0]["timeout"]))
            self.assertTrue(calls[0]["enforce_timeout"])
            self.assertEqual(meta["budget_summary"]["reserve_seconds"], 6.0)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 07: Multi-batch budget depletion stops remaining batches & records unscanned
    # ------------------------------------------------------------------
    def test_07_multi_batch_budget_exhaustion_records_unscanned(self):
        srv, origin1 = self._start_ephemeral_server()
        try:
            origin2 = f"http://localhost:{srv.server_address[1]}"
            tracker_clock = [1000.0]

            def _mono():
                return tracker_clock[0]

            def handler(idx, rec):
                # Consume 22 seconds during batch 1 -> remaining total 3s <= 6.25s capped reserve
                tracker_clock[0] += 22.0
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 22.0,
                    "stderr": _healthy_kr_stderr(results=0),
                }

            ok, _, meta, calls = self._run_with_mock_docker(
                [origin1, origin2],
                handler,
                extra_env={
                    "YEMENSCAN_KR_ASSET_BATCH_SIZE": "1",
                    "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "25",
                    "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "15",
                },
                monotonic_fn=_mono,
            )

            self.assertTrue(ok)
            self.assertEqual(len(calls), 1)
            self.assertTrue(meta["budget_summary"]["budget_exhausted"])
            self.assertGreaterEqual(meta["budget_summary"]["unscanned_due_to_budget_count"], 1)
            self.assertFalse(meta["base_coverage_complete"])
            self.assertTrue(meta["partial_execution"])
            self.assertTrue(
                any(x.get("stage") == "budget_guard" and x.get("url") == origin2 for x in meta["input_coverage"]["excluded_targets"])
            )
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 08: _invoke_kr_docker skips retry when remaining budget exhausted
    # ------------------------------------------------------------------
    def test_08_invoke_kr_docker_skips_retry_when_budget_exhausted(self):
        srv, origin = self._start_ephemeral_server()
        try:
            tracker_clock = [500.0]

            def _mono():
                return tracker_clock[0]

            def handler(idx, rec):
                # Usable budget is 22s (total=28, reserve=6). First call uses 20s -> 2s left < 5s min retry.
                tracker_clock[0] += 20.0
                return False, "connection error", {
                    "timed_out": False, "cancelled": False, "return_code": 1, "elapsed_seconds": 20.0,
                    "stderr": "dial tcp: connection refused",
                }

            ok, _, meta, calls = self._run_with_mock_docker(
                [origin],
                handler,
                extra_env={
                    "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "28",
                    "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "6",
                },
                monotonic_fn=_mono,
            )

            self.assertFalse(ok)
            self.assertEqual(len(calls), 1)
            self.assertEqual(meta["budget_summary"]["retries_skipped_for_budget"], 1)
            self.assertEqual(meta["budget_summary"]["retries_attempted"], 0)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 09: _StageBudgetTracker reserve & edge behavior
    # ------------------------------------------------------------------
    def test_09_stage_budget_tracker_reserve_capping_and_allocation(self):
        t = _StageBudgetTracker(10.0, reserve_seconds=15.0, start_monotonic=100.0)
        self.assertEqual(t.reserve_seconds, 2.5)
        self.assertEqual(t.allocate_timeout(300, min_required=1, now_monotonic=100.0), 7)
        self.assertIsNone(t.allocate_timeout(300, min_required=1, now_monotonic=108.0))
        self.assertTrue(t.budget_exhausted)

    # ------------------------------------------------------------------
    # Test 10: Batch-local failure isolation (Batch 1 fails, Batch 2 succeeds)
    # ------------------------------------------------------------------
    def test_10_batch_local_failure_does_not_abort_healthy_sibling_batch(self):
        srv, origin1 = self._start_ephemeral_server()
        try:
            origin2 = f"http://localhost:{srv.server_address[1]}"

            def handler(idx, rec):
                args_str = " ".join(rec["args"])
                targets_in_batch = rec["batch_targets"]
                if idx == 0:
                    self.assertEqual(targets_in_batch, [origin1])
                    return False, _json_line("GET", origin1, "/api/v1/health"), {
                        "timed_out": True, "cancelled": False, "return_code": None, "elapsed_seconds": 10.0,
                        "stderr": " 45% |████      | (940/2090, 20 it/s)",
                    }
                if idx == 1:
                    self.assertEqual(targets_in_batch, [origin2])
                    return True, _json_line("GET", origin2, "/api/v1/orders", length=99), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 1.0,
                        "stderr": _healthy_kr_stderr(results=1),
                    }
                if "yemscan-modern-rest.kite" in args_str:
                    self.assertEqual(targets_in_batch, [origin2])
                    return True, _json_line("GET", origin2, "/swagger.json", length=71), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.4,
                        "stderr": _healthy_kr_stderr(117, 117, 0, 0, results=1),
                    }
                if "--kitebuilder-full-scan" in args_str and "routes-small.kite" in args_str:
                    self.assertEqual(targets_in_batch, [origin2])
                    return True, "", {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 1.2,
                        "stderr": _healthy_kr_stderr(35895, 35895, 0, 0, results=0),
                    }
                self.fail(f"Unexpected call #{idx}: {args_str}")

            ok, eps, meta, _ = self._run_with_mock_docker(
                [origin1, origin2],
                handler,
                extra_env={"YEMENSCAN_KR_ASSET_BATCH_SIZE": "1"},
            )
            self.assertTrue(ok)
            self.assertEqual(meta["execution_status"], "partial")
            self.assertFalse(meta["base_coverage_complete"])
            self.assertFalse(meta["extended_coverage_complete"])
            be = meta["batch_execution"]
            self.assertEqual(be["total_batches_planned"], 2)
            self.assertEqual(be["batches_executed"], 2)
            self.assertEqual(be["succeeded_batches"], 1)
            self.assertEqual(be["failed_batches"], 1)
            self.assertFalse(be["global_failure"])
            self.assertEqual(be["batch_failures"][0]["reason"], "batch_timed_out")
            discovered_urls = {e["url"] for e in eps}
            self.assertIn(f"{origin1}/api/v1/health", discovered_urls)
            self.assertIn(f"{origin2}/api/v1/orders", discovered_urls)
            self.assertIn(f"{origin2}/swagger.json", discovered_urls)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 11: Global failure aborts immediately without proceeding to Batch 2
    # ------------------------------------------------------------------
    def test_11_global_failure_aborts_stage_immediately(self):
        srv, origin1 = self._start_ephemeral_server()
        try:
            origin2 = f"http://localhost:{srv.server_address[1]}"

            def handler(idx, rec):
                return False, "Error response from daemon: Cannot connect to the Docker daemon", {
                    "timed_out": False, "cancelled": False, "return_code": 125, "elapsed_seconds": 0.2,
                    "stderr": "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
                }

            ok, _, meta, calls = self._run_with_mock_docker(
                [origin1, origin2],
                handler,
                extra_env={"YEMENSCAN_KR_ASSET_BATCH_SIZE": "1"},
            )
            self.assertFalse(ok)
            self.assertEqual(len(calls), 1)
            self.assertTrue(meta["batch_execution"]["global_failure"])
            self.assertEqual(meta["batch_execution"]["global_failure_reason"], "docker_daemon_unavailable")
            self.assertTrue(meta["partial_execution"])
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 12: Per-origin quarantine propagation Primary -> Companion -> Extension
    # ------------------------------------------------------------------
    def test_12_per_origin_quarantine_propagates_across_all_passes(self):
        srv, origin1 = self._start_ephemeral_server()
        try:
            origin2 = f"http://localhost:{srv.server_address[1]}"

            def handler(idx, rec):
                targets_in_batch = rec["batch_targets"]
                if idx == 0:
                    q_line = json.dumps({"level": "warn", "target": origin1, "quarantined": True, "reason": "consecutive_hits", "message": "target quarantined"})
                    return True, _json_line("GET", origin2, "/api/v1/health"), {
                        "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.9,
                        "stderr": "\n".join([
                            " 80% |████████  | (1672/2090, 20 it/s)",
                            q_line,
                        ]),
                    }
                self.assertEqual(targets_in_batch, [origin2])
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.4,
                    "stderr": _healthy_kr_stderr(117 if idx == 1 else 35895, 117 if idx == 1 else 35895, 0, 0, results=0),
                }

            ok, _, meta, calls = self._run_with_mock_docker([origin1, origin2], handler)
            self.assertTrue(ok)
            self.assertEqual(len(calls), 3)
            self.assertIn(_normalize_origin_key(origin1), meta["batch_execution"]["quarantined_origins"])
            self.assertFalse(meta["base_coverage_complete"])
            self.assertFalse(meta["extended_coverage_complete"])
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 13: Unattributed quarantine fails closed for entire batch
    # ------------------------------------------------------------------
    def test_13_unattributed_quarantine_fails_closed_for_batch(self):
        q_summary = {"quarantined_count": 1, "quarantined_targets": ["quarantined due to consecutive errors"]}
        matched, unattr = _extract_quarantined_origins(q_summary, ["http://a.local:8080", "http://b.local:8080"])
        self.assertTrue(unattr)
        self.assertEqual(matched, set())

        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                return True, "", {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.5,
                    "stderr": "quarantined due to consecutive errors\n 10% |█         | (209/2090, 10 it/s)",
                }

            ok, _, meta, calls = self._run_with_mock_docker([origin], handler)
            self.assertTrue(ok)
            self.assertEqual(meta["execution_status"], "partial")
            self.assertEqual(len(calls), 1)
            self.assertFalse(meta["coverage_extension"]["executed"])
            self.assertFalse(meta["base_coverage_complete"])
            self.assertFalse(meta["coverage_complete"])
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 14: _classify_kiterunner_batch_failure distinction matrix
    # ------------------------------------------------------------------
    def test_14_batch_failure_classification_matrix(self):
        g1, r1 = _classify_kiterunner_batch_failure(False, "", "Cannot connect to the Docker daemon", {}, {}, "verified_manifest_binary_and_runtime", "s1")
        self.assertTrue(g1)
        self.assertEqual(r1, "docker_daemon_unavailable")

        g2, r2 = _classify_kiterunner_batch_failure(False, "", "network yemenscan_lab_net not found", {}, {}, "verified_manifest_binary_and_runtime", "s1")
        self.assertTrue(g2)
        self.assertEqual(r2, "network_isolation_or_scope_failure")

        g3, r3 = _classify_kiterunner_batch_failure(False, "timed out after 60s", "", {"timed_out": True}, {}, "verified_manifest_binary_and_runtime", "s1")
        self.assertFalse(g3)
        self.assertEqual(r3, "batch_timed_out")

        g4, r4 = _classify_kiterunner_batch_failure(False, "", "failed preflight", {}, {"failed_preflight": True}, "verified_manifest_binary_and_runtime", "s1")
        self.assertFalse(g4)
        self.assertEqual(r4, "batch_preflight_failed")

        g5, r5 = _classify_kiterunner_batch_failure(False, "", "", {}, {"connection_errors": 3}, "verified_manifest_binary_and_runtime", "s1")
        self.assertFalse(g5)
        self.assertEqual(r5, "batch_connection_error")

    # ------------------------------------------------------------------
    # Test 15: Direct core.runner.run_docker_tool strict total_budget_seconds enforcement on retry
    # ------------------------------------------------------------------
    def test_15_runner_run_docker_tool_enforces_strict_total_budget_across_retries(self):
        class _FakeProc:
            def __init__(self, rc):
                self.returncode = rc
                self.pid = 99999

            def poll(self):
                return self.returncode

        clock = [200.0]

        def _mono():
            return clock[0]

        popen_calls = []

        def _fake_popen(*args, **kwargs):
            popen_calls.append(kwargs)
            return _FakeProc(1)

        def _fake_comm(**kwargs):
            # Simulate attempt consuming 4.6s of the 5.0s total_budget_seconds
            clock[0] += 4.6
            return "", "transient docker error"

        meta_out = {}
        with patch("core.runner.is_docker_available", return_value=True), \
             patch("core.runner.subprocess.Popen", side_effect=_fake_popen), \
             patch("core.runner._communicate_with_idle_watchdog", side_effect=_fake_comm), \
             patch("core.runner.time.monotonic", side_effect=_mono), \
             patch("core.runner.time.sleep") as mock_sleep, \
             patch("core.runner.is_scan_cancelled", return_value=False):
            ok, out = run_docker_tool(
                "yemscan/kiterunner:v1.0.2-yemscan6",
                ["--version"],
                self.test_dir,
                timeout=30,
                retries=2,
                exec_meta=meta_out,
                enforce_timeout=True,
                total_budget_seconds=5.0,
            )

        self.assertFalse(ok)
        self.assertEqual(len(popen_calls), 1)
        mock_sleep.assert_not_called()
        self.assertEqual(meta_out["return_code"], 1)
        self.assertLessEqual(meta_out["timeout_seconds"], 5.0)

    # ------------------------------------------------------------------
    # Test 16: Downstream execution_engine contracts preserve new additive keys
    # ------------------------------------------------------------------
    def test_16_execution_engine_contracts_preserve_strategy_and_budget_keys(self):
        srv, origin = self._start_ephemeral_server()
        try:
            def handler(idx, rec):
                return True, _json_line("GET", origin, "/api/v1/health"), {
                    "timed_out": False, "cancelled": False, "return_code": 0, "elapsed_seconds": 0.4,
                    "stderr": _healthy_kr_stderr(),
                }

            self._run_with_mock_docker(
                [origin],
                handler,
                extra_env={"YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "120", "YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS": "120"},
            )
            with open(os.path.join(self.test_dir, "kiterunner.json"), "w", encoding="utf-8") as f:
                json.dump([], f)

            with patch.dict(os.environ, self._base_env, clear=False), \
                 patch("core.execution_engine.get_session_dir", return_value=self.test_dir), \
                 patch("core.execution_engine.get_status", return_value={"scan_id": self.scan_id, "target_domain": None}), \
                 patch("core.execution_engine.get_session_execution_context", return_value={"authorization_mode": "local_lab", "lab_network_name": None}), \
                 patch("core.execution_engine._validate_session_override_items", side_effect=lambda items, *a, **kw: items), \
                 patch("core.execution_engine.run_kiterunner_or_api_probing", return_value=(True, [])):
                res_session = run_tool_in_session(self.scan_id, "kiterunner", options={"urls": [origin]})

            for key in (
                "strategy_mode",
                "base_coverage_complete",
                "extended_coverage_complete",
                "coverage_extension",
                "budget_summary",
                "batch_execution",
                "pass_summary",
            ):
                self.assertIn(key, res_session, msg=f"Missing {key} in run_tool_in_session result")
            self.assertEqual(res_session["strategy_mode"], "auto_progressive")

            with patch.dict(os.environ, self._base_env, clear=False), \
                 patch("core.standalone_tools.kiterunner_standalone._check_origin_negative_canary_baseline", return_value={"confirmed_spurious": False}), \
                 patch("core.standalone_tools.kiterunner_standalone.update_standalone_status"), \
                 patch("core.standalone_tools.kiterunner_standalone.run_docker_tool", return_value=(True, "")):
                res_standalone = run_standalone_kiterunner(origin, session_dir=self.test_dir, scan_id=self.scan_id)
            self.assertEqual(res_standalone["tool"], "kiterunner")
            self.assertEqual(res_standalone["status"], "success")
            self.assertEqual(res_standalone["target_url"], origin)
            self.assertIn("api_endpoints", res_standalone)
        finally:
            srv.shutdown()

    # ------------------------------------------------------------------
    # Test 17: Limited isolated Docker lab acceptance test using yemscan/kiterunner:v1.0.2-yemscan6
    # ------------------------------------------------------------------
    def test_17_real_docker_lab_yemscan6_auto_strategy_acceptance(self):
        chk_img = subprocess.run(["docker", "image", "inspect", "yemscan/kiterunner:v1.0.2-yemscan6"], capture_output=True, text=True)
        chk_net = subprocess.run(["docker", "network", "inspect", "yemenscan_lab_net"], capture_output=True, text=True)
        if chk_img.returncode != 0 or chk_net.returncode != 0:
            self.skipTest("Isolated Docker lab image/network not present locally")

        ctr_name = f"kr-auto-lab-{os.getpid()}"
        srv_script = (
            "import http.server, socketserver\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        routes = {\n"
            "            '/healthz': (200, b'{\"status\":\"ok\"}'),\n"
            "            '/swagger.json': (200, b'{\"openapi\":\"3.0.0\",\"paths\":{}}'),\n"
            "            '/api/v1/products': (200, b'{\"products\":[{\"id\":1}]}'),\n"
            "        }\n"
            "        code, body = routes.get(self.path.split('?')[0], (404, b'{\"error\":\"nf\"}'))\n"
            "        self.send_response(code); self.send_header('Content-Type','application/json')\n"
            "        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
            "socketserver.ThreadingTCPServer.allow_reuse_address = True\n"
            "socketserver.ThreadingTCPServer(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)
        start_c = subprocess.run(
            ["docker", "run", "-d", "--name", ctr_name, "--network", "yemenscan_lab_net", "yemenscan1-web:latest", "python3", "-c", srv_script],
            capture_output=True, text=True,
        )
        self.assertEqual(start_c.returncode, 0, msg=start_c.stderr)
        try:
            ready = False
            for _ in range(20):
                probe = subprocess.run(
                    ["docker", "exec", ctr_name, "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=1)"],
                    capture_output=True, text=True,
                )
                if probe.returncode == 0:
                    ready = True
                    break
                time.sleep(0.5)
            self.assertTrue(ready, "Ephemeral lab mock server failed readiness check")
            origin = f"http://{ctr_name}:8080"
            with open(os.path.join(self.test_dir, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({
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
                }, sf)

            env_lab = {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_KITERUNNER_IMAGE": "yemscan/kiterunner:v1.0.2-yemscan6",
                "YEMENSCAN_KR_TOTAL_BUDGET_SECONDS": "120",
                "YEMENSCAN_KR_BUDGET_RESERVE_SECONDS": "15",
                "YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS": "120",
            }
            old_full = os.environ.pop("YEMENSCAN_KR_PRIMARY_FULL_SCAN", None)
            try:
                with patch.dict(os.environ, env_lab, clear=False), \
                     patch("core.stage2_web_probing.update_status"), \
                     patch("core.stage2_web_probing.is_scan_cancelled", return_value=False):
                    ok, eps = run_kiterunner_or_api_probing([origin], self.test_dir, self.scan_id)
            finally:
                if old_full is not None:
                    os.environ["YEMENSCAN_KR_PRIMARY_FULL_SCAN"] = old_full

            self.assertTrue(ok)
            meta = json.load(open(os.path.join(self.test_dir, "kiterunner_metadata.json"), "r", encoding="utf-8"))
            self.assertEqual(meta["strategy_mode"], "auto_progressive")
            self.assertEqual(meta["docker_image"], "yemscan/kiterunner:v1.0.2-yemscan6")
            self.assertEqual(meta["build_verification_status"], "verified_manifest_binary_and_runtime")
            self.assertEqual(meta["stderr_summary"]["quarantined_count"], 0)
            self.assertTrue(meta["base_coverage_complete"])
            self.assertFalse(meta["extended_coverage_complete"])
            self.assertIn("primary", meta["pass_summary"]["executed_passes"])
            self.assertIn("companion_modern_rest", meta["pass_summary"]["executed_passes"])
            self.assertEqual(meta["batch_execution"]["failed_batches"], 0)
            discovered = {(e["method"], e["path"]) for e in eps}
            self.assertIn(("GET", "/healthz"), discovered)
            self.assertIn(("GET", "/api/v1/products"), discovered)
        finally:
            subprocess.run(["docker", "rm", "-f", ctr_name], capture_output=True, text=True)


if __name__ == "__main__":
    unittest.main()
