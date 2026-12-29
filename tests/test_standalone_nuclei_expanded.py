import os
import sys
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import unittest
from unittest.mock import patch

from core.stage3_vulnerabilities import run_standalone_nuclei, NUCLEI_DOCKER_IMAGE
from core.standalone_tools import run_standalone_nuclei_task as run_standalone_nuclei_engine


class TestStandaloneNucleiExpanded(unittest.TestCase):
    """
    Validates Phase 1 enhancements for Nuclei Standalone execution:
    - Full template catalog access (liberation from 17-template limit)
    - Severity filtering (critical, high, all)
    - Category-to-path and technology-to-tag mapping
    - Bare domain normalization (probing both https and http)
    - Adaptive safe rate-limiting (-rl 150, -c 25)
    """

    @patch("core.stage3_vulnerabilities.run_docker_tool")
    def test_01_bare_domain_expands_to_both_https_and_http(self, mock_docker):
        captured_targets = []

        def capture_side_effect(*args, **kwargs):
            vol_dir = kwargs.get("volume_dir")
            targets_file = os.path.join(vol_dir, "nuclei_targets.txt")
            if os.path.exists(targets_file):
                with open(targets_file, "r", encoding="utf-8") as f:
                    captured_targets.extend([l.strip() for l in f if l.strip()])
            return (True, "")

        mock_docker.side_effect = capture_side_effect
        run_standalone_nuclei("toom.de")

        mock_docker.assert_called_once()
        self.assertEqual(mock_docker.call_args[1]["image"], NUCLEI_DOCKER_IMAGE)
        self.assertIn("https://toom.de", captured_targets)
        self.assertIn("http://toom.de", captured_targets)

    @patch("core.stage3_vulnerabilities.run_docker_tool")
    def test_02_severity_and_rate_limiting_flags(self, mock_docker):
        mock_docker.return_value = (True, "")
        run_standalone_nuclei("https://example.com", severity="critical")

        call_kwargs = mock_docker.call_args[1]
        args = call_kwargs["args"]

        self.assertIn("-severity", args)
        sev_idx = args.index("-severity")
        self.assertEqual(args[sev_idx + 1], "critical")

        self.assertIn("-rl", args)
        rl_idx = args.index("-rl")
        self.assertEqual(args[rl_idx + 1], "150")

        self.assertIn("-c", args)
        c_idx = args.index("-c")
        self.assertEqual(args[c_idx + 1], "25")

    @patch("core.stage3_vulnerabilities.run_docker_tool")
    def test_03_category_subfolder_mapping(self, mock_docker):
        mock_docker.return_value = (True, "")
        run_standalone_nuclei("https://example.com", category="cves")

        call_kwargs = mock_docker.call_args[1]
        args = call_kwargs["args"]

        self.assertIn("-t", args)
        t_idx = args.index("-t")
        self.assertIn("/opt/nuclei-templates/http/cves", args[t_idx + 1])

    @patch("core.stage3_vulnerabilities.run_docker_tool")
    def test_04_technology_tag_mapping(self, mock_docker):
        mock_docker.return_value = (True, "")
        run_standalone_nuclei("https://example.com", category="wordpress")

        call_kwargs = mock_docker.call_args[1]
        args = call_kwargs["args"]

        self.assertIn("-tags", args)
        tags_idx = args.index("-tags")
        self.assertIn("wordpress", args[tags_idx + 1])

    @patch("core.nuclei_standalone.run_docker_tool")
    def test_05_execution_engine_wrapper_integration(self, mock_docker):
        mock_docker.return_value = (True, "")
        res = run_standalone_nuclei_engine("https://example.com", severity="high", category="misconfiguration")

        self.assertEqual(res["tool"], "nuclei")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["target_url"], "https://example.com")
        self.assertIsInstance(res["findings"], list)

    def test_06_nuclei_target_validator_blocks_ssrf_injection_and_allows_ipv6(self):
        from core.target_validator import TargetValidationError, validate_standalone_target

        # Malicious SSRF, scheme, newline, control-char, flag, and bad-port inputs MUST fail closed
        for bad in (
            "http://example.com@127.0.0.1",
            "http://example.com@169.254.169.254/latest/meta-data/",
            "example.com@127.0.0.1",
            "https://example.com\nhttp://127.0.0.1",
            "https://example.com\r\nhttp://127.0.0.1",
            "https://example.com\x1f",
            "https://example.com\\@127.0.0.1",
            "file:///etc/passwd",
            "ftp://example.com",
            "gopher://example.com:70/",
            "javascript:alert(1)",
            "-l /etc/passwd",
            "-t",
            "https://example.com:99999",
            "::1",
            "http://[::1]:8080",
            "https://example.com/" + "a" * 2060,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(TargetValidationError):
                    validate_standalone_target("nuclei", bad)

        # Valid URLs, uppercase scheme, bare IPv4, bare IPv6, and bracketed IPv6 URLs MUST pass
        self.assertEqual(validate_standalone_target("nuclei", "HTTPS://example.com:8443/app"), "https://example.com:8443/app")
        self.assertEqual(validate_standalone_target("nuclei", "93.184.216.34"), "93.184.216.34")
        self.assertEqual(
            validate_standalone_target("nuclei", "2606:2800:220:1:248:1893:25c8:1946"),
            "2606:2800:220:1:248:1893:25c8:1946",
        )
        self.assertEqual(
            validate_standalone_target("nuclei", "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/test"),
            "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/test",
        )

    @patch("core.nuclei_standalone.run_docker_tool")
    def test_07_legacy_nuclei_cli_sanitization_no_duplicate_tags_and_no_false_success(self, mock_docker):
        from core.nuclei_standalone import (
            run_standalone_nuclei as standalone_legacy_run,
            sanitize_legacy_nuclei_options,
        )
        from core.target_validator import TargetValidationError

        # Path traversal & CLI injection blocked
        for bad_kwargs in (
            {"category": "../../etc"},
            {"category": "../secrets"},
            {"category": "-l"},
            {"severity": "-etags"},
            {"severity": "critical;id"},
            {"tags": "xss;cat /etc/passwd"},
            {"tags": "-t /etc/passwd"},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValueError):
                    sanitize_legacy_nuclei_options(**bad_kwargs)

        # Direct SSRF guard on run_standalone_nuclei
        with self.assertRaises(TargetValidationError):
            standalone_legacy_run("http://example.com@127.0.0.1")

        # Duplicate tag bug fixed (`tags="cve"` must not emit `-tags cve,cve`)
        mock_docker.return_value = (True, "")
        standalone_legacy_run("https://example.com", severity="high", tags="cve,xss,cve")
        called_args = mock_docker.call_args.kwargs["args"]
        tags_val = called_args[called_args.index("-tags") + 1]
        self.assertEqual(tags_val, "cve,xss")
        self.assertEqual(mock_docker.call_args.kwargs.get("retries"), 0)

        # Anti-false-success: Docker failure MUST return status="failed", NOT "success"
        mock_docker.return_value = (False, "Docker daemon crashed")
        fail_res = run_standalone_nuclei_engine("https://example.com", severity="high")
        self.assertEqual(fail_res["status"], "failed")
        self.assertIn("Docker daemon crashed", fail_res.get("error_message", ""))

    def test_08_cross_container_cancellation_marker_and_legacy_stop(self):
        import shutil
        import uuid
        from core.runner import _CANCELLED_SCANS, clear_scan_cancelled, is_scan_cancelled, mark_scan_cancelled
        from core.session import get_session_dir

        sid = f"standalone_nuclei_cancel_test_{uuid.uuid4().hex[:8]}"
        sdir = get_session_dir(sid)
        os.makedirs(sdir, exist_ok=True)
        try:
            # Simulate web-1 marking scan cancelled (writes .cancelled inside shared session_dir)
            mark_scan_cancelled(sid)
            self.assertTrue(os.path.isfile(os.path.join(sdir, ".cancelled")))

            # Simulate worker-1 (separate container with empty local _CANCELLED_SCANS set)
            _CANCELLED_SCANS.discard(sid)
            with patch("core.runner._get_cancel_redis_client", return_value=None):
                self.assertTrue(is_scan_cancelled(sid))

                # Legacy task entrypoint MUST honor cross-container cancellation cleanly
                res = run_standalone_nuclei_engine("https://example.com", scan_id=sid)
                self.assertEqual(res["status"], "stopped")

            # Cleanup removes both in-memory flag and shared marker file
            clear_scan_cancelled(sid)
            self.assertFalse(os.path.isfile(os.path.join(sdir, ".cancelled")))
            with patch("core.runner._get_cancel_redis_client", return_value=None):
                self.assertFalse(is_scan_cancelled(sid))
        finally:
            clear_scan_cancelled(sid)
            shutil.rmtree(sdir, ignore_errors=True)

    def test_09_nuclei_ui_xss_and_dataset_onclick_guards(self):
        self.assertFalse(os.path.exists(os.path.join(_PROJECT_ROOT, "templates", "index.html")))
        react_files = [
            os.path.join(_PROJECT_ROOT, "frontend", "src", "pages", "NewScanPage.tsx"),
            os.path.join(_PROJECT_ROOT, "frontend", "src", "pages", "ScanDetailsPage.tsx"),
            os.path.join(_PROJECT_ROOT, "frontend", "src", "pages", "MyScansPage.tsx"),
            os.path.join(_PROJECT_ROOT, "frontend", "src", "components", "modals", "NucleiTemplateSelection.tsx"),
            os.path.join(_PROJECT_ROOT, "frontend", "src", "components", "standalone", "StandaloneToolResultsPanel.tsx"),
            os.path.join(_PROJECT_ROOT, "frontend", "src", "services", "yemscanApi.ts"),
        ]
        forbidden = ("dangerouslySetInnerHTML", ".innerHTML", "document.write", "eval(", "new Function(")
        for path in react_files:
            with open(path, "r", encoding="utf-8") as fh:
                src = fh.read()
            for pat in forbidden:
                with self.subTest(file=os.path.basename(path), pattern=pat):
                    self.assertNotIn(pat, src)

        sec_path = os.path.join(_PROJECT_ROOT, "frontend", "src", "utils", "security.ts")
        with open(sec_path, "r", encoding="utf-8") as fh:
            sec_src = fh.read()
        self.assertIn("validateMultiTargetInput", sec_src)
        self.assertIn("authority.includes('@')", sec_src)
        self.assertIn("SSRF_BLOCKED", sec_src)

    def test_10_ipv6_uppercase_scheme_and_no_bare_domain_http_triplication(self):
        from core.nuclei_shared import normalize_target_origin
        from core.nuclei_standalone import _build_nuclei_target_inputs, _is_ipv6_target, build_catalog_nuclei_args

        # IPv6 origin normalization preserves brackets cleanly
        self.assertEqual(
            normalize_target_origin("https://[2606:2800:220:1:248:1893:25c8:1946]:8443/app"),
            "https://[2606:2800:220:1:248:1893:25c8:1946]:8443",
        )
        self.assertEqual(
            normalize_target_origin("2606:2800:220:1:248:1893:25c8:1946"),
            "http://[2606:2800:220:1:248:1893:25c8:1946]",
        )
        self.assertTrue(_is_ipv6_target("https://[2606:2800:220:1:248:1893:25c8:1946]:8443"))
        self.assertFalse(_is_ipv6_target("https://example.com"))

        # Uppercase scheme normalized without misparsing 'https' as hostname
        t_upper, origins_upper = _build_nuclei_target_inputs("HTTPS://Example.COM/login", protocols=["http"])
        self.assertEqual(t_upper, ["https://Example.COM/login"])
        self.assertIn("https://example.com", origins_upper)

        # Bare domain with HTTP-only protocol avoids redundant 3rd bare host line
        t_http, _ = _build_nuclei_target_inputs("example.com", protocols=["http"])
        self.assertEqual(t_http, ["https://example.com", "http://example.com"])

        # Bare domain with DNS protocol includes bare host
        t_dns, _ = _build_nuclei_target_inputs("example.com", protocols=["http", "dns"])
        self.assertEqual(t_dns, ["https://example.com", "http://example.com", "example.com"])

        # Catalog CLI args accept ip_version="6"
        iv6_args = build_catalog_nuclei_args("/data/t.txt", "/data/b", "/data/o.jsonl", protocols=["http"], ip_version="6")
        self.assertEqual(iv6_args[iv6_args.index("-iv") + 1], "6")

    def test_11_enrich_catalog_findings_splits_cves_derives_category_and_preserves_cvss_separation(self):
        from types import SimpleNamespace
        from core.nuclei_standalone import _derive_nuclei_category, _enrich_catalog_findings

        self.assertEqual(_derive_nuclei_category("http/cves/2024/cve-2024-1.yaml"), "CVEs")
        self.assertEqual(_derive_nuclei_category("http/misconfiguration/cors.yaml"), "Misconfiguration")
        self.assertEqual(_derive_nuclei_category("dns/spf-record.yaml"), "DNS Security")
        self.assertEqual(_derive_nuclei_category("ssl/tls-version.yaml"), "SSL/TLS")

        db_row = SimpleNamespace(
            template_id="multi-cve-tpl",
            relative_path="http/exposures/configs/env-leak.yaml",
            protocols=["http"],
            cve_ids=[],
            cwe_ids=[],
            template_metadata={
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "references": ["https://owasp.org/"],
            },
        )
        raw_map = {
            ("multi-cve-tpl", "https://example.com/.env", "env-match"): {
                "info": {
                    "classification": {
                        "cve-id": "CVE-2024-1111, CVE-2024-2222",
                        "cwe-id": "CWE-200, CWE-532",
                    }
                }
            }
        }
        base_finding = {
            "id": "multi-cve-tpl",
            "template_id": "multi-cve-tpl",
            "template_path": "/data/nuclei_bundle/http/exposures/configs/env-leak.yaml",
            "severity": "high",
            "url": "https://example.com/.env",
            "matched_at": "https://example.com/.env",
            "matcher_name": "env-match",
            "scanner_cvss_score": None,
        }
        enriched = _enrich_catalog_findings(
            findings=[base_finding],
            raw_map=raw_map,
            db_rows_by_tid={"multi-cve-tpl": db_row},
            repo_ver_id="ver-123",
            upstream_version="v10.5.1",
            policy_version="v1.2.0",
            scan_id="scan-1",
            owner_id=1,
            upstream_commit="abcdef1234",
        )
        f0 = enriched[0]
        self.assertEqual(f0["cve_ids"], ["CVE-2024-1111", "CVE-2024-2222"])
        self.assertEqual(f0["cwe_ids"], ["CWE-200", "CWE-532"])
        self.assertEqual(f0["category"], "Exposures")
        self.assertEqual(f0["template_path"], "http/exposures/configs/env-leak.yaml")
        self.assertEqual(f0["scanner_cvss_score"], 7.5)
        self.assertNotIn("cvss_score", f0)  # Must NEVER promote template CVSS into Reference CVSS

    def test_12_selection_disk_ttl_expiration_and_ipv6_domain_slug(self):
        import json
        import uuid
        from datetime import datetime, timedelta, timezone
        from core.standalone_nuclei_service import (
            _extract_domain_for_db,
            _load_selection_record,
            _save_selection_record,
            _selection_file_path,
        )

        # IPv6 domain extraction preserves address cleanly
        self.assertEqual(
            _extract_domain_for_db("https://[2606:2800:220:1:248:1893:25c8:1946]:8443/path"),
            "2606:2800:220:1:248:1893:25c8:1946",
        )
        self.assertEqual(
            _extract_domain_for_db("2606:2800:220:1:248:1893:25c8:1946"),
            "2606:2800:220:1:248:1893:25c8:1946",
        )

        # Stale disk selection older than 24h MUST expire and be deleted rather than resurrected
        sid = f"sel_expired_{uuid.uuid4().hex[:8]}"
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
        rec = {
            "selection_id": sid,
            "owner_id": 1,
            "repository_version_id": "ver-test",
            "selected_ids": ["tid-1"],
            "updated_at": old_ts,
        }
        with patch("core.standalone_nuclei_service._get_redis_client", return_value=None):
            _save_selection_record(rec)
            fpath = _selection_file_path(sid)
            self.assertTrue(os.path.isfile(fpath))
            loaded = _load_selection_record(sid)
            self.assertIsNone(loaded)
            self.assertFalse(os.path.isfile(fpath))

    def test_13_save_to_db_nuclei_persists_audit_asset_stats_and_caps_findings(self):
        from unittest.mock import MagicMock
        from routers.standalone.hub_router import save_standalone_to_db_endpoint
        from routers.standalone.schemas import SaveStandaloneReq

        mock_db = MagicMock()
        mock_user = MagicMock(id=42)
        many_findings = [
            {
                "template_id": f"tpl-{i}",
                "title": f"Finding {i}",
                "severity": "medium",
                "url": f"https://example.com/p/{i}",
            }
            for i in range(520)
        ]
        req = SaveStandaloneReq(
            tool="nuclei",
            target="https://example.com",
            results={
                "repository_version_id": "ver-abc",
                "upstream_version": "v10.5.1",
                "policy_version": "v1.2.0",
                "diagnosis_status": "findings_found",
                "template_lifecycle": {"selected": 10, "executed": 10, "with_findings": 5},
                "severity_counts": {"medium": 520},
                "execution_duration_seconds": 12.4,
                "findings": many_findings,
            },
        )
        with patch("routers.standalone.hub_router.create_target_and_session"), \
             patch("routers.standalone.hub_router.save_discovered_assets") as mock_save_assets, \
             patch("routers.standalone.hub_router.ingest_vulnerabilities") as mock_ingest, \
             patch("routers.standalone.hub_router.complete_scan_session") as mock_complete:
            out = save_standalone_to_db_endpoint(req=req, db=mock_db, current_user=mock_user)

        self.assertEqual(out["status"], "success")
        # Audit asset always saved
        mock_save_assets.assert_called_once()
        audit_assets = mock_save_assets.call_args[0][2]
        self.assertEqual(audit_assets[0]["hosting_type"], "nuclei_audit")
        # Findings capped at 500 inside begin_nested
        mock_db.begin_nested.assert_called_once()
        ingested_list = mock_ingest.call_args[0][2]
        self.assertEqual(len(ingested_list), 500)
        # Rich stats_summary persisted
        stats_arg = mock_complete.call_args.kwargs["stats_summary"]
        self.assertEqual(stats_arg["repository_version_id"], "ver-abc")
        self.assertEqual(stats_arg["diagnosis_status"], "findings_found")
        self.assertTrue(stats_arg["findings_capped"])
        self.assertEqual(stats_arg["reported_findings_count"], 520)

    def test_14_dns_probe_and_stderr_stats_capture_support(self):
        from core.nuclei_standalone import _check_target_dns_resolvable, _parse_nuclei_stats_from_output

        # Direct IPs resolve immediately without DNS lookup
        self.assertEqual(_check_target_dns_resolvable("93.184.216.34", timeout=1.0), (True, None))
        # Reserved .invalid TLD MUST report unresolved DNS
        ok, err = _check_target_dns_resolvable("nonexistent-yemenscan-test-xyz.invalid", timeout=2.0)
        self.assertFalse(ok)
        self.assertIsNotNone(err)

        # Stats parser extracts JSON counters emitted on stderr
        stderr_stats = (
            "[INF] Current nuclei version: v3.11.1\n"
            '{"templates": 5, "requests": 10, "total": 10, "matched": 1, "errors": 0}\n'
        )
        parsed = _parse_nuclei_stats_from_output(stderr_stats)
        self.assertEqual(parsed["templates"], 5)
        self.assertEqual(parsed["requests"], 10)
        self.assertEqual(parsed["matched"], 1)
        self.assertEqual(parsed["errors"], 0)

    def test_15_nuclei_ui_toolbar_polling_guards_poc_chaining_and_ux_fixes(self):
        def _read_fe(*parts: str) -> str:
            with open(os.path.join(_PROJECT_ROOT, "frontend", "src", *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        types_src = _read_fe("types", "yemscan.ts")
        api_src = _read_fe("services", "yemscanApi.ts")
        new_scan_src = _read_fe("pages", "NewScanPage.tsx")
        modal_src = _read_fe("components", "modals", "NucleiTemplateSelection.tsx")
        panel_src = _read_fe("components", "standalone", "StandaloneToolResultsPanel.tsx")
        my_scans_src = _read_fe("pages", "MyScansPage.tsx")

        # All 7 standalone tools (including Origin Recon) wired in React UI
        for tool in ("origin", "subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei"):
            with self.subTest(tool=tool):
                self.assertIn(f"'{tool}'", types_src)
                self.assertIn(tool, api_src)
                self.assertIn(tool, new_scan_src)
                self.assertIn(tool, my_scans_src)

        self.assertIn("/api/tools/origin-ip", api_src)
        self.assertIn("/api/tools/save-to-db", api_src)
        self.assertIn("/api/tools/nuclei/preview", api_src)
        self.assertIn("/api/tools/nuclei/templates/matching-ids", api_src)

        # Nuclei catalog Ready Now preset, real pagination, and backend preview trigger
        for marker in (
            "Ready Now Only",
            "exclude_requires_headless",
            "exclude_requires_interactsh",
            "previewNucleiSelection",
            "Evaluate Selection & Target Readiness",
            "fetchMatchingNucleiTemplateIds",
            "totalPages",
        ):
            with self.subTest(modal_marker=marker):
                self.assertIn(marker, modal_src)

        # Standalone results panel: curl PoC, plain text copy, save-to-db, chaining, Wapiti profiles/anomalies
        for marker in (
            "buildPlainTextExport",
            "saveStandaloneResultsToDb",
            "onChainToTool",
            "curl_command",
            "Wapiti Anomalies",
            "Wapiti Additional Observations",
            "Nuclei 7-State Template Lifecycle",
        ):
            with self.subTest(panel_marker=marker):
                self.assertIn(marker, panel_src)

        # Wapiti profiles and HTTPX multi-target support in NewScanPage
        for marker in ("dast_light", "validateMultiTargetInput", "NAABU_PRESETS", "WAPITI_PROFILES"):
            with self.subTest(new_scan_marker=marker):
                self.assertIn(marker, new_scan_src)

        # Ensure triggerBackendTemplatesUpdate checks res.ok before returning success
        upd_idx = api_src.index("export async function triggerBackendTemplatesUpdate()")
        upd_block = api_src[upd_idx : upd_idx + 600]
        self.assertIn("if (!res.ok)", upd_block)

    def test_16_runner_timeout_ignores_input_targets_file_no_false_success(self):
        import subprocess
        import tempfile
        from unittest.mock import MagicMock
        from core.runner import run_docker_tool

        with tempfile.TemporaryDirectory() as tmpdir:
            # Only pre-existing input file exists -> MUST NOT count as produced output evidence
            with open(os.path.join(tmpdir, "nuclei_targets.txt"), "w", encoding="utf-8") as fh:
                fh.write("https://example.com\n")

            fake_proc = MagicMock()
            fake_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["docker"], timeout=5, output="")

            with patch.dict(os.environ, {"DISABLE_TOOL_TIMEOUT": "false", "PREFER_LOCAL_TOOLS": "false"}), \
                 patch("core.runner.is_docker_available", return_value=True), \
                 patch("core.runner.subprocess.Popen", return_value=fake_proc), \
                 patch("core.runner.subprocess.run"):
                ok, msg = run_docker_tool(
                    image="projectdiscovery/nuclei:v3.11.1",
                    args=["-l", "/data/nuclei_targets.txt"],
                    volume_dir=tmpdir,
                    timeout=5,
                    retries=0,
                    combine_stderr_on_success=True,
                )
            self.assertFalse(ok)
            self.assertIn("timed out", msg.lower())

            # Real non-empty output JSONL file IS recognized as partial evidence
            with open(os.path.join(tmpdir, "nuclei_raw.jsonl"), "w", encoding="utf-8") as fh:
                fh.write('{"template-id":"demo"}\n')
            with patch.dict(os.environ, {"DISABLE_TOOL_TIMEOUT": "false", "PREFER_LOCAL_TOOLS": "false"}), \
                 patch("core.runner.is_docker_available", return_value=True), \
                 patch("core.runner.subprocess.Popen", return_value=fake_proc), \
                 patch("core.runner.subprocess.run"):
                ok2, _msg2 = run_docker_tool(
                    image="projectdiscovery/nuclei:v3.11.1",
                    args=["-l", "/data/nuclei_targets.txt"],
                    volume_dir=tmpdir,
                    timeout=5,
                    retries=0,
                )
            self.assertTrue(ok2)

    def test_17_bare_domain_scheme_deduplication_and_legacy_ipv6_port(self):
        from core.nuclei_standalone import (
            _build_nuclei_target_inputs,
            _deduplicate_bare_domain_scheme_findings,
            build_standalone_nuclei_args,
        )

        findings = [
            {"template_id": "http-missing-security-headers", "matcher_name": "content-security-policy", "matched_at": "https://alixye.com/"},
            {"template_id": "http-missing-security-headers", "matcher_name": "content-security-policy", "matched_at": "http://alixye.com"},
            {"template_id": "http-missing-security-headers", "matcher_name": "x-frame-options", "matched_at": "https://alixye.com"},
            {"template_id": "http-missing-security-headers", "matcher_name": "x-frame-options", "matched_at": "http://alixye.com/"},
            {"template_id": "http-only-cleartext-cookie", "matcher_name": "cookie", "matched_at": "http://alixye.com/"},
            {"template_id": "custom-port-panel", "matcher_name": "panel", "matched_at": "http://alixye.com:8080/"},
        ]
        deduped, removed = _deduplicate_bare_domain_scheme_findings(findings, "alixye.com")
        self.assertEqual(removed, 2)
        self.assertEqual(len(deduped), 4)
        urls_by_key = {(f["template_id"], f["matcher_name"]): f["matched_at"] for f in deduped}
        self.assertTrue(urls_by_key[("http-missing-security-headers", "content-security-policy")].startswith("https://"))
        self.assertTrue(urls_by_key[("http-missing-security-headers", "x-frame-options")].startswith("https://"))
        self.assertIn(("http-only-cleartext-cookie", "cookie"), urls_by_key)
        self.assertIn(("custom-port-panel", "panel"), urls_by_key)

        # Explicit URL target does not apply cross-scheme collapsing
        untouched, rem_explicit = _deduplicate_bare_domain_scheme_findings(findings, "https://alixye.com")
        self.assertEqual(rem_explicit, 0)
        self.assertEqual(len(untouched), len(findings))

        # Legacy CLI supports dynamic -iv 6 and preserves custom host:port targets
        args_v6 = build_standalone_nuclei_args("/data/t.txt", "/opt/tpl", "/data/out.jsonl", ip_version="6")
        iv_idx = args_v6.index("-iv")
        self.assertEqual(args_v6[iv_idx + 1], "6")
        targets_port, _ = _build_nuclei_target_inputs("example.com:8443", protocols=["http"])
        self.assertIn("https://example.com:8443", targets_port)
        self.assertIn("http://example.com:8443", targets_port)

    def test_18_legacy_nuclei_endpoint_enforces_analyst_or_admin_rbac(self):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        viewer_user = _User(id=777111, username="readonly_viewer", role="viewer", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: viewer_user
        try:
            client = TestClient(app)
            resp = client.post("/api/tools/nuclei", json={"target_url": "https://example.com"})
            self.assertEqual(resp.status_code, 403)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_19_save_to_db_nuclei_idempotent_for_existing_catalog_session(self):
        from unittest.mock import MagicMock
        from routers.standalone.hub_router import save_standalone_to_db_endpoint
        from routers.standalone.schemas import SaveStandaloneReq

        existing_scan_id = "standalone_nuclei_20261218_175447_5c3c31_example.com"
        mock_existing_sess = MagicMock(scan_id=existing_scan_id, owner_id=42, status="completed")

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_existing_sess
        mock_db.query.return_value.filter.return_value.count.return_value = 9
        mock_user = MagicMock(id=42)

        req = SaveStandaloneReq(
            tool="nuclei",
            target="https://example.com",
            results={
                "scan_id": existing_scan_id,
                "upstream_version": "v10.5.1",
                "diagnosis_status": "findings_found",
                "findings": [{"template_id": "t1", "title": "T1", "severity": "info", "url": "https://example.com"}],
            },
        )
        with patch("routers.standalone.hub_router.create_target_and_session") as mock_create, \
             patch("routers.standalone.hub_router.save_discovered_assets") as mock_save_assets, \
             patch("routers.standalone.hub_router.ingest_vulnerabilities") as mock_ingest, \
             patch("routers.standalone.hub_router.complete_scan_session") as mock_complete:
            out = save_standalone_to_db_endpoint(req=req, db=mock_db, current_user=mock_user)

        self.assertEqual(out["status"], "success")
        self.assertEqual(out["scan_id"], existing_scan_id)
        self.assertTrue(out["already_persisted"])
        mock_create.assert_not_called()
        mock_save_assets.assert_not_called()
        mock_ingest.assert_not_called()
        mock_complete.assert_called_once()

    def test_20_final_audit_service_and_ui_invariants(self):
        panel_path = os.path.join(
            _PROJECT_ROOT, "frontend", "src", "components", "standalone", "StandaloneToolResultsPanel.tsx"
        )
        modal_path = os.path.join(
            _PROJECT_ROOT, "frontend", "src", "components", "modals", "NucleiTemplateSelection.tsx"
        )
        svc_path = os.path.join(_PROJECT_ROOT, "core", "standalone_nuclei_service.py")
        with open(panel_path, "r", encoding="utf-8") as fh:
            panel_src = fh.read()
        with open(modal_path, "r", encoding="utf-8") as fh:
            modal_src = fh.read()
        with open(svc_path, "r", encoding="utf-8") as fh:
            svc_src = fh.read()

        # Plain-text copy includes matcher_name; live enrichment refresh button & handler exist
        copy_idx = panel_src.index("if (tool === 'nuclei')")
        copy_block = panel_src[copy_idx : copy_idx + 700]
        self.assertIn("f.matcher_name", copy_block)
        self.assertIn("handleRefreshEnrichment", panel_src)
        self.assertIn("refreshSecurityEnrichment", panel_src)
        self.assertIn("Refresh Enrichment", panel_src)

        # Preview triggers single authoritative backend /preview call on explicit user click
        prev_idx = modal_src.index("const handleRunRealPreview = async () =>")
        prev_block = modal_src[prev_idx : prev_idx + 900]
        self.assertIn("previewNucleiSelection", prev_block)

        # Service passes page=p in paginated preview, does single evaluation on start, and normalizes trailing slashes
        self.assertIn("page=p,", svc_src)
        self.assertIn('url_k = str(row.affected_url or "").strip().rstrip("/")', svc_src)
        self.assertIn("nuclei_raw.jsonl", svc_src)


if __name__ == "__main__":
    unittest.main()
