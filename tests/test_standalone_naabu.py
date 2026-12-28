"""
Phase 3 Unit, API Security, and Isolation Tests for
`core.standalone_tools.naabu_standalone`.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.standalone_tools.common import NAABU_DOCKER_IMAGE
from core.standalone_tools.naabu_standalone import (
    DEFAULT_STANDALONE_NAABU_PORTS,
    _estimate_ports_volume,
    classify_port,
    normalize_target_host,
    parse_naabu_output,
    run_standalone_naabu,
    validate_and_normalize_ports,
)


class TestStandaloneNaabu(unittest.TestCase):
    def test_01_validate_ports_accepts_default_custom_ranges_and_top_presets(self):
        # Empty / None -> curated 34 defaults
        flags, mode, spec = validate_and_normalize_ports(None)
        self.assertEqual(flags, ["-p", DEFAULT_STANDALONE_NAABU_PORTS])
        self.assertEqual(mode, "curated-34")
        self.assertEqual(spec, DEFAULT_STANDALONE_NAABU_PORTS)

        flags_empty, mode_empty, _ = validate_and_normalize_ports("   ")
        self.assertEqual(flags_empty, ["-p", DEFAULT_STANDALONE_NAABU_PORTS])
        self.assertEqual(mode_empty, "curated-34")

        # Top ports presets
        flags_100, mode_100, spec_100 = validate_and_normalize_ports("TOP-100")
        self.assertEqual(flags_100, ["-tp", "100"])
        self.assertEqual(mode_100, "top-100")
        self.assertEqual(spec_100, "top-100")

        flags_1000, mode_1000, spec_1000 = validate_and_normalize_ports("top-1000")
        self.assertEqual(flags_1000, ["-tp", "1000"])
        self.assertEqual(mode_1000, "top-1000")
        self.assertEqual(spec_1000, "top-1000")

        # Custom ports & ranges with deduplication and spacing normalization
        flags_custom, mode_custom, spec_custom = validate_and_normalize_ports(
            " 80 , 443 , 8000-8005 , 443 , 8080-8080 "
        )
        self.assertEqual(flags_custom, ["-p", "80,443,8000-8005,8080"])
        self.assertEqual(mode_custom, "custom")
        self.assertEqual(spec_custom, "80,443,8000-8005,8080")

    def test_02_validate_ports_rejects_injection_invalid_ranges_and_dos_flood(self):
        bad_inputs = [
            "-config /etc/passwd",     # CLI flag injection
            "-p 80",                   # leading dash
            "80;id",                   # shell separator
            "80 | cat /etc/passwd",    # pipe injection
            "80 -proxy http://evil",   # extra flag injection
            "0",                       # port 0 invalid
            "65536",                   # > 65535
            "99999",                   # out of range
            "443-80",                  # inverted range
            "1-65535",                 # DoS full-range flood (> 2000)
            "1-1500,2000-2600",        # cumulative > 2000 ports
            "abc",                     # non-numeric
            "top-5000",                # unapproved preset
            "80,,443",                 # empty token
            "80," * 200,               # exceeds max spec length
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for '{bad}'"):
                validate_and_normalize_ports(bad)

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_03_run_standalone_naabu_forwards_custom_ports_and_top_presets_to_docker(
        self,
        mock_docker,
        _mock_status,
    ):
        captured_args = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            self.assertEqual(image, NAABU_DOCKER_IMAGE)
            captured_args.append(list(args))
            return True, '{"host":"example.com","ip":"93.184.216.34","port":443}\n'

        mock_docker.side_effect = fake_docker

        with tempfile.TemporaryDirectory() as tmp1:
            res_custom = run_standalone_naabu(
                target="example.com",
                ports="80, 443, 8443",
                session_dir=tmp1,
                scan_id="standalone_naabu_custom03",
            )
            self.assertEqual(res_custom["status"], "success")
            self.assertEqual(res_custom["ports_scanned"], "80,443,8443")
            self.assertEqual(res_custom["ports_mode"], "custom")
            idx_p = captured_args[0].index("-p")
            self.assertEqual(captured_args[0][idx_p + 1], "80,443,8443")

        with tempfile.TemporaryDirectory() as tmp2:
            res_top = run_standalone_naabu(
                target="example.com",
                ports="top-100",
                session_dir=tmp2,
                scan_id="standalone_naabu_top03",
            )
            self.assertEqual(res_top["status"], "success")
            self.assertEqual(res_top["ports_scanned"], "top-100")
            self.assertEqual(res_top["ports_mode"], "top-100")
            idx_tp = captured_args[1].index("-tp")
            self.assertEqual(captured_args[1][idx_tp + 1], "100")

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_04_run_standalone_naabu_parses_jsonl_dedups_and_uses_isolated_stage(
        self,
        mock_docker,
        mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_docker(*, image, args, volume_dir, timeout, scan_id):
                raw_path = os.path.join(volume_dir, "naabu_raw.jsonl")
                with open(raw_path, "w", encoding="utf-8") as fh:
                    fh.write('{"host":"example.com","ip":"93.184.216.34","port":443}\n')
                    fh.write('{"host":"EXAMPLE.COM.","ip":"93.184.216.34","port":443}\n')
                    fh.write('{"host":"example.com","ip":"93.184.216.34","port":80}\n')
                    fh.write('{"host":"","ip":"93.184.216.34","port":8080}\n')
                    fh.write('{"host":"example.com","port":99999}\n')
                    fh.write("not-json-banner\n")
                return True, ""

            mock_docker.side_effect = fake_docker

            res = run_standalone_naabu(
                target="https://Example.COM/path",
                ports="80,443,8080",
                session_dir=tmp,
                scan_id="standalone_naabu_test04",
            )

            self.assertEqual(res["tool"], "naabu")
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["target"], "example.com")
            self.assertEqual(res["open_ports_count"], 3)
            self.assertEqual(res["unique_port_count"], 3)
            self.assertEqual(
                set(res["open_ports"]),
                {"example.com:80", "example.com:443", "93.184.216.34:8080"},
            )

            with open(os.path.join(tmp, "ports.txt"), "r", encoding="utf-8") as pf:
                saved_ports = [line.strip() for line in pf if line.strip()]
            self.assertEqual(len(saved_ports), 3)

            with open(os.path.join(tmp, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "completed")
            self.assertEqual(meta["ports_spec"], "80,443,8080")
            self.assertEqual(meta["duplicate_count"], 1)
            self.assertEqual(meta["invalid_count"], 2)

            self.assertGreaterEqual(mock_status.call_count, 2)
            for call in mock_status.call_args_list:
                self.assertEqual(call.args[1], "naabu")
                self.assertNotEqual(call.kwargs.get("stage"), "phase1_discovery")

    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool", return_value=(False, "naabu exited 1"))
    def test_05_run_standalone_naabu_failure_returns_honest_failed_status(
        self,
        _mock_docker,
        _mock_status,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_naabu(
                target="example.com",
                ports="80,443",
                session_dir=tmp,
                scan_id="standalone_naabu_fail05",
            )

            self.assertEqual(res["tool"], "naabu")
            self.assertEqual(res["status"], "failed")
            self.assertEqual(res["open_ports_count"], 0)
            self.assertEqual(res["open_ports"], [])
            self.assertIn("naabu exited 1", res["error"])

            with open(os.path.join(tmp, "naabu_metadata.json"), "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            self.assertEqual(meta["mode"], "standalone")
            self.assertEqual(meta["status"], "failed")

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_06_api_naabu_endpoint_rejects_unsafe_ports_with_400_without_celery(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987655, username="naabu_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)

            for bad_ports in ("-config /etc/passwd", "99999", "1-65535", "abc"):
                resp = client.post(
                    "/api/tools/naabu",
                    json={"target": "93.184.216.34", "ports": bad_ports},
                )
                self.assertEqual(resp.status_code, 400, f"Expected 400 for ports='{bad_ports}'")
            mock_apply_async.assert_not_called()

            # Valid custom ports should normalize and dispatch cleanly
            mock_task = MagicMock()
            mock_task.id = "task_naabu_valid_06"
            mock_apply_async.return_value = mock_task

            ok_resp = client.post(
                "/api/tools/naabu",
                json={"target": "93.184.216.34", "ports": " 80 , 443 "},
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertEqual(ok_resp.json()["status"], "scheduled")
            mock_apply_async.assert_called_once()
            dispatched_args = mock_apply_async.call_args.kwargs["args"]
            self.assertEqual(dispatched_args[3], {"ports": "80,443"})
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_07_naabu_module_imports_zero_sequential_or_origin_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import core.standalone_tools.naabu_standalone; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.origin_recon', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.pipeline', "
            "'core.sequential_execution_planner', "
            "'core.execution_engine'"
            "]; "
            "loaded = [m for m in forbidden if m in sys.modules]; "
            "print(json.dumps(loaded))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "[]", f"Forbidden imports loaded: {proc.stdout}")

    def test_08_validate_ports_arabic_comma_exact_volume_and_target_normalization(self):
        flags, mode, spec = validate_and_normalize_ports("80، 443، 8080-8082")
        self.assertEqual(flags, ["-p", "80,443,8080-8082"])
        self.assertEqual(mode, "custom")
        self.assertEqual(spec, "80,443,8080-8082")

        # Overlapping ranges should count unique ports accurately
        self.assertEqual(_estimate_ports_volume("custom", "80,443,8080-8082,8081-8084"), 7)
        self.assertEqual(_estimate_ports_volume("curated-34", DEFAULT_STANDALONE_NAABU_PORTS), 34)
        self.assertEqual(_estimate_ports_volume("top-100", "top-100"), 100)
        self.assertEqual(_estimate_ports_volume("top-1000", "top-1000"), 1000)

        self.assertEqual(normalize_target_host("https://Example.COM:8443/login?a=1#frag"), "example.com")
        self.assertEqual(normalize_target_host("[2606:2800:220:1:248:1893:25c8:1946]:443"), "2606:2800:220:1:248:1893:25c8:1946")
        for bad_target in ("-config", "example.com id", "user@example.com", ""):
            self.assertIsNone(normalize_target_host(bad_target))

    @patch("core.target_validator.is_safe_host_or_ip", return_value=(True, ""))
    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_09_api_naabu_accepts_full_urls_and_normalizes_target(
        self,
        mock_apply_async,
        _mock_reachable,
        _mock_safe,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987656, username="naabu_url_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            mock_task = MagicMock()
            mock_task.id = "task_naabu_url_09"
            mock_apply_async.return_value = mock_task

            resp = client.post(
                "/api/tools/naabu",
                json={"target": "https://Example.COM:8443/login?a=1#top", "ports": "80،443"},
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(resp.json()["status"], "scheduled")
            dispatched_args = mock_apply_async.call_args.kwargs["args"]
            self.assertEqual(dispatched_args[2], "example.com")
            self.assertEqual(dispatched_args[3], {"ports": "80,443"})
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    @patch("core.tasks.is_celery_broker_reachable", return_value=True)
    @patch("core.tasks.celery_run_standalone_tool.apply_async")
    def test_10_api_naabu_blocks_ssrf_private_and_injection_targets(
        self,
        mock_apply_async,
        _mock_reachable,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from main import app
        from models.user import User as _User

        owner = _User(id=987657, username="naabu_ssrf_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        try:
            client = TestClient(app)
            blocked_targets = [
                "192.168.1.1",
                "127.0.0.1",
                "http://127.0.0.1:8000/admin",
                "169.254.169.254",
                "localhost",
                "-p 80 example.com",
                "example.com;id",
                "ftp://example.com",
                "admin@example.com",
            ]
            for bad_t in blocked_targets:
                resp = client.post("/api/tools/naabu", json={"target": bad_t})
                self.assertEqual(resp.status_code, 400, f"Expected 400 for target='{bad_t}'")
            mock_apply_async.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_11_parse_naabu_preserves_ip_classifies_risk_and_builds_accurate_urls(self):
        raw_lines = [
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":80,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":443,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":8443,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":22,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":23,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":3306,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":6379,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":2375,"protocol":"tcp"}',
            '{"host":"scanme.nmap.org","ip":"45.33.32.156","port":12345,"protocol":"tcp"}',
        ]
        parsed = parse_naabu_output(raw_lines, "scanme.nmap.org")
        details = parsed["port_details"]
        by_port = {item["port"]: item for item in details}

        self.assertEqual(parsed["valid_count"], 9)
        self.assertEqual(parsed["observed_ips"], ["45.33.32.156"])
        self.assertEqual(parsed["web_ports_count"], 4)   # 80, 443, 8443, 2375
        self.assertEqual(parsed["high_risk_ports_count"], 4)  # 23, 3306, 6379, 2375

        # Accurate HTTPS vs HTTP URLs (regression check against http://host:443 bug)
        self.assertEqual(by_port[443]["web_url"], "https://scanme.nmap.org")
        self.assertEqual(by_port[8443]["web_url"], "https://scanme.nmap.org:8443")
        self.assertEqual(by_port[80]["web_url"], "http://scanme.nmap.org")
        self.assertIsNone(by_port[22]["web_url"])
        self.assertIsNone(by_port[3306]["web_url"])

        # Preserved IP & accurate risk classification
        for entry in details:
            self.assertEqual(entry["ip"], "45.33.32.156")
        self.assertEqual(by_port[23]["risk_level"], "critical")
        self.assertEqual(by_port[3306]["risk_level"], "critical")
        self.assertEqual(by_port[6379]["risk_level"], "critical")
        self.assertEqual(by_port[2375]["risk_level"], "critical")
        self.assertEqual(by_port[22]["risk_level"], "medium")
        self.assertEqual(by_port[12345]["risk_level"], "low")

        # Critical ports must sort ahead of medium & low ports
        first_four_risks = [d["risk_level"] for d in details[:4]]
        self.assertEqual(first_four_risks, ["critical", "critical", "critical", "critical"])

        # Direct classify_port check with IPv6 bracketing
        ipv6_intel = classify_port("2606:2800:220:1::", 8443)
        self.assertEqual(ipv6_intel["web_url"], "https://[2606:2800:220:1::]:8443")

    @patch("core.standalone_tools.naabu_standalone.is_scan_cancelled")
    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_12_failure_propagates_error_message_cancellation_and_zero_port_diagnostics(
        self,
        mock_docker,
        mock_status,
        mock_cancelled,
    ):
        # 1. Failure sets both error and error_message + failed status flags
        mock_cancelled.return_value = False
        mock_docker.return_value = (False, "docker daemon timeout")
        with tempfile.TemporaryDirectory() as tmp1:
            fail_res = run_standalone_naabu(
                target="45.33.32.156",
                ports="80,443",
                session_dir=tmp1,
                scan_id="standalone_naabu_fail12",
            )
            self.assertEqual(fail_res["status"], "failed")
            self.assertEqual(fail_res["error_message"], "docker daemon timeout")
            self.assertEqual(fail_res["error"], "docker daemon timeout")
            last_call = mock_status.call_args_list[-1]
            self.assertEqual(last_call.kwargs.get("status"), "failed")
            self.assertTrue(last_call.kwargs.get("has_error"))
            self.assertEqual(last_call.kwargs.get("error"), "docker daemon timeout")

        # 2. Pre-run cancellation aborts cleanly without invoking Docker
        mock_docker.reset_mock()
        mock_cancelled.return_value = True
        with tempfile.TemporaryDirectory() as tmp2:
            stop_res = run_standalone_naabu(
                target="45.33.32.156",
                ports="80,443",
                session_dir=tmp2,
                scan_id="standalone_naabu_stop12",
            )
            self.assertEqual(stop_res["status"], "stopped")
            self.assertEqual(stop_res["diagnosis_status"], "stopped")
            mock_docker.assert_not_called()

        # 3. Zero open ports with resolved IP + large-scan adaptive tuning
        mock_cancelled.return_value = False
        captured = []

        def fake_large_empty(*, image, args, volume_dir, timeout, scan_id):
            captured.append(list(args))
            return True, ""

        mock_docker.side_effect = fake_large_empty
        with patch(
            "core.standalone_tools.naabu_standalone._resolve_target_ipv4",
            return_value=(True, ["45.33.32.156"]),
        ), tempfile.TemporaryDirectory() as tmp3:
            empty_res = run_standalone_naabu(
                target="example.com",
                ports="top-1000",
                session_dir=tmp3,
                scan_id="standalone_naabu_empty12",
            )
            self.assertEqual(empty_res["status"], "success")
            self.assertEqual(empty_res["open_ports_count"], 0)
            self.assertEqual(empty_res["ports_scanned_count"], 1000)
            self.assertEqual(empty_res["diagnosis_status"], "no_open_ports")
            self.assertTrue(empty_res["dns_resolved"])
            self.assertEqual(empty_res["resolved_ips"], ["45.33.32.156"])
            self.assertIn("45.33.32.156", empty_res["summary"])
            # Adaptive large-scan flags
            t_idx = captured[0].index("-timeout")
            r_idx = captured[0].index("-retries")
            self.assertEqual(captured[0][t_idx + 1], "3s")
            self.assertEqual(captured[0][r_idx + 1], "2")

        # 4. Zero open ports when DNS fails
        with patch(
            "core.standalone_tools.naabu_standalone._resolve_target_ipv4",
            return_value=(False, []),
        ), tempfile.TemporaryDirectory() as tmp4:
            dns_fail_res = run_standalone_naabu(
                target="nonexistent-host.example.com",
                ports=None,
                session_dir=tmp4,
                scan_id="standalone_naabu_nodns12",
            )
            self.assertEqual(dns_fail_res["diagnosis_status"], "dns_unresolved")
            self.assertFalse(dns_fail_res["dns_resolved"])
            self.assertEqual(dns_fail_res["ports_scanned_count"], 34)

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_13_save_to_db_persists_non_null_open_ports_and_zero_port_audit(
        self,
        _mock_create,
        mock_save_assets,
        mock_complete,
    ):
        from fastapi.testclient import TestClient
        from core.db_service import _extract_port
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987658, username="naabu_db_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            client = TestClient(app)

            # 1. Enriched port_details persistence
            resp = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "naabu",
                    "target": "scanme.nmap.org",
                    "results": {
                        "ports_mode": "top-100",
                        "ports_scanned": "top-100",
                        "ports_scanned_count": 100,
                        "open_ports_count": 3,
                        "unique_port_count": 3,
                        "web_ports_count": 1,
                        "high_risk_ports_count": 1,
                        "resolved_ips": ["45.33.32.156"],
                        "diagnosis_status": "ports_found",
                        "port_details": [
                            {
                                "endpoint": "scanme.nmap.org:3306",
                                "host": "scanme.nmap.org",
                                "ip": "45.33.32.156",
                                "port": 3306,
                                "protocol": "tcp",
                                "service": "MySQL / MariaDB",
                                "category": "database",
                                "risk_level": "critical",
                                "is_web": False,
                                "web_url": None,
                                "exposure_note": "قاعدة بيانات مكشوفة",
                            },
                            {
                                "endpoint": "scanme.nmap.org:443",
                                "host": "scanme.nmap.org",
                                "ip": "45.33.32.156",
                                "port": 443,
                                "protocol": "tcp",
                                "service": "HTTPS",
                                "category": "web",
                                "risk_level": "low",
                                "is_web": True,
                                "web_url": "https://scanme.nmap.org",
                                "exposure_note": "خدمة ويب مشفّرة",
                            },
                            {
                                "endpoint": "scanme.nmap.org:22",
                                "host": "scanme.nmap.org",
                                "ip": "45.33.32.156",
                                "port": 22,
                                "protocol": "tcp",
                                "service": "SSH",
                                "category": "remote_access",
                                "risk_level": "medium",
                                "is_web": False,
                                "web_url": None,
                                "exposure_note": "وصول إداري عن بُعد",
                            },
                        ],
                    },
                },
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual(body["status"], "success")
            self.assertTrue(body["scan_id"].startswith("standalone_naabu_"))

            saved_list = mock_save_assets.call_args.args[2]
            self.assertEqual(len(saved_list), 3)
            extracted_ports = [
                _extract_port(item["url"], str(item.get("port", "")))
                for item in saved_list
            ]
            self.assertEqual(extracted_ports, ["3306", "443", "22"])
            self.assertEqual(saved_list[0]["url"], "tcp://scanme.nmap.org:3306")
            self.assertEqual(saved_list[1]["url"], "https://scanme.nmap.org")
            self.assertEqual(saved_list[2]["url"], "tcp://scanme.nmap.org:22")

            stats_summary = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(stats_summary["total_assets"], 3)
            self.assertEqual(stats_summary["ports_mode"], "top-100")
            self.assertEqual(stats_summary["ports_scanned_count"], 100)
            self.assertEqual(stats_summary["high_risk_ports_count"], 1)

            # 2. Zero open ports persists 1 audit asset cleanly
            mock_save_assets.reset_mock()
            resp_zero = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "naabu",
                    "target": "filtered.example.com",
                    "results": {
                        "ports_mode": "curated-34",
                        "ports_scanned_count": 34,
                        "open_ports_count": 0,
                        "open_ports": [],
                        "port_details": [],
                        "resolved_ips": ["93.184.216.34"],
                        "diagnosis_status": "no_open_ports",
                        "summary": "اكتمل الفحص دون منافذ مفتوحة",
                    },
                },
            )
            self.assertEqual(resp_zero.status_code, 200, resp_zero.text)
            self.assertEqual(resp_zero.json()["status"], "success")
            audit_list = mock_save_assets.call_args.args[2]
            self.assertEqual(len(audit_list), 1)
            self.assertEqual(audit_list[0]["hosting_type"], "naabu_audit")
            zero_stats = mock_complete.call_args.kwargs["stats_summary"]
            self.assertEqual(zero_stats["total_assets"], 1)
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    @patch("core.standalone_tools.naabu_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_14_ipv6_uses_iv6_and_three_tier_rate_tuning(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        captured = []

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            captured.append(list(args))
            return True, ""

        mock_docker.side_effect = fake_docker

        # 1. Explicit IPv6 literal with small scan (<=100 ports) -> -iv 6, -rate 50
        with tempfile.TemporaryDirectory() as tmp1:
            res_v6 = run_standalone_naabu(
                target="2606:2800:220:1:248:1893:25c8:1946",
                ports="top-100",
                session_dir=tmp1,
                scan_id="standalone_naabu_v6_14",
            )
            self.assertEqual(res_v6["ip_version"], "6")
            self.assertEqual(captured[0][captured[0].index("-iv") + 1], "6")
            self.assertEqual(captured[0][captured[0].index("-rate") + 1], "50")

        # 2. Medium scan (101..200 ports) on IPv4 -> -iv 4, -rate 100
        with tempfile.TemporaryDirectory() as tmp2:
            res_med = run_standalone_naabu(
                target="45.33.32.156",
                ports="8000-8150",
                session_dir=tmp2,
                scan_id="standalone_naabu_med_14",
            )
            self.assertEqual(res_med["ip_version"], "4")
            self.assertEqual(captured[1][captured[1].index("-iv") + 1], "4")
            self.assertEqual(captured[1][captured[1].index("-rate") + 1], "100")
            self.assertEqual(captured[1][captured[1].index("-retries") + 1], "3")

    @patch("core.standalone_tools.naabu_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_15_dns_rebinding_guard_filters_private_ips_in_output(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        rebinding_lines = [
            '{"host":"rebind.example.com","ip":"127.0.0.1","port":8080}',
            '{"host":"rebind.example.com","ip":"192.168.1.10","port":22}',
            '{"host":"rebind.example.com","ip":"169.254.169.254","port":80}',
            '{"host":"rebind.example.com","ip":"172.17.0.1","port":2375}',
            '{"host":"rebind.example.com","ip":"::1","port":6379}',
            '{"host":"rebind.example.com","ip":"93.184.216.34","port":443}',
        ]
        parsed_public = parse_naabu_output(rebinding_lines, "rebind.example.com", allow_private_ips=False)
        self.assertEqual(parsed_public["valid_count"], 1)
        self.assertEqual(parsed_public["filtered_unsafe_ips"], 5)
        self.assertEqual(parsed_public["open_ports"], ["rebind.example.com:443"])

        # Authorized local target preserves private IPs
        parsed_local = parse_naabu_output(
            ['{"host":"juice-shop","ip":"172.18.0.5","port":3000}'],
            "juice-shop",
            allow_private_ips=True,
        )
        self.assertEqual(parsed_local["valid_count"], 1)
        self.assertEqual(parsed_local["filtered_unsafe_ips"], 0)

        # Full run where all outputs rebind to private IPs reports blocked_private_ip
        mock_docker.return_value = (
            True,
            '{"host":"rebind.example.com","ip":"127.0.0.1","port":80}\n'
            '{"host":"rebind.example.com","ip":"169.254.169.254","port":80}\n',
        )
        with patch(
            "core.standalone_tools.naabu_standalone._resolve_target_ipv4",
            return_value=(True, ["127.0.0.1"]),
        ), tempfile.TemporaryDirectory() as tmp:
            res = run_standalone_naabu(
                target="rebind.example.com",
                ports="80",
                session_dir=tmp,
                scan_id="standalone_naabu_rebind15",
            )
            self.assertEqual(res["open_ports_count"], 0)
            self.assertEqual(res["filtered_unsafe_ips"], 2)
            self.assertEqual(res["diagnosis_status"], "blocked_private_ip")

    @patch("core.standalone_tools.naabu_standalone.is_scan_cancelled", return_value=False)
    @patch("core.standalone_tools.naabu_standalone.update_standalone_status")
    @patch("core.standalone_tools.naabu_standalone.run_docker_tool")
    def test_16_port_spoofing_detector_flags_tarpit_targets(
        self,
        mock_docker,
        _mock_status,
        _mock_cancelled,
    ):
        tarpit_output = "\n".join(
            f'{{"host":"tarpit.example.com","ip":"45.33.32.156","port":{p}}}'
            for p in range(1000, 1085)
        ) + "\n"
        mock_docker.return_value = (True, tarpit_output)
        with tempfile.TemporaryDirectory() as tmp1:
            res_spoof = run_standalone_naabu(
                target="tarpit.example.com",
                ports="top-100",
                session_dir=tmp1,
                scan_id="standalone_naabu_spoof16",
            )
            self.assertEqual(res_spoof["open_ports_count"], 85)
            self.assertTrue(res_spoof["port_spoofing_suspected"])
            self.assertIn("Port Spoofing", res_spoof["summary"])

        mock_docker.return_value = (
            True,
            '{"host":"normal.example.com","ip":"45.33.32.156","port":80}\n'
            '{"host":"normal.example.com","ip":"45.33.32.156","port":443}\n',
        )
        with tempfile.TemporaryDirectory() as tmp2:
            res_norm = run_standalone_naabu(
                target="normal.example.com",
                ports="top-100",
                session_dir=tmp2,
                scan_id="standalone_naabu_norm16",
            )
            self.assertFalse(res_norm["port_spoofing_suspected"])

    @patch("routers.standalone.hub_router.complete_scan_session")
    @patch("routers.standalone.hub_router.save_discovered_assets")
    @patch("routers.standalone.hub_router.create_target_and_session")
    def test_17_save_to_db_preserves_ipv6_domain_and_caps_spoofed_assets(
        self,
        mock_create,
        mock_save_assets,
        mock_complete,
    ):
        from fastapi.testclient import TestClient
        from core.dependencies import get_current_user
        from database import get_db
        from main import app
        from models.user import User as _User

        owner = _User(id=987659, username="naabu_v6_db_tester", role="analyst", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: owner
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            client = TestClient(app)

            # 1. IPv6 target is preserved intact (not truncated at first ':')
            ipv6 = "2606:2800:220:1:248:1893:25c8:1946"
            resp_v6 = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "naabu",
                    "target": ipv6,
                    "results": {
                        "ip_version": "6",
                        "ports_mode": "custom",
                        "ports_scanned_count": 2,
                        "open_ports_count": 0,
                        "open_ports": [],
                        "port_details": [],
                        "diagnosis_status": "no_open_ports",
                    },
                },
            )
            self.assertEqual(resp_v6.status_code, 200, resp_v6.text)
            self.assertEqual(mock_create.call_args.args[1], ipv6)
            saved_v6_audit = mock_save_assets.call_args.args[2][0]
            self.assertEqual(saved_v6_audit["url"], f"tcp://[{ipv6}]")

            # 2. Target with ?query#fragment strips cleanly
            mock_create.reset_mock()
            resp_q = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "naabu",
                    "target": "Alixye.COM?foo=1#bar",
                    "results": {"open_ports": [], "port_details": []},
                },
            )
            self.assertEqual(resp_q.status_code, 200, resp_q.text)
            self.assertEqual(mock_create.call_args.args[1], "alixye.com")

            # 3. Port spoofing caps persisted assets at 100
            mock_save_assets.reset_mock()
            spoof_details = [
                {
                    "endpoint": f"tarpit.example.com:{p}",
                    "host": "tarpit.example.com",
                    "ip": "45.33.32.156",
                    "port": p,
                    "protocol": "tcp",
                    "service": f"TCP/{p}",
                    "category": "network",
                    "risk_level": "low",
                    "is_web": False,
                    "web_url": None,
                    "exposure_note": "spoof",
                }
                for p in range(2000, 2150)
            ]
            resp_cap = client.post(
                "/api/tools/save-to-db",
                json={
                    "tool": "naabu",
                    "target": "tarpit.example.com",
                    "results": {
                        "ports_mode": "top-1000",
                        "ports_scanned_count": 1000,
                        "open_ports_count": 150,
                        "port_spoofing_suspected": True,
                        "port_details": spoof_details,
                    },
                },
            )
            self.assertEqual(resp_cap.status_code, 200, resp_cap.text)
            saved_capped = mock_save_assets.call_args.args[2]
            self.assertEqual(len(saved_capped), 100)
            cap_stats = mock_complete.call_args.kwargs["stats_summary"]
            self.assertTrue(cap_stats["port_spoofing_suspected"])
            self.assertTrue(cap_stats["assets_capped"])
            self.assertEqual(cap_stats["total_assets"], 100)
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    def test_18_save_to_db_preserves_source_scan_id_and_is_idempotent(self):
        """save-to-db must persist under original standalone scan_id, prevent duplicates on re-save, and block cross-owner hijack."""
        from types import SimpleNamespace
        from fastapi.testclient import TestClient
        from main import app
        from core.dependencies import get_current_user
        from database import get_db

        fake_user = SimpleNamespace(id=77, username="naabu_owner", role="admin")
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = None

        app.dependency_overrides[get_current_user] = lambda: fake_user
        app.dependency_overrides[get_db] = lambda: mock_db

        source_sid = "standalone_naabu_20261221_001151_12a259_alixye.com"
        try:
            client = TestClient(app)
            with patch("routers.standalone.hub_router.create_target_and_session") as mock_create, \
                 patch("routers.standalone.hub_router.save_discovered_assets") as mock_save, \
                 patch("routers.standalone.hub_router.complete_scan_session") as mock_complete, \
                 patch("routers.standalone.hub_router.get_status", return_value={"owner_id": 77}):
                # 1. First save creates DB row with the EXACT original scan_id (not a new random duplicate)
                r1 = client.post(
                    "/api/tools/save-to-db",
                    json={
                        "tool": "naabu",
                        "target": "alixye.com",
                        "results": {
                            "scan_id": source_sid,
                            "ports_mode": "curated-34",
                            "open_ports_count": 2,
                            "open_ports": ["alixye.com:80", "alixye.com:443"],
                        },
                    },
                )
                self.assertEqual(r1.status_code, 200, r1.text)
                body1 = r1.json()
                self.assertEqual(body1["scan_id"], source_sid)
                self.assertFalse(body1["already_persisted"])
                mock_create.assert_called_once()
                self.assertEqual(mock_create.call_args.args[2], source_sid)
                mock_save.assert_called_once()
                mock_complete.assert_called_once()

                # 2. Second save on the same scan_id reuses existing DB row without duplicating
                mock_create.reset_mock()
                mock_db.query.return_value.filter.return_value.first.return_value = SimpleNamespace(
                    scan_id=source_sid, owner_id=77, status="completed"
                )
                r2 = client.post(
                    "/api/tools/save-to-db",
                    json={
                        "tool": "naabu",
                        "target": "alixye.com",
                        "results": {
                            "scan_id": source_sid,
                            "ports_mode": "curated-34",
                            "open_ports_count": 2,
                            "open_ports": ["alixye.com:80", "alixye.com:443"],
                        },
                    },
                )
                self.assertEqual(r2.status_code, 200, r2.text)
                body2 = r2.json()
                self.assertEqual(body2["scan_id"], source_sid)
                self.assertTrue(body2["already_persisted"])
                mock_create.assert_not_called()

                # 3. Attempting to persist under another user's scan_id is strictly rejected (403)
                mock_db.query.return_value.filter.return_value.first.return_value = SimpleNamespace(
                    scan_id=source_sid, owner_id=999, status="completed"
                )
                r3 = client.post(
                    "/api/tools/save-to-db",
                    json={
                        "tool": "naabu",
                        "target": "alixye.com",
                        "results": {
                            "scan_id": source_sid,
                            "open_ports": ["alixye.com:80"],
                        },
                    },
                )
                self.assertEqual(r3.status_code, 403, r3.text)
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)


if __name__ == "__main__":
    unittest.main()
