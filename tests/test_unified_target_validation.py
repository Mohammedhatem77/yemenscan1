"""
Comprehensive Test Suite: Unified Target Validation, Normalization & Isolated Local Lab Support.

Covers Sections 12.1 through 12.7:
  - 12.1 Syntax, normalization, IPv6, IDNA/punycode, idempotency, redaction, error codes
  - 12.2 Server-only policy gating, production lock-down, permanent infra/metadata protection
  - 12.3 DNS rebinding, private/CGNAT/link-local SSRF, fail-closed DNS, redirect hop guard
  - 12.4 Sequential pipeline integration (Subfinder not_applicable, Naabu ports, HTTPX seed URLs,
         IPv6 unsupported gating, planner/DAST ingestion, standalone parity)
  - 12.5 FastAPI ingress & Celery worker bypass resistance (stage swap, option override, request/header
         override attempt, tampered status.json, origin-ip lockdown)
  - 12.6 Docker network isolation enforcement (Internal=True, zero infra containers, no PREFER_LOCAL_TOOLS
         bypass, live Docker internal bridge check when daemon is reachable)
"""

import json
import os
import socket
import subprocess
import sys
import uuid
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core import runner, session as session_mod, target_validator as tv
from core.dast_readiness import DastInputCollector
from core.execution_engine import (
    run_stage1_pipeline,
    run_tool_in_session,
)
from core.standalone_tools import run_standalone_nuclei_task as run_standalone_nuclei
from core.standalone_tools.naabu_standalone import run_standalone_naabu
from core.standalone_tools.subfinder_standalone import run_standalone_subfinder
from core.standalone_tools.wapiti_standalone import run_standalone_wapiti
from core.nuclei_standalone import build_standalone_nuclei_args
from core.sequential_execution_planner import SequentialAssetCollector
from core.stage1_discovery import run_naabu, run_subfinder
from core.tasks import celery_run_stage1, celery_run_standalone_tool
from main import app


# ===========================================================================
# Helpers & Fixtures
# ===========================================================================

def _mock_isolated_lab_network(name: str = "yemenscan_lab_net", extra_containers=None):
    containers = {"c_lab": {"Name": "dvwa-lab", "IPv4Address": "172.28.0.2/16"}}
    if extra_containers:
        containers.update(extra_containers)
    return {
        "Name": name,
        "Driver": "bridge",
        "Internal": True,
        "Containers": containers,
    }


@pytest.fixture
def clean_env(monkeypatch):
    for k in (
        "YEMENSCAN_ENV",
        "APP_ENV",
        "ENVIRONMENT",
        "YEMENSCAN_ALLOW_LOCAL_LAB",
        "ALLOW_LOCAL_LAB",
        "YEMENSCAN_LAB_TARGETS",
        "LAB_TARGET_REGISTRY",
        "YEMENSCAN_LAB_NETWORK",
        "PREFER_LOCAL_TOOLS",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("YEMENSCAN_ENV", "production")
    monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "false")
    return monkeypatch


@pytest.fixture
def active_lab_env(monkeypatch):
    monkeypatch.setenv("YEMENSCAN_ENV", "development")
    monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
    monkeypatch.setenv("YEMENSCAN_LAB_NETWORK", "yemenscan_lab_net")
    monkeypatch.setenv(
        "YEMENSCAN_LAB_TARGETS",
        json.dumps([
            {
                "id": "dvwa-local",
                "hosts": ["dvwa-lab", "lab.internal.test", "127.0.0.1"],
                "ports": [80, 8000, 8080],
                "network": "yemenscan_lab_net",
            }
        ]),
    )
    return monkeypatch


# ===========================================================================
# 12.1 Target Syntax, Normalization, IPv6, Redaction & Error Codes
# ===========================================================================

class TestTargetSyntaxAndNormalization:

    def test_domain_and_subdomain_normalization_and_idempotency(self):
        p1 = tv.parse_and_normalize_target("  API.Example.COM. ")
        assert p1.target_kind == "domain"
        assert p1.input_kind == "host"
        assert p1.normalized_host == "api.example.com"
        assert p1.explicit_port is None
        assert p1.origin is None

        # Idempotent
        p2 = tv.parse_and_normalize_target(p1.redacted_display())
        assert p2.normalized_host == p1.normalized_host
        assert p2.redacted_display() == p1.redacted_display()

    def test_public_ipv4_and_ipv4_with_port(self):
        p_ip = tv.parse_and_normalize_target("1.1.1.1")
        assert p_ip.target_kind == "ipv4"
        assert p_ip.normalized_host == "1.1.1.1"
        assert p_ip.explicit_port is None

        p_hp = tv.parse_and_normalize_target("8.8.8.8:8443")
        assert p_hp.target_kind == "ipv4"
        assert p_hp.input_kind == "host_port"
        assert p_hp.normalized_host == "8.8.8.8"
        assert p_hp.explicit_port == 8443
        assert tv.normalize_host_port_value("8.8.8.8:8443") == "8.8.8.8:8443"

    def test_ipv6_bare_bracketed_port_and_url(self):
        p_bare = tv.parse_and_normalize_target("2001:4860:4860::8888")
        assert p_bare.target_kind == "ipv6"
        assert p_bare.normalized_host == "2001:4860:4860::8888"
        assert p_bare.url_host == "[2001:4860:4860::8888]"
        assert p_bare.explicit_port is None

        p_br = tv.parse_and_normalize_target("[2001:4860:4860::8888]:8443")
        assert p_br.target_kind == "ipv6"
        assert p_br.input_kind == "host_port"
        assert p_br.normalized_host == "2001:4860:4860::8888"
        assert p_br.explicit_port == 8443

        p_url = tv.parse_and_normalize_target("https://[2001:4860:4860::8888]:8443/v1/health?ok=1")
        assert p_url.target_kind == "ipv6"
        assert p_url.input_kind == "url"
        assert p_url.scheme == "https"
        assert p_url.normalized_host == "2001:4860:4860::8888"
        assert p_url.explicit_port == 8443
        assert p_url.path == "/v1/health"
        assert p_url.query == "ok=1"
        assert p_url.origin == "https://[2001:4860:4860::8888]:8443"
        assert tv.extract_normalized_host(p_url.origin) == "2001:4860:4860::8888"
        assert tv.normalize_origin_value("[2001:4860:4860::8888]:8443", default_scheme="https") == "https://[2001:4860:4860::8888]:8443"

    def test_url_preserves_scheme_explicit_port_path_and_redacts_secret_query(self):
        p = tv.parse_and_normalize_target("HTTPS://Example.COM:8443/api/items?page=2&token=supersecretvalue#frag")
        assert p.scheme == "https"
        assert p.normalized_host == "example.com"
        assert p.explicit_port == 8443
        assert p.path == "/api/items"
        assert p.has_sensitive_query is True
        safe_d = p.to_safe_dict()
        assert "supersecretvalue" not in safe_d["query"]
        assert "supersecretvalue" not in p.redacted_display()
        assert "page=2" in safe_d["query"]
        assert "REDACTED" in safe_d["query"]
        assert p.origin == "https://example.com:8443"
        assert p.had_fragment is True

    @pytest.mark.parametrize(
        "bad_input,expected_code",
        [
            ("", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("ftp://example.com/file", tv.TargetErrorCode.UNSUPPORTED_TARGET_SCHEME),
            ("javascript:alert(1)", tv.TargetErrorCode.UNSUPPORTED_TARGET_SCHEME),
            ("file:///etc/passwd", tv.TargetErrorCode.UNSUPPORTED_TARGET_SCHEME),
            ("http://user:pass@example.com", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("example.com;id", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("example.com`whoami`", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("example.com:0", tv.TargetErrorCode.INVALID_TARGET_PORT),
            ("example.com:70000", tv.TargetErrorCode.INVALID_TARGET_PORT),
            ("*.example.com", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("192.168.1.0/24", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("2130706433", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
            ("0x7f000001", tv.TargetErrorCode.INVALID_TARGET_FORMAT),
        ],
    )
    def test_rejected_inputs_and_error_codes(self, bad_input, expected_code):
        with pytest.raises(tv.TargetValidationError) as exc_info:
            tv.parse_and_normalize_target(bad_input)
        assert exc_info.value.code == expected_code


# ===========================================================================
# 12.2 Policy & Server-Side Isolated Local Lab Authorization
# ===========================================================================

class TestPolicyAndLocalLabGating:

    @pytest.mark.parametrize(
        "local_target",
        [
            "localhost",
            "http://127.0.0.1:8000",
            "http://[::1]:8000",
            "192.168.1.10",
            "10.0.0.5",
            "172.16.0.5",
            "service.local",
            "internal.localhost",
            "0.0.0.0",
        ],
    )
    def test_production_blocks_all_local_and_private_targets(self, clean_env, local_target):
        with pytest.raises(tv.TargetValidationError) as exc:
            tv.evaluate_target_policy(local_target, check_dns=False, verify_lab_network=True)
        assert exc.value.status_code == 403
        assert exc.value.code in (
            tv.TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION,
            tv.TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
        )

    @pytest.mark.parametrize(
        "infra_target",
        [
            "db",
            "redis",
            "web",
            "worker",
            "flower",
            "http://db:5432",
            "http://redis:6379",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://host.docker.internal:8000",
            "http://100.100.100.200/latest/meta-data/",
        ],
    )
    def test_platform_infra_and_metadata_permanently_blocked_even_in_lab_mode(self, active_lab_env, infra_target):
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            with pytest.raises(tv.TargetValidationError) as exc:
                tv.evaluate_target_policy(infra_target, check_dns=False, verify_lab_network=True)
            assert exc.value.status_code == 403
            assert exc.value.code == tv.TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION

    def test_allow_lab_without_dev_env_fails_closed(self, monkeypatch):
        monkeypatch.setenv("YEMENSCAN_ENV", "production")
        monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
        monkeypatch.setenv("YEMENSCAN_LAB_TARGETS", json.dumps([{"hosts": ["dvwa-lab"], "ports": [80]}]))
        with pytest.raises(tv.TargetValidationError) as exc:
            tv.evaluate_target_policy("http://dvwa-lab:80", check_dns=False, verify_lab_network=True)
        assert exc.value.status_code == 403
        assert exc.value.code == tv.TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION

    def test_unregistered_lab_host_and_disallowed_port_fail_closed(self, active_lab_env):
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            with pytest.raises(tv.TargetValidationError) as exc_host:
                tv.evaluate_target_policy("http://unlisted-lab.local:80", check_dns=False, verify_lab_network=True)
            assert exc_host.value.status_code == 403
            assert exc_host.value.code == tv.TargetErrorCode.LABORATORY_TARGET_NOT_REGISTERED

            with pytest.raises(tv.TargetValidationError) as exc_port:
                tv.evaluate_target_policy("http://dvwa-lab:9999", check_dns=False, verify_lab_network=True)
            assert exc_port.value.status_code == 403
            assert exc_port.value.code == tv.TargetErrorCode.LABORATORY_PORT_NOT_AUTHORIZED

    def test_verified_isolated_lab_succeeds_with_internal_docker_network(self, active_lab_env):
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            decision = tv.validate_target_decision(
                "http://dvwa-lab:8000/login?next=/home&token=secret123",
                check_dns=False,
                verify_lab_network=True,
            )
            assert decision.authorization.authorization_mode == "local_lab"
            assert decision.network_isolation_required is True
            assert decision.lab_network_name == "yemenscan_lab_net"
            assert decision.effective_host == "dvwa-lab"
            assert decision.effective_port == 8000
            audit = decision.to_audit_dict()
            assert "secret123" not in json.dumps(audit)
            assert audit["authorization"]["authorization_mode"] == "local_lab"


# ===========================================================================
# 12.3 SSRF & DNS Rebinding Protection
# ===========================================================================

class TestSsrfAndDnsProtection:

    def test_dns_rebinding_to_private_or_metadata_ip_rejected(self, clean_env):
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        with patch("core.target_validator.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(tv.TargetValidationError) as exc:
                tv.evaluate_target_policy("https://rebind.example.com", check_dns=True)
            assert exc.value.status_code == 403
            assert exc.value.code == tv.TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION

    def test_ipv4_mapped_ipv6_loopback_rejected(self):
        assert tv.is_safe_ip_address("::ffff:127.0.0.1") is False
        assert tv.is_safe_ip_address("::ffff:10.0.0.1") is False
        assert tv.is_safe_ip_address("1.1.1.1") is True

    def test_redirect_hop_guard_blocks_internal_or_offscope_redirect(self, clean_env):
        ok_int, _, reason_int = tv.validate_redirect_hop(
            "https://example.com/",
            "https://127.0.0.1/admin",
            allow_private=False,
        )
        assert ok_int is False
        assert reason_int

        ok_pub, next_pub, _ = tv.validate_redirect_hop(
            "https://example.com/",
            "/dashboard",
            allow_private=False,
        )
        assert ok_pub is True
        assert next_pub == "https://example.com/dashboard"


# ===========================================================================
# 12.4 Pipeline Integration, Port/URL Preservation & Tool Compatibility
# ===========================================================================

class TestPipelineAndToolIntegration:

    def test_subfinder_not_applicable_for_ip_and_local_lab(self, tmp_path, active_lab_env):
        sess_ip = tmp_path / "sess_ip"
        sess_ip.mkdir()
        ok_ip, subs_ip = run_subfinder("1.1.1.1", str(sess_ip), "scan_ip_1")
        assert ok_ip is True
        assert subs_ip == []
        meta_ip = json.loads((sess_ip / "subfinder_metadata.json").read_text(encoding="utf-8"))
        assert meta_ip["status"] == "not_applicable"
        assert meta_ip["target_kind"] == "ipv4"

        sess_lab = tmp_path / "sess_lab"
        sess_lab.mkdir()
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            decision_lab = tv.validate_target_decision("http://dvwa-lab:8000", check_dns=False, verify_lab_network=True)
            (sess_lab / "status.json").write_text(
                json.dumps({"target_domain": "dvwa-lab", "target_spec": decision_lab.to_audit_dict()}),
                encoding="utf-8",
            )
            ok_lab, subs_lab = run_subfinder("dvwa-lab", str(sess_lab), "scan_lab_1")
            assert ok_lab is True
            assert subs_lab == []
            meta_lab = json.loads((sess_lab / "subfinder_metadata.json").read_text(encoding="utf-8"))
            assert meta_lab["status"] == "not_applicable"
            assert meta_lab["authorization_mode"] == "local_lab"

    def test_tool_compatibility_matrix_contract(self, clean_env, active_lab_env):
        # IPv6 unsupported across all 6 tools
        d_v6 = tv.evaluate_target_policy("2001:4860:4860::8888", check_dns=False)
        for tool in ("subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti"):
            ok, reason = d_v6.tool_compatibility[tool]
            assert ok is False
            assert reason == tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

        # Public URL with explicit port & path works across web/api/vuln/port tools, excludes subfinder
        d_url = tv.evaluate_target_policy("https://example.com:8443/app?q=1", check_dns=False)
        assert d_url.tool_compatibility["subfinder"][0] is True  # adapts to hostname `example.com`
        for tool in ("naabu", "httpx", "kiterunner", "nuclei", "wapiti"):
            assert d_url.tool_compatibility[tool][0] is True

        # Public IPv4 disables subfinder, allows naabu/httpx/nuclei
        d_ip = tv.evaluate_target_policy("1.1.1.1", check_dns=False)
        assert d_ip.tool_compatibility["subfinder"] == (False, tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED)
        assert d_ip.tool_compatibility["naabu"][0] is True
        assert d_ip.tool_compatibility["httpx"][0] is True
        assert d_ip.tool_compatibility["nuclei"][0] is True

        # Verified isolated local lab disables subfinder, enables http/port/dast tools when HTTP scheme given
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            d_lab = tv.evaluate_target_policy("http://dvwa-lab:8000", check_dns=False, verify_lab_network=True)
            assert d_lab.tool_compatibility["subfinder"] == (False, tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED)
            for tool in ("naabu", "httpx", "kiterunner", "nuclei", "wapiti"):
                assert d_lab.tool_compatibility[tool][0] is True

    def test_naabu_blocks_ipv6_before_execution_and_writes_unsupported_metadata(self, tmp_path):
        sess = tmp_path / "sess_ipv6"
        sess.mkdir()
        with patch("core.stage1_discovery.run_docker_tool") as mock_docker:
            ok, ports = run_naabu(["2001:4860:4860::8888"], str(sess), "scan_ipv6")
            mock_docker.assert_not_called()
        assert ok is False
        assert ports == []
        meta = json.loads((sess / "naabu_metadata.json").read_text(encoding="utf-8"))
        assert meta["status"] == "unsupported"
        assert meta["error_code"] == tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

    def test_standalone_naabu_forwards_explicit_ports(self, tmp_path):
        captured = {}

        def fake_docker(*, image, args, volume_dir, timeout, scan_id):
            captured["args"] = list(args)
            targets_path = os.path.join(volume_dir, "naabu_targets.txt")
            with open(targets_path, "r", encoding="utf-8") as tf:
                captured["targets"] = [line.strip() for line in tf if line.strip()]
            return True, '{"host":"example.com","port":8443}\n'

        with patch("core.standalone_tools.naabu_standalone.run_docker_tool", side_effect=fake_docker), \
             patch("core.standalone_tools.naabu_standalone.update_standalone_status"):
            res = run_standalone_naabu(
                "example.com:8443",
                ports="80,443",
                session_dir=str(tmp_path),
                scan_id="naabu_test_1",
            )
        assert res["status"] == "success"
        assert captured["targets"] == ["example.com"]
        p_flag_idx = captured["args"].index("-p")
        assert captured["args"][p_flag_idx + 1] == "8443,80,443"

        # Also verify run_naabu actually formats `-p 8443,80,443` cleanly without brackets
        sess_nb = tmp_path / "sess_nb_ports"
        sess_nb.mkdir()
        with patch("core.stage1_discovery.run_docker_tool", return_value=(True, "")) as mock_docker:
            run_naabu(["example.com"], str(sess_nb), "naabu_cli_test", target_ports="8443,80,443")
            cli_args = mock_docker.call_args.kwargs.get("args") or mock_docker.call_args.args[1]
            p_idx = cli_args.index("-p")
            assert cli_args[p_idx + 1] == "8443,80,443"

    def test_standalone_nuclei_lna_only_when_isolated_lab_network(self):
        pub_args = build_standalone_nuclei_args(
            targets_path="/data/nuclei_targets.txt",
            selected_template_arg="/opt/nuclei-templates/http",
            output_path="/data/nuclei_raw.jsonl",
            isolated_lab_network=False,
        )
        assert "-lna" in pub_args
        assert "-iv" in pub_args and "4" in pub_args

        lab_args = build_standalone_nuclei_args(
            targets_path="/data/nuclei_targets.txt",
            selected_template_arg="/opt/nuclei-templates/http",
            output_path="/data/nuclei_raw.jsonl",
            isolated_lab_network=True,
        )
        assert "-lna" not in lab_args

    def test_planner_and_dast_collector_ingest_seed_urls_without_breaking_active_urls(self, tmp_path):
        sess = tmp_path / "sess_seed"
        sess.mkdir()
        (sess / "active_urls.txt").write_text("https://example.com:8443\n", encoding="utf-8")
        (sess / "seed_urls.json").write_text(
            json.dumps({"seed_urls": ["https://example.com:8443/search?q=1"]}),
            encoding="utf-8",
        )
        inv = SequentialAssetCollector.from_session_dir(
            str(sess),
            target="example.com",
            authorized_scopes=["example.com"],
        )
        assert "https://example.com:8443/search?q=1" in inv.web_urls
        assert "https://example.com:8443" in inv.web_origins
        assert any(r.url == "https://example.com:8443/search?q=1" and r.has_query_params for r in inv.dast_context.records)

        dast_ctx = DastInputCollector.from_sequential_session(
            str(sess),
            authorized_scopes=["example.com"],
        )
        assert any(r.path == "/search" and r.has_query_params for r in dast_ctx.records)

    def test_standalone_nuclei_forwards_verified_lab_network_from_session(self, tmp_path, active_lab_env):
        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)):
            decision = tv.validate_target_decision("http://dvwa-lab:8000", check_dns=False, verify_lab_network=True)
            status_payload = {"target_domain": "dvwa-lab", "target_spec": decision.to_audit_dict()}
            (tmp_path / "status.json").write_text(json.dumps(status_payload), encoding="utf-8")
            with patch("core.nuclei_standalone.run_standalone_nuclei", return_value=[]) as mock_backend:
                run_standalone_nuclei("http://dvwa-lab:8000", session_dir=str(tmp_path), scan_id="nuc_lab")
                assert mock_backend.call_args.kwargs.get("network_mode") == "yemenscan_lab_net"


# ===========================================================================
# 12.5 API & Celery Worker Bypass Resistance
# ===========================================================================

class TestApiAndWorkerBypassResistance:

    @pytest.fixture(autouse=True)
    def _auth_override(self):
        from types import SimpleNamespace
        from core.dependencies import get_current_user
        from database import get_db

        fake_user = SimpleNamespace(id=77, username="sec_tester", role="admin", is_active=True)
        app.dependency_overrides[get_current_user] = lambda: fake_user
        app.dependency_overrides[get_db] = lambda: MagicMock()
        try:
            yield
        finally:
            app.dependency_overrides.pop(get_current_user, None)
            app.dependency_overrides.pop(get_db, None)

    def test_client_cannot_enable_local_lab_via_request_body_query_or_headers(self, clean_env):
        client = TestClient(app)
        resp = client.post(
            "/api/scans/start?allow_local_lab=true&mode=local_lab",
            json={"domain": "http://127.0.0.1:8000", "allow_local_lab": True},
            headers={"X-Allow-Local-Lab": "true"},
        )
        assert resp.status_code == 403

        resp_meta = client.post("/api/scans/start", json={"domain": "http://169.254.169.254/latest/meta-data/"})
        assert resp_meta.status_code == 403

    def test_api_scans_start_rejects_ipv6_fail_closed(self, clean_env):
        client = TestClient(app)
        fake_v6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:4860:4860::8888", 0, 0, 0))]
        with patch("core.target_validator.socket.getaddrinfo", return_value=fake_v6):
            resp = client.post("/api/scans/start", json={"domain": "2001:4860:4860::8888"})
        assert resp.status_code == 400
        assert tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED in resp.json()["detail"]

    def test_stage1_endpoint_blocks_target_swap(self, clean_env):
        client = TestClient(app)
        with patch("main.authorize_scan_access"), \
             patch("main.get_status", return_value={"scan_id": "s1", "target_domain": "example.com"}):
            resp = client.post(
                "/api/scans/s1/stages/stage1",
                json={"domain": "127.0.0.1"},
            )
            assert resp.status_code == 403

            resp2 = client.post(
                "/api/scans/s1/stages/stage1",
                json={"domain": "other-domain.org"},
            )
            assert resp2.status_code == 403

    def test_session_tool_endpoint_blocks_out_of_scope_override(self, clean_env, tmp_path):
        client = TestClient(app)
        (tmp_path / "status.json").write_text(json.dumps({"target_domain": "example.com"}), encoding="utf-8")
        with patch("main.authorize_scan_access"), \
             patch("main.get_status", return_value={"scan_id": "s2", "target_domain": "example.com"}), \
             patch("main.get_session_dir", return_value=str(tmp_path)):
            resp = client.post(
                "/api/scans/s2/tools/naabu",
                json={"options": {"targets": ["169.254.169.254"]}},
            )
            assert resp.status_code == 403

    def test_origin_ip_endpoint_blocks_localhost_and_metadata(self, clean_env):
        client = TestClient(app)
        resp = client.post("/api/tools/origin-ip", json={"domain": "127.0.0.1"})
        assert resp.status_code in (400, 403)
        resp2 = client.post("/api/tools/origin-ip", json={"domain": "169.254.169.254"})
        assert resp2.status_code in (400, 403)

    def test_tampered_status_json_local_lab_fails_closed_when_lab_disabled(self, clean_env, tmp_path):
        (tmp_path / "status.json").write_text(
            json.dumps({
                "target_domain": "dvwa-lab",
                "target_spec": {
                    "parsed": {"target_kind": "lab_host", "normalized_host": "dvwa-lab"},
                    "authorization": {"authorization_mode": "local_lab", "lab_network_name": "yemenscan_lab_net"},
                    "lab_network_name": "yemenscan_lab_net",
                },
            }),
            encoding="utf-8",
        )
        with pytest.raises(tv.TargetValidationError) as exc:
            session_mod.get_session_execution_context(str(tmp_path))
        assert exc.value.status_code == 403
        assert exc.value.code == tv.TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION

    def test_celery_worker_rejects_local_target_when_production(self, clean_env, tmp_path):
        fake_ctx = {"scan_id": "scan_swap", "owner_id": 1, "owner_is_active": True, "domain": "127.0.0.1", "exec_spec": {}}
        with patch("core.tasks._load_scan_execution_context", return_value=fake_ctx), \
             patch("core.tasks.get_session_dir", return_value=str(tmp_path)), \
             patch("core.tasks.get_status", return_value={"target_domain": "example.com"}):
            with pytest.raises(tv.TargetValidationError):
                celery_run_stage1.run("scan_swap", "127.0.0.1")

        fake_st_ctx = {"scan_id": "st_1", "owner_id": 1, "owner_is_active": True, "domain": "127.0.0.1", "exec_spec": {}}
        with patch("core.tasks._load_scan_execution_context", return_value=fake_st_ctx), \
             patch("core.tasks.get_session_dir", return_value=str(tmp_path)), \
             patch("core.tasks.update_status"):
            with pytest.raises(ValueError):
                celery_run_standalone_tool.run("st_1", "nuclei", "http://127.0.0.1:8000", {})


# ===========================================================================
# 12.6 Docker Network Isolation Enforcement
# ===========================================================================

class TestDockerNetworkIsolation:

    def test_verify_lab_network_isolation_rejects_non_internal_or_infra_attached(self):
        ok_bad_int, reason_int, _ = tv.verify_lab_network_isolation(
            "yemenscan_lab_net",
            docker_inspector=lambda _: {"Name": "yemenscan_lab_net", "Driver": "bridge", "Internal": False, "Containers": {}},
        )
        assert ok_bad_int is False
        assert "not_internal" in (reason_int or "")

        ok_infra, reason_infra, _ = tv.verify_lab_network_isolation(
            "yemenscan_lab_net",
            docker_inspector=lambda _: _mock_isolated_lab_network(extra_containers={"c_db": {"Name": "yemenscan1-db-1"}}),
        )
        assert ok_infra is False
        assert "yemenscan1-db-1" in (reason_infra or "")

    def test_run_docker_tool_prohibits_prefer_local_fallback_when_network_mode_set(self, clean_env, active_lab_env, tmp_path):
        clean_env.setenv("PREFER_LOCAL_TOOLS", "true")
        mock_proc = MagicMock()
        mock_proc.stdout = []
        mock_proc.stderr = MagicMock()
        mock_proc.returncode = 0
        mock_proc.poll.return_value = 0

        with patch.object(tv, "inspect_docker_network", return_value=(_mock_isolated_lab_network(), None)), \
             patch.object(runner.shutil, "which", return_value="/usr/local/bin/naabu"), \
             patch.object(runner, "is_docker_available", return_value=True), \
             patch.object(runner, "get_docker_cmd", return_value="docker"), \
             patch.object(runner, "run_local_tool") as mock_local, \
             patch("core.runner.subprocess.Popen", return_value=mock_proc) as mock_popen:
            runner.run_docker_tool(
                image="projectdiscovery/naabu:latest",
                args=["-host", "dvwa-lab"],
                volume_dir=str(tmp_path),
                network_mode="yemenscan_lab_net",
            )
            mock_local.assert_not_called()
            cmd = mock_popen.call_args.args[0]
            assert "--network" in cmd
            idx = cmd.index("--network")
            assert cmd[idx + 1] == "yemenscan_lab_net"

    def test_run_docker_tool_rejects_unverified_bridge_network(self, tmp_path):
        with patch("core.runner.subprocess.Popen") as mock_popen:
            ok, msg = runner.run_docker_tool(
                image="projectdiscovery/naabu:latest",
                args=["-host", "example.com"],
                volume_dir=str(tmp_path),
                network_mode="bridge",
            )
            mock_popen.assert_not_called()
            assert ok is False
            assert "العزل الشبكي" in msg

    def test_live_docker_internal_network_verification_if_daemon_running(self):
        """
        Real Docker verification (only when Docker daemon is running locally):
        creates a temporary `--internal` bridge network, verifies `verify_lab_network_isolation`
        passes strictly on it with zero infra containers, and removes it in `finally`.
        """
        docker_cmd = tv._get_docker_cmd()
        probe = subprocess.run([docker_cmd, "info"], capture_output=True, text=True, timeout=5)
        if probe.returncode != 0:
            pytest.skip("Docker daemon not available locally for live --internal network test")

        net_name = f"yemenscan_test_iso_{uuid.uuid4().hex[:8]}"
        try:
            create_res = subprocess.run(
                [docker_cmd, "network", "create", "--driver", "bridge", "--internal", net_name],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert create_res.returncode == 0, create_res.stderr
            ok, err, info = tv.verify_lab_network_isolation(net_name)
            assert ok is True, f"Live isolated network failed check: {err}"
            assert info["Internal"] is True
        finally:
            subprocess.run([docker_cmd, "network", "rm", net_name], capture_output=True, text=True, timeout=15)


# ===========================================================================
# 12.7 Targeted Corrective Phase Regression Suite (Corrections A - E & Job Binding)
# ===========================================================================

class TestTargetedCorrectiveRegressions:
    """
    Non-mocked post-Docker, Naabu resolver, Asset/DAST Collector lab isolation,
    explicit IPv6 status, secret redaction/execution separation, and job binding tests.
    """

    @staticmethod
    def _create_lab_session(
        tmp_path,
        monkeypatch,
        raw_target: str = "http://dvwa-lab:8000",
        lab_host: str = "dvwa-lab",
        container_ip: str = "172.28.0.2",
        port: int = 8000,
    ):
        monkeypatch.setattr(session_mod, "SCANS_DIR", str(tmp_path))
        monkeypatch.setenv("YEMENSCAN_ENV", "development")
        monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
        monkeypatch.setenv("YEMENSCAN_LAB_NETWORK", "yemenscan_lab_net")
        monkeypatch.setenv(
            "YEMENSCAN_LAB_TARGETS",
            json.dumps([{
                "id": "lab-reg",
                "hosts": [lab_host, container_ip],
                "ports": [port],
                "network": "yemenscan_lab_net",
                "schemes": ["http"],
            }]),
        )
        net_info = _mock_isolated_lab_network(
            "yemenscan_lab_net",
            {"c_lab": {"Name": lab_host, "IPv4Address": f"{container_ip}/16"}},
        )
        with patch.object(tv, "inspect_docker_network", return_value=(net_info, None)):
            decision = tv.validate_target_decision(raw_target, check_dns=True, verify_lab_network=True)
        scan_id = session_mod.create_scan_session(decision.effective_host, target_spec=decision.to_audit_dict())
        sdir = session_mod.get_session_dir(scan_id)
        return scan_id, sdir, net_info

    # --- Correction A: Non-mocked post-Docker execution in local_lab ---

    def test_local_lab_kiterunner_post_docker_success_empty_failed_cancelled(self, tmp_path, monkeypatch):
        from core import stage2_web_probing as s2
        scan_id, sdir, _ = self._create_lab_session(tmp_path, monkeypatch)

        with patch.object(s2, "run_docker_tool", return_value=(True, "ok")), \
             patch.object(s2, "is_scan_cancelled", return_value=False):
            ok, eps = s2.run_kiterunner_or_api_probing(["http://dvwa-lab:8000"], sdir, scan_id)
        assert ok is True
        assert eps == []
        meta = json.loads(open(os.path.join(sdir, "kiterunner_metadata.json"), encoding="utf-8").read())
        assert meta["waf_bypassed"] is False
        assert meta["origin_ip"] is None

        with patch.object(s2, "run_docker_tool", return_value=(False, "container error")), \
             patch.object(s2, "is_scan_cancelled", return_value=False):
            ok_fail, eps_fail = s2.run_kiterunner_or_api_probing(["http://dvwa-lab:8000"], sdir, scan_id)
        assert ok_fail is False
        assert eps_fail == []

        with patch.object(s2, "run_docker_tool", return_value=(True, "")), \
             patch.object(s2, "is_scan_cancelled", return_value=True):
            with pytest.raises(s2.ScanCancelledException):
                s2.run_kiterunner_or_api_probing(["http://dvwa-lab:8000"], sdir, scan_id)

    def test_local_lab_nuclei_post_docker_success_empty_failed_cancelled(self, tmp_path, monkeypatch):
        from core import stage3_vulnerabilities as s3
        scan_id, sdir, _ = self._create_lab_session(tmp_path, monkeypatch)
        with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as fh:
            fh.write("http://dvwa-lab:8000\n")

        with patch.object(s3, "run_docker_tool", return_value=(True, "")), \
             patch.object(s3, "is_scan_cancelled", return_value=False):
            ok, findings = s3.run_nuclei(sdir, scan_id)
        assert ok is True
        assert findings == []
        meta = json.loads(open(os.path.join(sdir, "nuclei_metadata.json"), encoding="utf-8").read())
        assert meta["waf_bypassed"] is False
        assert meta["origin_ip"] is None
        assert meta["waf_provider"] == "None detected"

        with patch.object(s3, "run_docker_tool", return_value=(False, "nuclei error")), \
             patch.object(s3, "is_scan_cancelled", return_value=False):
            ok_fail, f_fail = s3.run_nuclei(sdir, scan_id)
        assert ok_fail is False
        assert f_fail == []

        with patch.object(s3, "run_docker_tool", return_value=(True, "")), \
             patch.object(s3, "is_scan_cancelled", return_value=True):
            with pytest.raises(s3.ScanCancelledException):
                s3.run_nuclei(sdir, scan_id)

    def test_local_lab_wapiti_post_docker_success_empty_failed_cancelled(self, tmp_path, monkeypatch):
        from core import stage3_vulnerabilities as s3
        scan_id, sdir, _ = self._create_lab_session(tmp_path, monkeypatch)

        with patch.object(s3, "run_docker_tool", return_value=(True, "")), \
             patch.object(s3, "is_scan_cancelled", return_value=False):
            ok, findings = s3.run_wapiti_dast(sdir, scan_id, ["http://dvwa-lab:8000"], profile="safe")
        assert ok is True
        assert findings == []
        meta = json.loads(open(os.path.join(sdir, "wapiti_metadata.json"), encoding="utf-8").read())
        assert meta["waf_bypassed"] is False
        assert meta["origin_ip"] is None
        assert meta["waf_provider"] == "None detected"
        assert meta["status"] == "completed"

        with patch.object(s3, "run_docker_tool", return_value=(False, "wapiti failed")), \
             patch.object(s3, "is_scan_cancelled", return_value=False):
            ok_fail, f_fail = s3.run_wapiti_dast(sdir, scan_id, ["http://dvwa-lab:8000"], profile="safe")
        assert ok_fail is False
        assert f_fail == []

        with patch.object(s3, "run_docker_tool", return_value=(True, "")), \
             patch.object(s3, "is_scan_cancelled", return_value=True):
            with pytest.raises(s3.ScanCancelledException):
                s3.run_wapiti_dast(sdir, scan_id, ["http://dvwa-lab:8000"], profile="safe")

    # --- Correction B: Naabu internal DNS resolver only in local_lab for hostnames ---

    def test_naabu_adds_internal_dns_resolver_only_for_lab_hostnames(self, tmp_path, monkeypatch):
        from core import stage1_discovery as s1
        scan_id, sdir, _ = self._create_lab_session(
            tmp_path, monkeypatch, raw_target="http://juice-shop:3000", lab_host="juice-shop", container_ip="172.20.0.2", port=3000
        )

        # 1. local_lab + container hostname -> -r 127.0.0.11:53 included and JSONL parsed cleanly
        def _fake_naabu_hostname(**kwargs):
            with open(os.path.join(sdir, "naabu_raw.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"host": "juice-shop", "ip": "172.20.0.2", "port": 3000}) + "\n")
            return True, ""

        with patch.object(s1, "run_docker_tool", side_effect=_fake_naabu_hostname) as mock_lab_dock:
            ok, eps = s1.run_naabu(["juice-shop"], sdir, scan_id, target_ports="3000", network_mode="yemenscan_lab_net")
        assert ok is True
        assert eps == ["juice-shop:3000"]
        lab_args = mock_lab_dock.call_args[1]["args"]
        assert "-r" in lab_args
        assert lab_args[lab_args.index("-r") + 1] == "127.0.0.11:53"

        # 2. local_lab + bare IPv4 -> -r not needed
        with patch.object(s1, "run_docker_tool", return_value=(True, "")) as mock_ip_dock:
            s1.run_naabu(["172.20.0.2"], sdir, scan_id, target_ports="3000", network_mode="yemenscan_lab_net")
        assert "-r" not in mock_ip_dock.call_args[1]["args"]

        # 3. public mode -> -r 127.0.0.11:53 NEVER leaks to production Naabu
        pub_dir = tmp_path / "pub_naabu"
        pub_dir.mkdir()
        with patch.object(s1, "run_docker_tool", return_value=(True, "")) as mock_pub_dock:
            s1.run_naabu(["example.com"], str(pub_dir), "pub_1")
        assert "-r" not in mock_pub_dock.call_args[1]["args"]

    # --- Correction C: Collectors authorize verified lab hosts/IPs, reject untrusted RFC1918 ---

    def test_collectors_accept_verified_lab_and_reject_untrusted_rfc1918(self, tmp_path, monkeypatch):
        scan_id, sdir, net_info = self._create_lab_session(
            tmp_path, monkeypatch, raw_target="http://juice-shop:3000", lab_host="juice-shop", container_ip="172.20.0.2", port=3000
        )
        with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as fh:
            fh.write("juice-shop:3000\n172.20.0.2:3000\n192.168.1.99:80\n")
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"url": "http://juice-shop:3000/rest/products/search?q=apple", "scheme": "http", "status_code": 200}) + "\n")
            fh.write(json.dumps({"url": "http://172.20.0.2:3000", "scheme": "http", "status_code": 200}) + "\n")
            fh.write(json.dumps({"url": "http://10.0.0.5:8080/admin", "scheme": "http", "status_code": 200}) + "\n")
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as fh:
            json.dump([
                {"url": "http://juice-shop:3000/api/Users?id=1", "method": "GET", "status_code": 200},
                {"url": "http://169.254.169.254/latest/meta-data", "method": "GET", "status_code": 200},
            ], fh)

        with patch.object(tv, "inspect_docker_network", return_value=(net_info, None)):
            inv = SequentialAssetCollector.from_session_dir(sdir)
            dast_ctx = DastInputCollector.from_sequential_session(sdir)

        assert "http://juice-shop:3000" in inv.web_origins
        assert "http://172.20.0.2:3000" in inv.web_origins
        assert "juice-shop:3000" in inv.network_endpoints
        assert "172.20.0.2:3000" in inv.network_endpoints
        assert all("192.168.1.99" not in ep for ep in inv.network_endpoints)
        assert all("10.0.0.5" not in u for u in inv.web_urls)
        assert all("169.254.169.254" not in u for u in inv.web_urls)
        assert any("juice-shop" in r.host and r.has_query_params for r in dast_ctx.records)
        assert any("172.20.0.2" == r.host for r in dast_ctx.records)
        assert len(dast_ctx.rejected_out_of_scope) >= 2

        # Untrusted development mode WITHOUT local_lab approval MUST reject RFC1918 & lab_host
        pub_sdir = tmp_path / "dev_public_session"
        pub_sdir.mkdir()
        with open(os.path.join(pub_sdir, "status.json"), "w", encoding="utf-8") as fh:
            json.dump({"scan_id": "s_pub", "target_domain": "example.com"}, fh)
        with open(os.path.join(pub_sdir, "active_urls.txt"), "w", encoding="utf-8") as fh:
            fh.write("http://172.20.0.2:3000\nhttp://juice-shop:3000\n")
        monkeypatch.setenv("YEMENSCAN_ENV", "development")
        monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "false")
        inv_pub = SequentialAssetCollector.from_session_dir(str(pub_sdir))
        dast_pub = DastInputCollector.from_sequential_session(str(pub_sdir))
        assert inv_pub.web_origins == []
        assert dast_pub.records == []

    # --- Correction D: Explicit IPv6 unsupported status & IPv6 parsing without naive split(':') ---

    def test_standalone_nuclei_ipv6_explicit_unsupported_and_ipv6_parsing(self):
        from core.nuclei_standalone import run_standalone_nuclei as raw_standalone_nuclei
        from core.sequential_execution_planner import _normalize_host_port_value

        # Direct nuclei_standalone MUST raise explicit TOOL_TARGET_TYPE_UNSUPPORTED on IPv6
        with pytest.raises(tv.TargetValidationError) as exc_info:
            raw_standalone_nuclei("[2001:4860:4860::8888]")
        assert exc_info.value.code == tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

        # Wrapper run_standalone_nuclei returns status="unsupported" (never "success")
        res_v6 = run_standalone_nuclei("https://[2001:4860:4860::8888]")
        assert res_v6["status"] == "unsupported"
        assert res_v6["error_code"] == tv.TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

        # Docker failure returns status="failed" (distinct from 0-findings "success")
        with patch("core.nuclei_standalone.run_docker_tool", return_value=(False, "docker boom")):
            res_fail = run_standalone_nuclei("https://example.com")
        assert res_fail["status"] == "failed"

        # Docker success with 0 findings returns status="success"
        with patch("core.nuclei_standalone.run_docker_tool", return_value=(True, "")):
            res_ok = run_standalone_nuclei("https://example.com")
        assert res_ok["status"] == "success"
        assert res_ok["total_findings"] == 0

        # Subfinder on IPv4/local_lab returns explicit "not_applicable"
        res_sub_ip = run_standalone_subfinder("1.1.1.1")
        assert res_sub_ip["status"] == "not_applicable"

        # IPv6 alias / host:port normalization preserves IPv6 without colon corruption
        entry = tv.LabTargetEntry(
            registration_id="v6-lab",
            input_aliases=("[fd00::2]:3000", "fd00::3"),
            destination_host="fd00::2",
            authorized_ports=(3000,),
        )
        assert entry.matches("fd00::2", 3000, None) is True
        assert entry.matches("fd00::3", None, None) is True
        assert tv.extract_normalized_host("https://[2001:db8::1]:8443/path") == "2001:db8::1"
        assert _normalize_host_port_value("[::1]:8080") == ("::1", 8080, "[::1]:8080")
        assert _normalize_host_port_value("::1") is None

    # --- Correction E & Sec 8: Display redaction vs execution sanitization & scan_job_id binding ---

    def test_secret_separation_and_scan_job_binding(self, clean_env, tmp_path, monkeypatch):
        from core import stage2_web_probing as s2

        from core.dependencies import get_current_user
        from models.user import User as _User

        client = TestClient(app)
        prev_override = app.dependency_overrides.get(get_current_user)
        app.dependency_overrides[get_current_user] = lambda: _User(
            id=1, username="validator_tester", role="user", is_active=True
        )
        try:
            # 1. /api/target/validate must redact query/userinfo secrets in target_raw for valid AND error responses
            with patch("core.target_validator.resolve_and_validate_dns", return_value=["93.184.216.34"]):
                r_ok = client.post(
                    "/api/target/validate",
                    json={"target": "https://example.com/callback?q=safe&token=my_ultra_secret_999"},
                )
            assert r_ok.status_code == 200
            body_ok = r_ok.json()
            assert body_ok["valid"] is True
            assert "my_ultra_secret_999" not in json.dumps(body_ok)
            assert "token=***REDACTED***" in body_ok["target_raw"]
            assert "token=***REDACTED***" in body_ok["normalized_target"]

            r_err = client.post(
                "/api/target/validate",
                json={"target": "http://127.0.0.1/admin?api_key=leak_secret_888"},
            )
            assert r_err.status_code == 200
            assert r_err.json()["valid"] is False
            assert "leak_secret_888" not in json.dumps(r_err.json())
            assert "api_key=***REDACTED***" in r_err.json()["target_raw"]
        finally:
            if prev_override is not None:
                app.dependency_overrides[get_current_user] = prev_override
            else:
                app.dependency_overrides.pop(get_current_user, None)

        # 2. Decision separates display redaction from executable_seed_url (NO literal ***REDACTED*** in seed!)
        with patch.object(tv, "resolve_and_validate_dns", return_value=["93.184.216.34"]):
            decision = tv.validate_target_decision(
                "https://example.com/search?q=books&token=my_ultra_secret_999",
                check_dns=True,
            )
        audit = decision.to_audit_dict()
        assert "***REDACTED***" in audit["effective_destination"]
        assert "***REDACTED***" not in (audit["executable_seed_url"] or "")
        assert "my_ultra_secret_999" not in (audit["executable_seed_url"] or "")
        assert audit["executable_seed_url"] == "https://example.com/search?q=books"
        assert audit["sensitive_query_omitted_for_execution"] is True
        assert audit["omitted_sensitive_params"] == ["token"]

        # 3. scan_job_id binding + secret sanitization in create_scan_session & seed_urls.json & standalone wapiti
        monkeypatch.setattr(session_mod, "SCANS_DIR", str(tmp_path))
        scan_id = session_mod.create_scan_session(decision.effective_host, target_spec=audit)
        sdir = session_mod.get_session_dir(scan_id)
        st = json.loads(open(os.path.join(sdir, "status.json"), encoding="utf-8").read())
        assert st["target_spec"]["authorization"]["scan_job_id"] == scan_id

        with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as fh:
            fh.write("example.com:443\n")
        with patch.object(s2, "run_docker_tool") as mock_httpx, \
             patch.object(s2, "is_scan_cancelled", return_value=False):
            def _fake_httpx(**kwargs):
                with open(os.path.join(sdir, "httpx_raw.jsonl"), "w", encoding="utf-8") as hf:
                    hf.write(json.dumps({
                        "url": "https://example.com",
                        "scheme": "https",
                        "host": "example.com",
                        "port": "443",
                        "status_code": 200,
                    }) + "\n")
                return True, ""
            mock_httpx.side_effect = _fake_httpx
            s2.run_httpx(sdir, scan_id)

        seeds_data = json.loads(open(os.path.join(sdir, "seed_urls.json"), encoding="utf-8").read())
        assert seeds_data["seed_urls"] == ["https://example.com/search?q=books"]
        assert all("***REDACTED***" not in u and "my_ultra_secret_999" not in u for u in seeds_data["seed_urls"])

        wap_dir = tmp_path / "wap_sec"
        wap_dir.mkdir(parents=True, exist_ok=True)
        with patch("core.standalone_tools.wapiti_standalone.verify_wapiti_image_identity", return_value=True), \
             patch("core.standalone_tools.wapiti_standalone.update_standalone_status"), \
             patch("core.standalone_tools.wapiti_standalone.run_docker_tool", return_value=(True, "")) as mock_wap:
            w_res = run_standalone_wapiti(
                "https://example.com/search?q=books&token=my_ultra_secret_999",
                session_dir=str(wap_dir),
            )
        cli_args = mock_wap.call_args.kwargs["args"]
        passed_seed = cli_args[cli_args.index("-u") + 1]
        assert passed_seed == "https://example.com/search?q=books"
        assert "***REDACTED***" not in passed_seed
        assert "my_ultra_secret_999" not in passed_seed
        assert "my_ultra_secret_999" not in json.dumps(w_res)

