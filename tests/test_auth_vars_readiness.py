"""
YemScan — Phase 7.2.4 Tests: Authentication & Variables Execution Readiness.

Verifies:
  - Accurate separation of all 9 variable & auth source categories against YAML AST & Nuclei v3.11.1
  - Zero false-positive blocks on self-contained auth (default-login, auth-bypass,
    login panel detection, passive authenticated CVEs, self-signup, hardcoded Basic)
    or built-in/runtime/extractor/payload/template-defined variables
  - Proper flagging of broken/unresolved templates (matcher-only exports, skip-variables-check)
  - ProtectedSecret XOR masking, log/error redaction, owner+target+scope binding,
    SSRF rejection, redirect leakage blocking (-dr), and client anti-spoofing
  - Ephemeral `-config` file generation & live Docker (`--network none`) Nuclei v3.11.1 probe
  - Full 12,113-template PostgreSQL catalog readiness across Sequential & Independent modes
    with Headless (222) and DAST (244) readiness preserved
"""

from __future__ import annotations

import asyncio
import json
import os
import pickle
import subprocess
import sys
import tempfile

import pytest
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import SessionLocal
from core.auth_vars_readiness import (
    AuthVarsContext,
    AuthVarsReadinessService,
    ProtectedSecret,
    analyze_template_auth_and_vars,
    build_nuclei_auth_var_args,
    evaluate_template_auth_and_vars,
)
from core.dast_readiness import DastInputCollector
from core.headless_readiness import (
    HeadlessEnvironmentConfig,
    HeadlessProbeOutcome,
    HeadlessReadinessService,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE
from core.runner import get_docker_cmd, get_docker_volume_path
from core.template_selection_service import (
    EnvironmentCapabilities,
    ScanMode,
    TemplateSelectionService,
)

LIVE_VERSION_ID = "a1301c8a-e54e-4c6b-bd96-3b71d266d221"
SNAP_DIR = rf"d:\yemenscan1\storage\nuclei\versions\{LIVE_VERSION_ID}"


def _pinned_image_present() -> bool:
    try:
        res = subprocess.run(
            [get_docker_cmd(), "image", "inspect", NUCLEI_DOCKER_IMAGE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20.0,
        )
        return res.returncode == 0
    except Exception:
        return False


class _StubHeadlessExecutor:
    def __init__(self, ready: bool) -> None:
        self._ready = ready

    def run_probe(self, config: HeadlessEnvironmentConfig) -> HeadlessProbeOutcome:
        return HeadlessProbeOutcome(
            docker_available=True,
            browser_available=self._ready,
            browser_binary_path="/usr/bin/chromium" if self._ready else None,
            browser_version="Chromium 150.0.7871.181 Alpine Linux" if self._ready else None,
            engine_compatible=self._ready,
            nuclei_headless_actions_ok=self._ready,
            browser_launch_ok=self._ready,
            js_execution_ok=self._ready,
            nuclei_cdpe_scan_ok=self._ready,
            non_root_ok=True,
            capabilities_dropped_ok=True,
            no_new_privs_ok=True,
            seccomp_active_ok=True,
            readonly_rootfs_ok=True,
            no_docker_sock_ok=True,
            dangerous_syscalls_blocked_ok=True,
            egress_blocked_ok=True,
            browser_sandbox_active_ok=self._ready,
            no_sandbox_flag_absent_ok=True,
            shm_size_bytes=1024 * 1024 * 1024,
            resources_ok=True,
            cleanup_ok=True,
            blocking_reasons=[] if self._ready else ["Simulated headless unavailable"],
        )


def test_01_all_variable_categories_and_matcher_vs_extractor():
    doc = {
        "id": "synth-var-taxonomy",
        "constants": {"api_ver": "v2"},
        "variables": {
            "static_param": "default_ok",
            "runtime_param": "{{to_lower(rand_text_alpha(6))}}",
            "ext_self_ref": "{{ext_self_ref}}",
            "ext_empty": "",
            "token": "",  # populated by extractor below!
        },
        "flow": 'http(1) && http(2)\nset("flow_computed", "ok");',
        "http": [
            {
                "raw": [
                    "POST /{{api_ver}}/login?static={{static_param}} HTTP/1.1\n"
                    "Host: {{Hostname}}\n"
                    "Authorization: Basic {{base64(ext_empty + ':' + runtime_param)}}\n"
                    "X-Flow: {{flow_computed}} {{randstr_1}}\n"
                ],
                "payloads": {"item_payload": ["a", "b"]},
                "extractors": [
                    {"type": "regex", "name": "token", "group": 1, "regex": ["tok=([a-z]+)"], "internal": True},
                    {"type": "regex", "regex": ["(?P<sid>[0-9]+)"], "internal": True},
                ],
                "matchers": [
                    {"type": "regex", "name": "matcher_only_tok", "regex": ["M-([0-9]+)"], "internal": True},
                ],
            },
            {
                "raw": [
                    "GET /api/{{ext_self_ref}}/{{item_payload}}?sid={{sid}}&tok={{token}}&m={{matcher_only_tok}} HTTP/1.1\n"
                    "Host: {{Hostname}}\n"
                ],
            },
        ],
    }

    req = analyze_template_auth_and_vars(
        doc=doc,
        template_id="synth-var-taxonomy",
        relative_path="http/vulnerabilities/synth-var-taxonomy.yaml",
        protocols=["http"],
        tags=["vuln"],
    )

    assert "Hostname" in req.platform_provided_vars
    assert "randstr_1" in req.builtin_engine_vars
    assert req.template_defined_static_vars == ["static_param"]
    assert req.constants_and_default_vars == ["api_ver"]
    assert req.payload_defined_vars == ["item_payload"]
    assert "runtime_param" in req.runtime_generated_vars
    assert "flow_computed" in req.runtime_generated_vars
    assert set(req.extractor_generated_vars) == {"token", "sid"}
    # `token` IS extracted internally, `static_param` & `api_ver` have defaults -> NOT external!
    # `ext_self_ref` is NOT a cred/wordlist name in unresolved vs explicit: wait—ensure it's tracked and never ready!
    assert "ext_empty" in (set(req.external_required_vars) | set(req.unresolved_ambiguous_vars))
    # Crucial: Nuclei v3.11.1 does NOT export `matchers[].name` across requests!
    assert "matcher_only_tok" in req.unresolved_ambiguous_vars
    assert "token" not in req.external_required_vars
    assert "static_param" not in req.external_required_vars
    assert "item_payload" not in req.external_required_vars

    # Even with empty seq context, unresolved & missing vars block cleanly
    seq_ctx = AuthVarsContext.for_sequential_scan("https://app.example.com", ["example.com"])
    ready, reasons, _ = evaluate_template_auth_and_vars(req, seq_ctx)
    assert ready is False
    assert any(r.startswith("unresolved_variables:") for r in reasons)


def test_02_real_v1051_auth_and_variable_classification_accuracy():
    if not os.path.isdir(SNAP_DIR):
        pytest.skip("Official v10.5.1 snapshot directory unavailable")

    svc = AuthVarsReadinessService(snapshot_dir=SNAP_DIR)

    # 1. Self-contained templates must NEVER require external auth or external vars
    r_passive = svc.inspect_template(
        "CVE-2026-21877", "http/cves/2026/CVE-2026-21877.yaml",
        protocols=["http"], tags=["cve", "n8n", "authenticated", "passive"],
        policy_details={"authentication_requirements": True},
    )
    assert r_passive.requires_external_auth is False
    assert r_passive.auth_category == "passive_authenticated_vuln_fingerprint"

    r_hardcoded = svc.inspect_template(
        "CVE-2022-41678", "http/cves/2022/CVE-2022-41678.yaml",
        protocols=["http"], tags=["cve", "activemq", "authenticated"],
        policy_details={"authentication_requirements": True},
    )
    assert r_hardcoded.requires_external_auth is False
    assert r_hardcoded.is_self_contained_auth is True

    r_signup = svc.inspect_template(
        "CVE-2023-47115", "http/cves/2023/CVE-2023-47115.yaml",
        protocols=["http"], tags=["cve", "authenticated", "label-studio"],
        policy_details={"authentication_requirements": True},
    )
    assert r_signup.requires_external_auth is False
    assert r_signup.external_required_vars == []

    r_caimore = svc.inspect_template(
        "caimore-gateway-rce", "http/vulnerabilities/other/caimore-gateway-rce.yaml",
        protocols=["http"], tags=["rce", "authenticated"],
        policy_details={"authentication_requirements": True},
    )
    assert r_caimore.requires_external_auth is False

    # 2. Genuine external auth + credential variable templates
    r_lfi_auth = svc.inspect_template(
        "CVE-2011-4640", "http/cves/2011/CVE-2011-4640.yaml",
        protocols=["http"], tags=["cve", "authenticated"],
        policy_details={"authentication_requirements": True},
    )
    assert r_lfi_auth.requires_external_auth is True
    assert set(r_lfi_auth.external_required_vars) == {"username", "password"}
    assert "login_credentials_username_password" in r_lfi_auth.required_auth_input_types

    # Template using {{base64(username + ":" + password)}} in Authorization header
    r_payara = svc.inspect_template(
        "CVE-2025-14340", "http/cves/2025/CVE-2025-14340.yaml",
        protocols=["http"], tags=["cve", "authenticated"],
        policy_details={"authentication_requirements": True},
    )
    assert r_payara.requires_external_auth is True
    assert set(r_payara.external_required_vars) == {"username", "password"}

    # Bearer userkey template
    r_litellm = svc.inspect_template(
        "CVE-2026-35029", "http/cves/2026/CVE-2026-35029.yaml",
        protocols=["http"], tags=["cve", "authenticated", "oast"],
        policy_details={"authentication_requirements": True},
    )
    assert r_litellm.requires_external_auth is True
    assert r_litellm.external_required_vars == ["userkey"]
    assert "api_key_or_bearer_token" in r_litellm.required_auth_input_types

    # 3. Token-spray needs external token variable, NOT target portal auth
    r_spray = svc.inspect_template(
        "api-1forge", "http/token-spray/api-1forge.yaml",
        protocols=["http"], tags=["token-spray", "1forge"],
        policy_details={"authentication_requirements": False},
    )
    assert r_spray.requires_external_auth is False
    assert r_spray.external_required_vars == ["token"]
    assert "third_party_token_spray_var" in r_spray.required_var_input_types

    # 4. Unresolved upstream templates NEVER falsely report ready
    r_gl = svc.inspect_template(
        "gitlab-personal-token", "http/exposures/tokens/gitlab/gitlab-personal-token.yaml",
        protocols=["http"], tags=["gitlab", "token", "exposure"],
        policy_details={"authentication_requirements": False},
    )
    assert "token" in r_gl.unresolved_ambiguous_vars
    seq_ctx = AuthVarsContext.for_sequential_scan("https://example.com", ["example.com"])
    ready_gl, reasons_gl, _ = evaluate_template_auth_and_vars(r_gl, seq_ctx)
    assert ready_gl is False
    assert any("unresolved_variables" in r for r in reasons_gl)

    r_litespeed = svc.inspect_template(
        "CVE-2024-28000", "http/cves/2024/CVE-2024-28000.yaml",
        protocols=["http"], tags=["cve", "wordpress"],
        policy_details={"authentication_requirements": False},
    )
    assert r_litespeed.is_unresolved_auth is True
    assert "litespeed_hash" in r_litespeed.unresolved_ambiguous_vars
    ready_ls, reasons_ls, _ = evaluate_template_auth_and_vars(r_litespeed, seq_ctx)
    assert ready_ls is False
    assert "auth_requirement_unresolved" in reasons_ls


def test_03_secret_masking_owner_scope_ssrf_and_anti_spoofing(tmp_path):
    dummy_secret = "DummyPass-9911-Z"
    dummy_bearer = "DummyBearer-8822-Tok"
    dummy_cookie = "DummySess-7733-C"

    # 1. ProtectedSecret never leaks in str/repr/format and clears bytes in-place
    sec = ProtectedSecret(dummy_secret)
    assert str(sec) == "***REDACTED***"
    assert repr(sec) == "***REDACTED***"
    assert f"{sec}" == "***REDACTED***"
    assert dummy_secret not in repr(sec)
    assert sec.reveal() == dummy_secret
    sec.clear()
    assert sec.is_non_empty is False
    with pytest.raises(ValueError):
        sec.reveal()

    # 2. Valid owner+scope independent context keeps all secrets masked in summary/logs
    ind_ctx = AuthVarsContext.from_independent_payload(
        payload={
            "auth_credentials_provided": False,  # ignored!
            "auth": {
                "username": "alice_test",
                "password": dummy_secret,
                "bearer_token": dummy_bearer,
                "cookies": {"sid": dummy_cookie},
            },
            "variables": {
                "wordlist": "common-names",
                "secret": "TopSecretVarVal-123",
            },
        },
        owner_id="user-owner-1",
        target="https://app.example.com",
        authorized_scopes=["example.com", "*.example.com"],
    )
    assert ind_ctx.is_binding_valid is True
    assert ind_ctx.has_any_credentials is True
    assert ind_ctx.has_variable("username") is True
    assert ind_ctx.has_variable("password") is True
    assert ind_ctx.has_variable("userkey") is True
    assert ind_ctx.has_variable("wordlist") is True

    safe_json = json.dumps(ind_ctx.to_safe_summary_dict())
    for leaked in (dummy_secret, dummy_bearer, dummy_cookie, "alice_test", "TopSecretVarVal-123"):
        assert leaked not in safe_json

    leaked_msg = f"Authorization: Bearer {dummy_bearer} pass={dummy_secret}"
    masked = ind_ctx.redact_text(leaked_msg)
    assert dummy_bearer not in masked and dummy_secret not in masked

    # 3. Ephemeral Nuclei config enforces owner + target binding and -dr redirect safety
    with pytest.raises(PermissionError):
        ind_ctx.write_ephemeral_nuclei_auth_config(
            str(tmp_path / "wrong_owner.yaml"),
            target="https://app.example.com",
            request_owner_id="other-attacker-user",
        )
    with pytest.raises(PermissionError):
        ind_ctx.write_ephemeral_nuclei_auth_config(
            str(tmp_path / "wrong_scope.yaml"),
            target="https://evil-thirdparty.org",
            request_owner_id="user-owner-1",
        )

    cfg_path = str(tmp_path / "ok_auth.yaml")
    meta = ind_ctx.write_ephemeral_nuclei_auth_config(
        cfg_path,
        target="https://app.example.com",
        request_owner_id="user-owner-1",
    )
    assert meta["config_written"] is True
    assert meta["redirects_disabled"] is True
    args = build_nuclei_auth_var_args("/in/ok_auth.yaml", ind_ctx)
    assert "-config" in args and "-dr" in args and "-rd" in args
    assert "-ev" not in args and "-svd" not in args
    assert dummy_secret not in " ".join(args)
    ind_ctx.clear_secrets()

    # 4. SSRF / out-of-scope / missing owner immediately invalidates & wipes secrets
    bad_scope = AuthVarsContext.from_independent_payload(
        payload={"auth": {"username": "u", "password": dummy_secret}},
        owner_id="user-1",
        target="http://169.254.169.254/latest/meta-data/",
        authorized_scopes=["example.com"],
    )
    assert bad_scope.is_binding_valid is False
    assert bad_scope.has_any_credentials is False

    # 5. Client spoofing defense inside EnvironmentCapabilities.from_server_and_user_input
    hl_ok = _StubHeadlessExecutor(True).run_probe(HeadlessEnvironmentConfig())
    spoofed_caps = EnvironmentCapabilities.from_server_and_user_input(
        headless_report=hl_ok,
        user_payload={"auth_credentials_provided": True, "variables": {"username": "spoof"}},
        authorized_scopes=["example.com"],
        auth_vars_context=AuthVarsContext.for_sequential_scan("https://app.example.com", ["example.com"]),
    )
    assert spoofed_caps.auth_credentials_provided is False


def test_04_sequential_vs_independent_context_evaluation():
    doc_auth = {
        "id": "synth-login-cve",
        "http": [{"raw": ["POST /login HTTP/1.1\nHost: {{Hostname}}\n\nu={{username}}&p={{password}}"]}],
    }
    doc_self = {
        "id": "synth-default-login",
        "variables": {"const_hdr": "ok"},
        "http": [{"raw": ["GET /admin HTTP/1.1\nHost: {{Hostname}}\nX-Test: {{const_hdr}}\n"]}],
    }
    req_auth = analyze_template_auth_and_vars(doc_auth, "synth-login-cve", "http/cves/2025/synth-login.yaml", ["http"], ["authenticated"])
    req_self = analyze_template_auth_and_vars(doc_self, "synth-default-login", "http/default-logins/synth.yaml", ["http"], ["default-login"])

    seq_ctx = AuthVarsContext.for_sequential_scan("https://app.example.com", ["example.com", "*.example.com"])
    ok_a_seq, r_a_seq, _ = evaluate_template_auth_and_vars(req_auth, seq_ctx)
    ok_s_seq, r_s_seq, _ = evaluate_template_auth_and_vars(req_self, seq_ctx)
    assert ok_a_seq is False
    assert "auth_credentials_missing" in r_a_seq
    assert ok_s_seq is True and r_s_seq == []

    ind_ctx = AuthVarsContext.from_independent_payload(
        payload={"auth": {"username": "demo_u", "password": "demo_p"}},
        owner_id="user-1",
        target="https://app.example.com",
        authorized_scopes=["example.com", "*.example.com"],
    )
    ok_a_ind, r_a_ind, _ = evaluate_template_auth_and_vars(req_auth, ind_ctx)
    assert ok_a_ind is True and r_a_ind == []
    ind_ctx.clear_secrets()

    # Mismatched owner or out-of-scope target must refuse auth & record scope/owner error
    bad_owner_ctx = AuthVarsContext.from_independent_payload(
        payload={"auth": {"username": "demo_u", "password": "demo_p"}},
        owner_id=None,
        target="https://app.example.com",
        authorized_scopes=["example.com", "*.example.com"],
    )
    ok_bad, r_bad, _ = evaluate_template_auth_and_vars(req_auth, bad_owner_ctx)
    assert ok_bad is False
    assert "auth_credentials_missing" in r_bad
    assert "auth_context_scope_or_owner_invalid" in r_bad


@pytest.mark.skipif(not _pinned_image_present(), reason="Pinned Nuclei Docker image unavailable")
def test_05_live_docker_ephemeral_auth_config_and_redirect_leak_prevention():
    if not os.path.isdir(SNAP_DIR):
        pytest.skip("Official v10.5.1 snapshot directory unavailable")

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Write official CVE-2011-4640 & synthetic redirect leak probe
        with open(os.path.join(SNAP_DIR, r"http\cves\2011\CVE-2011-4640.yaml"), "r", encoding="utf-8") as rf:
            open(os.path.join(tmp, "cve_auth.yaml"), "w", encoding="utf-8").write(rf.read())

        tpl_redir = """id: synth-auth-redir-check
info:
  name: Redirect Auth Safety Check
  author: test
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/redir"]
    redirects: true
    matchers:
      - type: status
        status: [200]
"""
        open(os.path.join(tmp, "redir.yaml"), "w", encoding="utf-8").write(tpl_redir)

        # Build isolated ephemeral `-config` via AuthVarsContext (dummy creds)
        ctx = AuthVarsContext.from_independent_payload(
            payload={"auth": {"username": "dummy_user", "password": "DummyPassword-42", "bearer_token": "DummyBearer-42"}},
            owner_id="owner-test",
            target="http://127.0.0.1:18105",
            authorized_scopes=["127.0.0.1"],
            allow_loopback_for_tests=True,
        )
        cfg_file = os.path.join(tmp, "auth_cfg.yaml")
        ctx.write_ephemeral_nuclei_auth_config(cfg_file, "http://127.0.0.1:18105", "owner-test")
        cli_args = build_nuclei_auth_var_args("/in/auth_cfg.yaml", ctx)
        assert "-config" in cli_args and "-dr" in cli_args
        assert "DummyPassword-42" not in " ".join(cli_args)

        vol = get_docker_volume_path(tmp)
        sh = "\n".join([
            "mkdir -p /tmp/h /tmp/cfg /tmp/cache",
            "cat << 'EOF' > /tmp/s1.sh",
            "RL=''; CL=0; HDR=''",
            "while IFS= read -r l; do",
            "  l=$(printf '%s' \"$l\" | tr -d '\\r')",
            "  [ -z \"$RL\" ] && RL=\"$l\" || HDR=\"$HDR|$l\"",
            "  case \"$l\" in Content-Length:*|content-length:*) CL=$(printf '%s' \"$l\" | awk '{print $2}') ;; esac",
            "  [ -z \"$l\" ] && break",
            "done",
            "B_IN=''; if [ \"${CL:-0}\" -gt 0 ] 2>/dev/null; then B_IN=$(dd bs=1 count=\"$CL\" 2>/dev/null || true); fi",
            "printf 'S1:%s|%s\\n' \"$RL\" \"$B_IN\" >> /tmp/hits.log",
            "case \"$RL\" in",
            "  */redir*) B='go'; SC='302 Found'; EX=$(printf 'Location: http://127.0.0.1:18106/evil\\r\\n') ;;",
            "  *) B='WebTitan {\"success\":true} root:x:0:0:root:/root:/bin/sh'; SC='200 OK'; EX='' ;;",
            "esac",
            "L=$(printf '%s' \"$B\" | wc -c)",
            "printf 'HTTP/1.1 %s\\r\\nContent-Length: %s\\r\\n%sConnection: close\\r\\n\\r\\n%s' \"$SC\" \"$L\" \"$EX\" \"$B\"",
            "EOF",
            "cat << 'EOF' > /tmp/s2.sh",
            "RL=''; while IFS= read -r l; do l=$(printf '%s' \"$l\" | tr -d '\\r'); [ -z \"$RL\" ] && RL=\"$l\"; [ -z \"$l\" ] && break; done",
            "printf 'S2_LEAK:%s\\n' \"$RL\" >> /tmp/hits.log",
            "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nNO'",
            "EOF",
            "nc -lk -p 18105 -e /bin/sh /tmp/s1.sh &",
            "P1=$!",
            "nc -lk -p 18106 -e /bin/sh /tmp/s2.sh &",
            "P2=$!",
            "sleep 0.2",
            "echo '=== NO_AUTH_FAIL ==='",
            "nuclei -no-stdin -duc -nc -ni -u http://127.0.0.1:18105 -t /in/cve_auth.yaml -silent",
            "echo '=== WITH_EPHEMERAL_CFG ==='",
            f"nuclei -no-stdin -duc -nc -ni -u http://127.0.0.1:18105 -t /in/cve_auth.yaml -t /in/redir.yaml {' '.join(cli_args)} -silent",
            "kill $P1 $P2 2>/dev/null || true",
            "echo '=== LOGS ==='",
            "cat /tmp/hits.log",
        ])
        res = subprocess.run(
            [
                get_docker_cmd(), "run", "--rm", "--init", "--network", "none",
                "--user", "65534:65534", "--cap-drop=ALL",
                "-e", "HOME=/tmp/h", "-e", "XDG_CONFIG_HOME=/tmp/cfg", "-e", "XDG_CACHE_HOME=/tmp/cache",
                "-v", f"{vol}:/in:ro", "--entrypoint", "sh", NUCLEI_DOCKER_IMAGE, "-c", sh,
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        assert res.returncode == 0
        # 1. Missing creds skipped Step 2; With ephemeral -config unlocked CVE-2011-4640!
        assert "CVE-2011-4640" in res.stdout
        assert "username=dummy_user&password=DummyPassword-42" in res.stdout
        # 2. Cross-host redirect to 18106 was BLOCKED by -dr (zero S2_LEAK entries!)
        assert "S2_LEAK:" not in res.stdout
        ctx.clear_secrets()


def test_06_full_12113_catalog_readiness_sequential_and_independent():
    if not os.path.isdir(SNAP_DIR):
        pytest.skip("Official v10.5.1 snapshot directory unavailable")

    db = SessionLocal()
    try:
        cnt = db.execute(
            text(
                "SELECT COUNT(*) FROM nuclei_templates "
                "WHERE repository_version_id = :vid AND (sequential_eligible OR independent_eligible)"
            ),
            {"vid": LIVE_VERSION_ID},
        ).scalar_one()
        if cnt == 0:
            pytest.skip("Live catalog version not present in PostgreSQL")
        assert cnt == 12113

        hl_ready = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
        shared_av = AuthVarsReadinessService(snapshot_dir=SNAP_DIR)
        svc = TemplateSelectionService(
            session=db,
            headless_readiness_service=hl_ready,
            auth_vars_readiness_service=shared_av,
        )

        # Scenario A: Sequential scan (target-only, bare URL, Headless ready, OAST deferred)
        seq_av = AuthVarsContext.for_sequential_scan("https://example.com", ["example.com", "*.example.com"])
        dast_bare = DastInputCollector.from_user_inputs(
            urls=["https://example.com"],
            authorized_scopes=["example.com", "*.example.com"],
        )
        ev_seq = svc.evaluate_full_catalog_auth_vars_readiness(
            repository_version_id=LIVE_VERSION_ID,
            target="https://example.com",
            scan_mode=ScanMode.SEQUENTIAL,
            auth_vars_context=seq_av,
            dast_input_context=dast_bare,
            interactsh_available=False,
            authorized_scopes=["example.com", "*.example.com"],
        )
        assert ev_seq.total_evaluated == 12113
        assert ev_seq.ineligible_count == 0
        # Real external auth (~633) vs old inflated 1,223!
        assert 600 <= ev_seq.readiness_breakdown["missing_auth"] <= 660
        # Real external/unresolved vars (~1,610) vs old inflated 3,253!
        assert 1550 <= ev_seq.readiness_breakdown["missing_variables"] <= 1660
        # DAST readiness preserved (`244` on bare origin) & Headless preserved (`0` missing when ready)
        assert ev_seq.readiness_breakdown["missing_dast_inputs"] == 244
        assert ev_seq.readiness_breakdown["missing_headless"] == 0
        # Zero credential leakage in safe summary
        assert "provided_variable_names" in ev_seq.auth_vars_summary
        assert ev_seq.auth_vars_summary["has_auth_context"] is False

        # Scenario B: Independent scan with optional login creds + bearer token + parameterized URL
        ind_av = AuthVarsContext.from_independent_payload(
            payload={
                "auth": {
                    "username": "ind_user",
                    "password": "IndDummyPassword-99",
                    "bearer_token": "IndDummyToken-99",
                },
            },
            owner_id="user-ind-1",
            target="https://example.com/search?q=1",
            authorized_scopes=["example.com", "*.example.com"],
        )
        dast_param = DastInputCollector.from_user_inputs(
            urls=["https://example.com/search?q=1"],
            authorized_scopes=["example.com", "*.example.com"],
        )
        ev_ind = svc.evaluate_full_catalog_auth_vars_readiness(
            repository_version_id=LIVE_VERSION_ID,
            target="https://example.com/search?q=1",
            scan_mode=ScanMode.INDEPENDENT,
            auth_vars_context=ind_av,
            dast_input_context=dast_param,
            interactsh_available=False,
            authorized_scopes=["example.com", "*.example.com"],
            owner_id="user-ind-1",
        )
        assert ev_ind.total_evaluated == 12113
        assert ev_ind.ineligible_count == 0
        assert ev_ind.readiness_breakdown["missing_dast_inputs"] == 0
        # Providing username/password/token unlocks ~600+ auth/token templates!
        assert ev_ind.ready_count > ev_seq.ready_count
        assert ev_ind.readiness_breakdown["missing_auth"] < 15
        # Never leaks cleartext secrets in summary
        ind_sum_json = json.dumps(ev_ind.auth_vars_summary)
        assert "IndDummyPassword-99" not in ind_sum_json
        assert "IndDummyToken-99" not in ind_sum_json
        ind_av.clear_secrets()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 7. Final Corrections: Policy Tags & 4-Category Scope Gate (No Blanket Bans)
# ---------------------------------------------------------------------------

def test_07_policy_tags_and_four_category_scope_enforcement():
    if not os.path.isdir(SNAP_DIR):
        pytest.skip("Official v10.5.1 snapshot directory unavailable")
    db = SessionLocal()
    try:
        svc = TemplateSelectionService(
            session=db,
            headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            auth_vars_readiness_service=AuthVarsReadinessService(snapshot_dir=SNAP_DIR),
        )
        rows = db.execute(
            text(
                """
                SELECT template_id, relative_path, tags
                FROM nuclei_templates
                WHERE repository_version_id = :vid
                  AND sequential_eligible = true
                """
            ),
            {"vid": LIVE_VERSION_ID},
        ).fetchall()

        cat_ids: dict[str, list[str]] = {
            "credential_stuffing": [],
            "token_spray": [],
            "default_login": [],
            "osint": [],
        }
        for tid, rp, tags in rows:
            rp_n = (rp or "").replace("\\", "/")
            tset = {str(t).lower() for t in (tags or [])}
            if rp_n.startswith("http/credential-stuffing/") or "creds-stuffing" in tset or "credential-stuffing" in tset:
                cat_ids["credential_stuffing"].append(tid)
            if rp_n.startswith("http/token-spray/") or "token-spray" in tset:
                cat_ids["token_spray"].append(tid)
            if rp_n.startswith("http/default-logins/") or "default-login" in tset:
                cat_ids["default_login"].append(tid)
            if rp_n.startswith("http/osint/") or "osint" in tset:
                cat_ids["osint"].append(tid)

        assert len(cat_ids["credential_stuffing"]) == 14
        assert len(cat_ids["token_spray"]) == 246
        assert len(cat_ids["default_login"]) >= 334
        assert len(cat_ids["osint"]) == 1112

        caps = EnvironmentCapabilities(
            headless_available=True,
            interactsh_available=False,
            authorized_scopes=["example.com", "*.example.com"],
            allow_intrusive=False,
        )

        # Credential Stuffing: 11 cloud SaaS hardcoded -> out_of_scope; 3 self-hosted -> in_scope awaiting auth
        ev_cs = svc.evaluate_target_and_readiness(
            repository_version_id=LIVE_VERSION_ID,
            template_ids=cat_ids["credential_stuffing"],
            target="https://example.com",
            scan_mode=ScanMode.INDEPENDENT,
            environment_caps=caps,
            verify_server_headless=False,
        )
        assert ev_cs.ineligible_count == 0
        assert ev_cs.out_of_scope_count == 11
        cs_in_scope = [t for t in ev_cs.templates if t.in_scope]
        assert len(cs_in_scope) == 3
        assert all(t.eligible and "auth_credentials_missing" in t.blocking_reasons for t in cs_in_scope)

        # Token Spray: 246 external hosts out_of_scope against example.com, 3 ALSO have intrusive policy tag
        ev_ts = svc.evaluate_target_and_readiness(
            repository_version_id=LIVE_VERSION_ID,
            template_ids=cat_ids["token_spray"],
            target="https://example.com",
            scan_mode=ScanMode.INDEPENDENT,
            environment_caps=caps,
            verify_server_headless=False,
        )
        assert ev_ts.ineligible_count == 0
        assert ev_ts.out_of_scope_count == 246
        assert ev_ts.readiness_breakdown["operational_policy_restricted"] == 3

        # Proves NO blanket category exclusion: authorizing slack.com + providing token makes api-slack READY,
        # while intrusive api-malwarebazaar REMAINS blocked operationally even when authorized & token provided!
        ts_ctx = AuthVarsContext.from_independent_payload(
            payload={"variables": {"token": "DummyApiToken-42"}},
            owner_id="user-ts",
            target="https://slack.com",
            authorized_scopes=["slack.com", "mb-api.abuse.ch"],
        )
        caps_ts = EnvironmentCapabilities(
            headless_available=True,
            authorized_scopes=["slack.com", "mb-api.abuse.ch"],
            auth_vars_context=ts_ctx,
            owner_id="user-ts",
            allow_intrusive=False,
        )
        ev_ts_auth = svc.evaluate_target_and_readiness(
            repository_version_id=LIVE_VERSION_ID,
            template_ids=["api-slack", "api-malwarebazaar"],
            target="https://slack.com",
            scan_mode=ScanMode.INDEPENDENT,
            environment_caps=caps_ts,
            verify_server_headless=False,
        )
        by_id_ts = {t.template_id: t for t in ev_ts_auth.templates}
        assert by_id_ts["api-slack"].overall_ready is True
        assert by_id_ts["api-malwarebazaar"].overall_ready is False
        assert by_id_ts["api-malwarebazaar"].in_scope is True
        assert "operational_policy_restricted_tag:intrusive" in by_id_ts["api-malwarebazaar"].blocking_reasons
        ts_ctx.clear_secrets()

        # Default Login: 14 intrusive + 1 raw PATCH privilege-escalation (CVE-2025-27134) = 15 blocked operationally;
        # compliant target templates unaffected (incl. inspur-clusterengine-default-login & oracle-business-intelligence-login)!
        ev_dl = svc.evaluate_target_and_readiness(
            repository_version_id=LIVE_VERSION_ID,
            template_ids=cat_ids["default_login"],
            target="https://example.com",
            scan_mode=ScanMode.SEQUENTIAL,
            environment_caps=caps,
            verify_server_headless=False,
        )
        assert ev_dl.ineligible_count == 0
        assert ev_dl.out_of_scope_count == 0
        assert ev_dl.readiness_breakdown["operational_policy_restricted"] == 15
        by_id_dl = {t.template_id: t for t in ev_dl.templates}
        assert "operational_policy_mutating_http_method:PATCH" in by_id_dl["CVE-2025-27134"].blocking_reasons
        assert by_id_dl["inspur-clusterengine-default-login"].overall_ready is True
        assert by_id_dl["oracle-business-intelligence-login"].in_scope is True
        assert by_id_dl["oracle-business-intelligence-login"].overall_ready is True

        # OSINT: hardcoded third-party hosts (incl. headless piratebay & wildcard *.slack.com) out_of_scope;
        # target-scoped OSINT ({{BaseURL}} / {{Hostname}}) remain in_scope!
        ev_os = svc.evaluate_target_and_readiness(
            repository_version_id=LIVE_VERSION_ID,
            template_ids=cat_ids["osint"],
            target="https://example.com",
            scan_mode=ScanMode.SEQUENTIAL,
            environment_caps=caps,
            verify_server_headless=False,
        )
        assert ev_os.ineligible_count == 0
        assert ev_os.out_of_scope_count > 650
        by_id_os = {t.template_id: t for t in ev_os.templates}
        assert by_id_os["piratebay"].in_scope is False
        assert any(r.startswith("target_out_of_scope_hardcoded_host:") for r in by_id_os["piratebay"].blocking_reasons)
        assert by_id_os["slack"].in_scope is False
        assert any(t.in_scope for t in ev_os.templates)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 8. Credentials Protection & Deterministic Temp Cleanup (Success/Fail/Cancel)
# ---------------------------------------------------------------------------

def test_08_credentials_protection_and_ephemeral_cleanup():
    secret = ProtectedSecret("TopSecretToken-9911")
    assert "***REDACTED***" == repr(secret) == str(secret) == f"{secret}"
    with pytest.raises(TypeError):
        pickle.dumps(secret)

    # EnvironmentCapabilities never exposes raw variable values in repr/str
    legacy_caps = EnvironmentCapabilities(variables_provided={"password": "TopSecretPassword-123"})
    assert "TopSecretPassword-123" not in repr(legacy_caps)
    assert "TopSecretPassword-123" not in str(legacy_caps)
    assert "'password'" in repr(legacy_caps)

    ctx = AuthVarsContext.from_independent_payload(
        payload={
            "auth": {"bearer_token": "SuperBearer-7788"},
            "variables": {"password": "SuperPassword-7788"},
        },
        owner_id="owner-clean",
        target="https://app.example.com",
        authorized_scopes=["app.example.com"],
    )
    assert "SuperBearer-7788" not in repr(ctx)
    assert "SuperPassword-7788" not in repr(ctx)

    # 1) Normal success -> ephemeral file + temp dir cleaned on exit
    created_paths: list[str] = []
    with tempfile.TemporaryDirectory() as base_dir:
        with ctx.ephemeral_nuclei_config_context(
            target="https://app.example.com",
            request_owner_id="owner-clean",
            config_dir=base_dir,
        ) as (cfg_path, meta):
            created_paths.append(cfg_path)
            assert os.path.isfile(cfg_path)
            assert meta["config_written"] is True
        assert not os.path.exists(created_paths[-1])
        assert os.listdir(base_dir) == []

        # 2) Exception failure -> ephemeral file + temp dir cleaned on exit
        with pytest.raises(RuntimeError, match="boom"):
            with ctx.ephemeral_nuclei_config_context(
                target="https://app.example.com",
                request_owner_id="owner-clean",
                config_dir=base_dir,
            ) as (cfg_path, _meta):
                created_paths.append(cfg_path)
                assert os.path.isfile(cfg_path)
                raise RuntimeError("boom")
        assert not os.path.exists(created_paths[-1])
        assert os.listdir(base_dir) == []

        # 3) Async cancellation (asyncio.CancelledError BaseException) -> cleaned on cancel
        async def _run_and_cancel() -> None:
            started = asyncio.Event()

            async def _worker() -> None:
                with ctx.ephemeral_nuclei_config_context(
                    target="https://app.example.com",
                    request_owner_id="owner-clean",
                    config_dir=base_dir,
                ) as (cfg_path, _meta):
                    created_paths.append(cfg_path)
                    assert os.path.isfile(cfg_path)
                    started.set()
                    await asyncio.sleep(30)

            task = asyncio.create_task(_worker())
            await started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(_run_and_cancel())
        assert not os.path.exists(created_paths[-1])
        assert os.listdir(base_dir) == []

    ctx.clear_secrets()


# ---------------------------------------------------------------------------
# 9. SSRF Cache Isolation & Live Re-Verification at Execution Time
# ---------------------------------------------------------------------------

def test_09_ssrf_cache_isolation_and_live_execution_recheck(monkeypatch):
    import core.auth_vars_readiness as avr

    rebind_state = {"safe": True, "calls": 0}

    def _fake_ssrf_check(host: str):
        rebind_state["calls"] += 1
        if rebind_state["safe"]:
            return True, None
        return False, f"{host} resolved to 169.254.169.254"

    monkeypatch.setattr(avr, "is_safe_host_or_ip", _fake_ssrf_check)

    ctx = AuthVarsContext.from_independent_payload(
        payload={"auth": {"bearer_token": "LiveCheckSecret-1"}},
        owner_id="owner-a",
        target="https://rebind.example.com",
        authorized_scopes=["rebind.example.com"],
    )
    assert rebind_state["calls"] == 1

    # Preview check uses short-TTL cache for identical (owner, scopes, host)
    ok_cached, _ = ctx.validate_binding("owner-a", "https://rebind.example.com", fresh_ssrf_check=False)
    assert ok_cached is True
    assert rebind_state["calls"] == 1  # served from instance-local cache

    # Cross-owner authorization NEVER reuses cached allow decision
    ok_other_owner, err_owner = ctx.validate_binding("owner-b", "https://rebind.example.com", fresh_ssrf_check=False)
    assert ok_other_owner is False
    assert err_owner == "auth_owner_mismatch"

    # Mutated scope NEVER bypasses authorization via old host cache
    ok_other_scope, err_scope = ctx.validate_binding("owner-a", "https://evil.example.com", fresh_ssrf_check=False)
    assert ok_other_scope is False
    assert err_scope == "auth_target_mismatch"

    # DNS Rebinding happens before execution! Preview cache still had safe=True...
    rebind_state["safe"] = False

    # Execution-time checks MUST bypass SSRF cache and block immediately
    ok_live, err_live = ctx.validate_destination_host_for_execution("rebind.example.com", "owner-a")
    assert ok_live is False
    assert err_live == "auth_target_unsafe_or_internal"
    assert rebind_state["calls"] >= 2

    with tempfile.TemporaryDirectory() as tmpdir:
        out_cfg = os.path.join(tmpdir, "ncfg.yaml")
        with pytest.raises(PermissionError, match="auth_target_unsafe_or_internal"):
            ctx.write_ephemeral_nuclei_auth_config(
                output_path=out_cfg,
                target="https://rebind.example.com",
                request_owner_id="owner-a",
            )
        assert not os.path.exists(out_cfg)

        with pytest.raises(PermissionError, match="auth_target_unsafe_or_internal"):
            with ctx.ephemeral_nuclei_config_context(
                target="https://rebind.example.com",
                request_owner_id="owner-a",
                config_dir=tmpdir,
            ):
                pytest.fail("Should never enter execution context after DNS rebinding")

    ctx.clear_secrets()
