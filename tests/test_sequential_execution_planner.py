"""
YemScan — Phase 7.3.1 Tests: Sequential Template Selection & Execution Planning.

Covers:
  - Dynamic PostgreSQL catalog retrieval (no hardcoded template totals, no HTTPX tech
    or severity exclusions, no legacy budget caps)
  - Full asset preservation across Subfinder, Naabu, HTTPX, and Kiterunner (domains,
    non-standard ports, full URLs/paths/query params, methods, multi-protocol pairing)
  - Exact blocking explanations across Headless, DAST, Auth/Vars, OAST deferred,
    operational safety (`intrusive`), scope isolation (`third_party_passive`), protocol
    mismatch, and unvalidated engine state
  - Execution groups, global `(template_id, input_key)` deduplication, distinction
    between unique template counts and template×target pair counts
  - Execution Manifest (`planned_only`), SHA-256 tamper detection, empty-targets handling,
    fail-closed no-silent-fallback behavior, staging block enforcement, and live
    pre-execution re-verification against isolated lab DB/templates (zero external scan)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import Base, SessionLocal
from core.auth_vars_readiness import AuthVarsReadinessService
from core.dast_readiness import DastInputContext, DastInputRecord
from core.headless_readiness import (
    HeadlessEnvironmentConfig,
    HeadlessProbeOutcome,
    HeadlessReadinessService,
)
from core.security_scan_planner import SecurityScanPlanner
from core.sequential_execution_planner import (
    EXECUTION_MANIFEST_FILENAME,
    EphemeralProtectedInputStore,
    PlanIntegrityError,
    RepositoryUnavailableError,
    SequentialAssetCollector,
    SequentialAssetInventory,
    SequentialExecutionPlan,
    SequentialExecutionPlanner,
    SequentialPlanningError,
    StagingExecutionBlockedError,
    _dast_input_identity_key,
    validate_plan_for_execution,
)
from core.stage3_vulnerabilities import plan_sequential_nuclei_execution
from core.template_engine_validator import VALIDATION_STATUS_VALIDATED
from core.template_selection_service import TemplateSelectionService
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion

LIVE_VERSION_ID = "a1301c8a-e54e-4c6b-bd96-3b71d266d221"
LIVE_SNAP_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "storage",
    "nuclei",
    "versions",
    LIVE_VERSION_ID,
)


class _StubHeadlessExecutor:
    def __init__(self, ready: bool = True) -> None:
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
            blocking_reasons=[] if self._ready else ["headless disabled for test"],
        )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _create_lab_session_dir(
    root: str,
    target_domain: str = "lab.example.com",
    subdomains: list[str] | None = None,
    ports: list[str] | None = None,
    httpx_records: list[dict] | None = None,
    api_records: list[dict] | None = None,
) -> str:
    sdir = os.path.join(root, "session")
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as fh:
        json.dump({"target_domain": target_domain}, fh)
    if subdomains is not None:
        with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as fh:
            for s in subdomains:
                fh.write(f"{s}\n")
    if ports is not None:
        with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as fh:
            for p in ports:
                fh.write(f"{p}\n")
    if httpx_records is not None:
        with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as fh:
            for rec in httpx_records:
                fh.write(json.dumps(rec) + "\n")
    if api_records is not None:
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as fh:
            json.dump(api_records, fh, indent=2)
    return sdir


def _build_isolated_lab_catalog(root: str, status: str = "active", allow_invalid_engine: bool = False):
    """Build an isolated PostgreSQL catalog schema + YAML snapshot on disk (never touches live DB)."""
    snap = os.path.join(root, "snap")
    os.makedirs(os.path.join(snap, "http", "cves"), exist_ok=True)
    os.makedirs(os.path.join(snap, "http", "exposures"), exist_ok=True)
    os.makedirs(os.path.join(snap, "http", "token-spray"), exist_ok=True)
    os.makedirs(os.path.join(snap, "dast", "vulnerabilities"), exist_ok=True)
    os.makedirs(os.path.join(snap, "dns"), exist_ok=True)
    os.makedirs(os.path.join(snap, "network"), exist_ok=True)
    os.makedirs(os.path.join(snap, "ssl"), exist_ok=True)
    os.makedirs(os.path.join(snap, "headless"), exist_ok=True)

    templates_spec = [
        (
            "apache-info-check",
            "http/exposures/apache-info-check.yaml",
            ["http"],
            "info",
            ["apache", "exposure"],
            """id: apache-info-check
info:
  name: Apache Info Disclosure
  severity: info
  tags: apache,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/server-info"
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "multi-proto-http-net",
            "http/cves/multi-proto-http-net.yaml",
            ["http", "network"],
            "high",
            ["cve", "smtp"],
            """id: multi-proto-http-net
info:
  name: Multi-Protocol Mail CVE
  severity: high
  tags: cve,smtp
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
tcp:
  - inputs:
      - data: "HELO test\\r\\n"
    host:
      - "{{Hostname}}"
    port: 25
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "intrusive-http-check",
            "http/cves/intrusive-http-check.yaml",
            ["http"],
            "critical",
            ["cve", "intrusive"],
            """id: intrusive-http-check
info:
  name: Intrusive Check
  severity: critical
  tags: cve,intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/danger"
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "dast-sqli-query",
            "dast/vulnerabilities/dast-sqli-query.yaml",
            ["http"],
            "critical",
            ["dast", "sqli"],
            """id: dast-sqli-query
info:
  name: DAST Error SQLi Query
  severity: critical
  tags: dast,sqli
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    fuzzing:
      - part: query
        type: postfix
        mode: single
        fuzz:
          - "'"
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "dast-post-body",
            "dast/vulnerabilities/dast-post-body.yaml",
            ["http"],
            "high",
            ["dast", "xss"],
            """id: dast-post-body
info:
  name: DAST POST Body Check
  severity: high
  tags: dast,xss
http:
  - method: POST
    path:
      - "{{BaseURL}}"
    fuzzing:
      - part: body
        type: postfix
        mode: single
        fuzz:
          - "<test>"
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "dns-spf-check",
            "dns/dns-spf-check.yaml",
            ["dns"],
            "low",
            ["dns"],
            """id: dns-spf-check
info:
  name: DNS SPF Check
  severity: low
  tags: dns
dns:
  - name: "{{FQDN}}"
    type: TXT
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "net-banner-check",
            "network/net-banner-check.yaml",
            ["network"],
            "medium",
            ["network"],
            """id: net-banner-check
info:
  name: Network Service Banner
  severity: medium
  tags: network
tcp:
  - inputs:
      - data: "\\r\\n"
    host:
      - "{{Hostname}}"
    port: 21
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "ssl-cert-check",
            "ssl/ssl-cert-check.yaml",
            ["ssl"],
            "info",
            ["ssl"],
            """id: ssl-cert-check
info:
  name: TLS Certificate Check
  severity: info
  tags: ssl
ssl:
  - address: "{{Host}}:{{Port}}"
""",
            False, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "headless-dom-xss",
            "headless/headless-dom-xss.yaml",
            ["headless"],
            "medium",
            ["headless"],
            """id: headless-dom-xss
info:
  name: Headless DOM Check
  severity: medium
  tags: headless
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
""",
            True, False, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "oast-ssrf-check",
            "http/cves/oast-ssrf-check.yaml",
            ["http"],
            "high",
            ["oast"],
            """id: oast-ssrf-check
info:
  name: OAST SSRF
  severity: high
  tags: oast
http:
  - method: GET
    path:
      - "{{BaseURL}}/?u=http://{{interactsh-url}}"
""",
            False, True, False, [], VALIDATION_STATUS_VALIDATED, True,
        ),
        (
            "third-party-token-spray",
            "http/token-spray/third-party-token-spray.yaml",
            ["http"],
            "info",
            ["token-spray"],
            """id: third-party-token-spray
info:
  name: External Token Spray
  severity: info
  tags: token-spray
self-contained: true
http:
  - method: GET
    path:
      - "https://api.external-vendor.example/v1/me"
    headers:
      Authorization: "Bearer {{token}}"
""",
            False, False, False, ["token"], VALIDATION_STATUS_VALIDATED, True,
        ),
    ]

    if allow_invalid_engine:
        templates_spec.append(
            (
                "engine-pending-check",
                "http/exposures/engine-pending-check.yaml",
                ["http"],
                "low",
                ["exposure"],
                """id: engine-pending-check
info:
  name: Unvalidated Engine Template
  severity: low
  tags: exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/pending"
""",
                False, False, False, [], "pending", True,
            )
        )

    from tests.pg_test_utils import create_isolated_pg_engine

    engine, _schema, _cleanup = create_isolated_pg_engine(prefix="seq_lab")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    ver_id = str(uuid.uuid4())
    snap_hash = _sha256_bytes(b"lab-snapshot-" + ver_id.encode("utf-8"))
    ver = TemplateRepositoryVersion(
        id=ver_id,
        upstream_version="v10.5.1-lab",
        upstream_commit="79fb682760ab3d5b0e22afbb44709353cbebf023",
        repository_path=snap,
        snapshot_hash=snap_hash,
        policy_version="v1.2.0",
        status=status,
        created_at=datetime.now(timezone.utc),
    )
    db.add(ver)
    db.commit()

    for tid, rp, protos, sev, tags, yaml_body, hl, oast, auth, req_vars, ev_status, seq_elig in templates_spec:
        fpath = os.path.join(snap, rp)
        raw_b = yaml_body.encode("utf-8")
        with open(fpath, "wb") as fh:
            fh.write(raw_b)
        chash = _sha256_bytes(raw_b)
        row = NucleiTemplate(
            id=uuid.uuid4(),
            repository_version_id=ver_id,
            template_id=tid,
            name=tid,
            description="",
            severity=sev,
            tags=tags,
            protocols=protos,
            cve_ids=[],
            cwe_ids=[],
            relative_path=rp,
            content_hash=chash,
            security_status="eligible" if seq_elig else "ineligible",
            sequential_eligible=seq_elig,
            independent_eligible=seq_elig,
            template_metadata={},
            policy_details={
                "policy_version": "v1.2.0",
                "headless_requirement": hl,
                "oast_requirement": oast,
                "authentication_requirements": auth,
                "required_variables": req_vars,
                "engine_validation": {"status": ev_status, "reason": None},
            },
        )
        db.add(row)
    db.commit()
    return db, engine, ver_id, snap


# ---------------------------------------------------------------------------
# 1. Asset Normalization & Protocol/DAST Preservation Tests (Lab Fixtures)
# ---------------------------------------------------------------------------

def test_01_comprehensive_selection_no_tech_or_severity_narrowing_and_multi_protocol():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active", allow_invalid_engine=True)
        try:
            # HTTPX explicitly reports ONLY Nginx + WordPress; MUST NOT exclude Apache or info severity!
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="lab.example.com",
                subdomains=["api.lab.example.com", "evil-external.com"],
                ports=[
                    "lab.example.com:443",
                    "lab.example.com:25",
                    "api.lab.example.com:21",
                    "api.lab.example.com:25",
                    "api.lab.example.com:8443",
                    "10.0.0.5:80",
                ],
                httpx_records=[
                    {
                        "url": "https://lab.example.com",
                        "scheme": "https",
                        "host": "lab.example.com",
                        "port": 443,
                        "status_code": 200,
                        "tech": ["Nginx", "WordPress"],
                        "scope_tag": "in_scope_full",
                    },
                    {
                        "url": "http://portal.lab.example.com:8080/login",
                        "scheme": "http",
                        "host": "portal.lab.example.com",
                        "port": 8080,
                        "status_code": 200,
                        "tech": ["Nginx"],
                        "scope_tag": "in_scope_full",
                    },
                    {
                        "url": "https://cdn-vendor.thirdparty.net/widget",
                        "scheme": "https",
                        "host": "cdn-vendor.thirdparty.net",
                        "port": 443,
                        "status_code": 200,
                        "scope_tag": "third_party_passive",
                    },
                ],
                api_records=[
                    {
                        "url": "https://api.lab.example.com/v1/search?q=test",
                        "method": "GET",
                        "status_code": 200,
                    },
                ],
            )
            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                scan_job_id="job-lab-01",
                authorized_scopes=["lab.example.com", "*.lab.example.com"],
                verify_server_headless=False,
            )

            stats = plan.coverage_statistics
            assert stats["httpx_tech_narrowing_applied"] is False
            assert stats["severity_exclusion_applied"] is False
            assert stats["legacy_budget_cap_applied"] is False
            assert plan.execution_state == "planned_only"
            assert plan.templates_executed_count == 0
            assert plan.execution_permitted is True
            assert plan.staging_blocked is False

            planned_ids = {t.template_id for t in plan.planned_templates}
            # Info-severity Apache check, multi-proto http+network, DAST GET query, DNS, Network, SSL, Headless ALL planned!
            assert {
                "apache-info-check",
                "multi-proto-http-net",
                "dast-sqli-query",
                "dns-spf-check",
                "net-banner-check",
                "ssl-cert-check",
                "headless-dom-xss",
            } <= planned_ids

            blocked_by_id = {b.template_id: b for b in plan.blocked_templates}
            assert blocked_by_id["intrusive-http-check"].primary_blocking_category == "safety_policy_restricted"
            assert blocked_by_id["oast-ssrf-check"].primary_blocking_category == "oast_deferred"
            assert blocked_by_id["third-party-token-spray"].primary_blocking_category == "out_of_scope"
            assert blocked_by_id["dast-post-body"].primary_blocking_category == "dast_inputs_missing"
            assert blocked_by_id["engine-pending-check"].primary_blocking_category == "engine_not_validated"

            # Excluded Stage 2 third-party and private RFC1918 assets never enter planned targets!
            all_planned_inputs_text = json.dumps([g.to_dict() for g in plan.planned_execution_groups])
            assert "cdn-vendor.thirdparty.net" not in all_planned_inputs_text
            assert "evil-external.com" not in all_planned_inputs_text
            assert "10.0.0.5" not in all_planned_inputs_text

            # Preserves non-standard ports & full API query URLs
            assert "portal.lab.example.com:8080" in all_planned_inputs_text
            assert "api.lab.example.com:8443" in all_planned_inputs_text
            assert "https://api.lab.example.com/v1/search?q=test" in all_planned_inputs_text

            # Multi-protocol http+network preserves ONLY matching port (25) on matching hosts cleanly
            multi_grp = next(g for g in plan.planned_execution_groups if "multi-proto-http-net" in g.template_ids)
            multi_urls = {ti["url"]: ti for ti in multi_grp.target_inputs}
            assert "https://lab.example.com" in multi_urls
            assert "https://api.lab.example.com" in multi_urls
            assert "http://portal.lab.example.com:8080" not in multi_urls  # no Naabu port 25 on portal!
            assert multi_urls["https://api.lab.example.com"]["network_endpoints"] == ["api.lab.example.com:25"]
            # Network banner template requiring port 21 receives ONLY :21 (never :443 or :8443 or :25!)
            net21_grp = next(g for g in plan.planned_execution_groups if "net-banner-check" in g.template_ids)
            assert [ti["endpoint"] for ti in net21_grp.target_inputs] == ["api.lab.example.com:21"]

            # Unique templates vs pairs distinction + zero duplicate pairs invariant
            assert stats["planned_template_target_pairs_count"] > stats["unique_planned_templates_count"]
            all_pairs = set()
            pair_list = []
            for g in plan.planned_execution_groups:
                for tid in g.template_ids:
                    for ti in g.target_inputs:
                        pk = (tid, ti["input_key"])
                        all_pairs.add(pk)
                        pair_list.append(pk)
            assert len(all_pairs) == len(pair_list) == stats["planned_template_target_pairs_count"]

            # Manifest round-trip + tamper detection
            m_path, m_hash = plan.save_manifest(sdir)
            loaded = SequentialExecutionPlan.load_manifest(m_path)
            assert loaded.manifest_hash == m_hash
            with open(m_path, "r", encoding="utf-8") as mf:
                m_data = json.load(mf)
            m_data["scan_job_id"] = "tampered"
            with pytest.raises(PlanIntegrityError):
                SequentialExecutionPlan.from_manifest_dict(m_data)
        finally:
            db.close()
            eng.dispose()


def test_02_empty_targets_headless_disabled_and_missing_naabu_or_ip_only():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        try:
            # Scenario A: Empty session (0 assets anywhere)
            empty_dir = _create_lab_session_dir(tmp, target_domain="empty.example.com")
            planner_hl_off = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(False)),
            )
            empty_plan = planner_hl_off.build_execution_plan(
                session_dir=empty_dir,
                repository_version_id=ver_id,
                verify_server_headless=False,
            )
            assert empty_plan.coverage_statistics["unique_planned_templates_count"] == 0
            assert empty_plan.coverage_statistics["planned_template_target_pairs_count"] == 0
            assert empty_plan.planned_execution_groups == []
            assert empty_plan.execution_permitted is False

            # Scenario B: Public IP-only HTTP target (no subdomains, no Naabu ports), Headless disabled
            ip_dir = os.path.join(tmp, "ip_session")
            os.makedirs(ip_dir, exist_ok=True)
            with open(os.path.join(ip_dir, "status.json"), "w", encoding="utf-8") as fh:
                json.dump({"target_domain": "93.184.216.34"}, fh)
            with open(os.path.join(ip_dir, "active_urls.json"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"url": "http://93.184.216.34", "scheme": "http", "host": "93.184.216.34", "port": 80}) + "\n")

            ip_plan = planner_hl_off.build_execution_plan(
                session_dir=ip_dir,
                repository_version_id=ver_id,
                authorized_scopes=["93.184.216.34"],
                verify_server_headless=False,
            )
            planned_ids = {t.template_id for t in ip_plan.planned_templates}
            blocked = {b.template_id: b for b in ip_plan.blocked_templates}
            assert "apache-info-check" in planned_ids
            # Headless unavailable, DNS incompatible with IP-only, Network unavailable without Naabu ports, SSL unavailable on plain HTTP:80
            assert "headless_browser_unavailable" in blocked["headless-dom-xss"].blocking_reasons
            assert any(r.startswith("incompatible_protocol_no_matching_assets:dns") for r in blocked["dns-spf-check"].blocking_reasons)
            assert any(r.startswith("incompatible_protocol_no_matching_assets:network") for r in blocked["net-banner-check"].blocking_reasons)
            assert any(r.startswith("incompatible_protocol_no_matching_assets:ssl") for r in blocked["ssl-cert-check"].blocking_reasons)
        finally:
            db.close()
            eng.dispose()


def test_03_staging_blocked_and_live_execution_revalidation_and_no_silent_fallback(monkeypatch):
    import core.sequential_execution_planner as sep

    with tempfile.TemporaryDirectory() as tmp:
        # 1) Staging catalog allows inspectable plan (execution_permitted=False) but FORBIDS execution!
        db_st, eng_st, ver_st, snap_st = _build_isolated_lab_catalog(tmp, status="staging")
        try:
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="app.example.com",
                httpx_records=[{"url": "https://app.example.com", "scheme": "https", "host": "app.example.com", "port": 443}],
            )
            planner_st = SequentialExecutionPlanner(
                db=db_st,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            st_plan = planner_st.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_st,
                authorized_scopes=["app.example.com"],
                verify_server_headless=False,
            )
            assert st_plan.repository_status == "staging"
            assert st_plan.staging_blocked is True
            assert st_plan.execution_permitted is False
            with pytest.raises(StagingExecutionBlockedError):
                validate_plan_for_execution(st_plan, snapshot_dir=snap_st, db=db_st)
            with pytest.raises(StagingExecutionBlockedError):
                planner_st.build_execution_plan(
                    session_dir=sdir,
                    repository_version_id=ver_st,
                    require_active_version=True,
                )
        finally:
            db_st.close()
            eng_st.dispose()

    with tempfile.TemporaryDirectory() as tmp2:
        # 2) Active lab catalog passes live revalidation, then detects hash tamper AND DNS rebinding!
        db_act, eng_act, ver_act, snap_act = _build_isolated_lab_catalog(tmp2, status="active")
        try:
            sdir2 = _create_lab_session_dir(
                tmp2,
                target_domain="live.example.com",
                httpx_records=[{"url": "https://live.example.com", "scheme": "https", "host": "live.example.com", "port": 443}],
            )
            planner_act = SequentialExecutionPlanner(
                db=db_act,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            act_plan = planner_act.build_execution_plan(
                session_dir=sdir2,
                repository_version_id=ver_act,
                authorized_scopes=["live.example.com"],
                verify_server_headless=False,
            )
            assert act_plan.execution_permitted is True
            ok_val, val_meta = validate_plan_for_execution(
                act_plan,
                snapshot_dir=snap_act,
                verify_template_hashes=True,
                db=db_act,
            )
            assert ok_val is True
            assert val_meta["live_verified_hosts_count"] >= 1

            # Missing version -> hard fail (NO silent legacy fallback)
            with pytest.raises(RepositoryUnavailableError):
                planner_act.build_execution_plan(session_dir=sdir2, repository_version_id="non-existent-id")

            # Live DNS rebinding at execution time -> PlanIntegrityError!
            monkeypatch.setattr(sep, "is_safe_host_or_ip", lambda h: (False, f"{h} rebound to 169.254.169.254"))
            with pytest.raises(PlanIntegrityError, match="SSRF"):
                validate_plan_for_execution(act_plan, snapshot_dir=snap_act, verify_template_hashes=False, db=db_act)
            monkeypatch.undo()

            # Template YAML tampering on disk -> PlanIntegrityError!
            tamper_path = os.path.join(snap_act, "http", "exposures", "apache-info-check.yaml")
            with open(tamper_path, "a", encoding="utf-8") as fh:
                fh.write("\n# tampered\n")
            with pytest.raises(PlanIntegrityError, match="content hash mismatch"):
                validate_plan_for_execution(act_plan, snapshot_dir=snap_act, verify_template_hashes=True, db=db_act)
        finally:
            db_act.close()
            eng_act.dispose()


# ---------------------------------------------------------------------------
# 2. Live PostgreSQL v10.5.1 (12,113 Templates) + Integration Hook Tests
# ---------------------------------------------------------------------------

def test_04_live_v1051_comprehensive_plan_and_integration_hooks():
    if not os.path.isdir(LIVE_SNAP_DIR):
        pytest.skip("Official v10.5.1 snapshot directory unavailable")

    db = SessionLocal()
    try:
        cnt = db.execute(
            text(
                "SELECT COUNT(*) FROM nuclei_templates "
                "WHERE repository_version_id = :vid AND sequential_eligible = true"
            ),
            {"vid": LIVE_VERSION_ID},
        ).scalar_one()
        if cnt == 0:
            pytest.skip("Live v10.5.1 catalog not indexed in PostgreSQL")

        with tempfile.TemporaryDirectory() as tmp:
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="example.com",
                subdomains=["api.example.com", "portal.example.com"],
                ports=["example.com:443", "api.example.com:443", "api.example.com:21", "portal.example.com:8443"],
                httpx_records=[
                    {
                        "url": "https://example.com",
                        "scheme": "https",
                        "host": "example.com",
                        "port": 443,
                        "status_code": 200,
                        "tech": ["Nginx"],
                        "scope_tag": "in_scope_full",
                    },
                    {
                        "url": "https://api.example.com",
                        "scheme": "https",
                        "host": "api.example.com",
                        "port": 443,
                        "status_code": 200,
                        "tech": ["Express"],
                        "scope_tag": "in_scope_full",
                    },
                    {
                        "url": "https://portal.example.com:8443",
                        "scheme": "https",
                        "host": "portal.example.com",
                        "port": 8443,
                        "status_code": 200,
                        "tls": {"subject_cn": "portal.example.com"},
                        "scope_tag": "in_scope_full",
                    },
                ],
                api_records=[
                    {"url": "https://api.example.com/v1/search?q=1", "method": "GET", "status_code": 200},
                    {"url": "https://api.example.com/v1/profile", "method": "GET", "status_code": 200},
                ],
            )
            hl_svc = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
            av_svc = AuthVarsReadinessService(snapshot_dir=LIVE_SNAP_DIR)
            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=hl_svc,
                auth_vars_readiness_service=av_svc,
            )
            plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=LIVE_VERSION_ID,
                scan_job_id="lab-v1051-seq-check",
                verify_server_headless=False,
            )

            stats = plan.coverage_statistics
            assert stats["total_sequential_eligible_count"] == cnt
            assert stats["unique_planned_templates_count"] + stats["unique_blocked_templates_count"] == cnt
            # Multiple origins & endpoints => pairs strictly exceed unique templates
            assert stats["planned_template_target_pairs_count"] > stats["unique_planned_templates_count"]
            # Multi-protocol & DAST templates included without tech/severity narrowing!
            assert stats["planned_dast_templates_count"] > 0
            assert stats["planned_headless_templates_count"] > 0
            assert stats["planned_multi_protocol_templates_count"] > 0
            assert set(stats["planned_by_protocol"].keys()) >= {"http", "headless", "dns", "ssl", "network"}
            # Every template carries 64-hex SHA-256 content_hash
            assert all(len(t.content_hash) == 64 for t in plan.planned_templates)
            # Match live DB status accurately (active after Phase 7.3.3 Task 1 publish; staging remains blocked in test_03/test_05)
            live_status = db.execute(
                text("SELECT status FROM template_repository_versions WHERE id = :vid"),
                {"vid": LIVE_VERSION_ID},
            ).scalar_one()
            assert plan.repository_status == live_status
            if live_status == "staging":
                assert plan.staging_blocked is True
                assert plan.execution_permitted is False
                with pytest.raises(StagingExecutionBlockedError):
                    validate_plan_for_execution(plan, db=db, verify_template_hashes=False)
            else:
                assert live_status == "active"
                assert plan.staging_blocked is False
                assert plan.execution_permitted is True
                validate_plan_for_execution(plan, db=db, verify_template_hashes=False)

            # Verify stage3 + SecurityScanPlanner integration seams (using staging plan inspection & preserving Wapiti!)
            sec_planner = SecurityScanPlanner()
            joint = sec_planner.generate_joint_scan_plan(
                session_dir=sdir,
                origins=["https://example.com", "https://api.example.com"],
                use_comprehensive_nuclei_planner=True,
                repository_version_id=LIVE_VERSION_ID,
                scan_job_id="lab-joint-hook",
            )
            assert joint["nuclei_plan"]["selection_strategy"] == "comprehensive_eligibility_based"
            assert joint["wapiti_plan"]["tool"] == "wapiti"
            assert os.path.isfile(os.path.join(sdir, EXECUTION_MANIFEST_FILENAME))

            # Non-executing stage3 hook writes manifest cleanly
            os.remove(os.path.join(sdir, EXECUTION_MANIFEST_FILENAME))
            hook_plan = plan_sequential_nuclei_execution(
                session_dir=sdir,
                scan_id="lab-stage3-hook",
                repository_version_id=LIVE_VERSION_ID,
                verify_server_headless=False,
            )
            assert hook_plan.execution_state == "planned_only"
            assert hook_plan.templates_executed_count == 0
            assert os.path.isfile(os.path.join(sdir, EXECUTION_MANIFEST_FILENAME))

            # Fail closed when comprehensive planner fails inside SecurityScanPlanner (no silent fallback)
            with pytest.raises(SequentialPlanningError):
                sec_planner.generate_joint_scan_plan(
                    session_dir=sdir,
                    origins=["https://example.com"],
                    use_comprehensive_nuclei_planner=True,
                    repository_version_id="bad-version-id",
                )
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3. Targeted Phase 7.3.1 Security & Fidelity Correction Tests (ISS-01..ISS-05)
# ---------------------------------------------------------------------------

def test_05_iss01_staging_bypass_and_trusted_db_snapshot_verification(monkeypatch):
    import core.sequential_execution_planner as sep

    with tempfile.TemporaryDirectory() as tmp:
        db_st, eng_st, ver_st, snap_st = _build_isolated_lab_catalog(tmp, status="staging")
        try:
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="staging-check.example.com",
                httpx_records=[{
                    "url": "https://staging-check.example.com",
                    "scheme": "https",
                    "host": "staging-check.example.com",
                    "port": 443,
                }],
            )
            planner = SequentialExecutionPlanner(
                db=db_st,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            st_plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_st,
                authorized_scopes=["staging-check.example.com"],
                verify_server_headless=False,
            )
            assert st_plan.staging_blocked is True
            assert st_plan.execution_permitted is False

            # Forge Manifest fields to claim active + permitted and RECOMPUTE manifest_hash!
            forged = SequentialExecutionPlan.from_manifest_dict(st_plan.to_manifest_dict())
            forged.repository_status = "active"
            forged.staging_blocked = False
            forged.staging_block_reason = None
            forged.execution_permitted = True
            forged.finalize()

            # Passing snapshot_dir MUST NOT bypass trusted DB `status != 'active'` gate!
            with pytest.raises(StagingExecutionBlockedError, match="staging"):
                validate_plan_for_execution(forged, snapshot_dir=snap_st, db=db_st)

            # Fail closed when trusted DB is unreachable even if snapshot_dir is provided
            monkeypatch.setattr(sep, "get_version", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("DB down")))
            with pytest.raises(RepositoryUnavailableError, match="lookup failed"):
                validate_plan_for_execution(forged, snapshot_dir=snap_st, db=db_st)
            monkeypatch.undo()
        finally:
            db_st.close()
            eng_st.dispose()

    with tempfile.TemporaryDirectory() as tmp2:
        db_act, eng_act, ver_act, snap_act = _build_isolated_lab_catalog(tmp2, status="active")
        try:
            sdir2 = _create_lab_session_dir(
                tmp2,
                target_domain="trusted-path.example.com",
                httpx_records=[{
                    "url": "https://trusted-path.example.com",
                    "scheme": "https",
                    "host": "trusted-path.example.com",
                    "port": 443,
                }],
            )
            planner_act = SequentialExecutionPlanner(
                db=db_act,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            plan = planner_act.build_execution_plan(
                session_dir=sdir2,
                repository_version_id=ver_act,
                authorized_scopes=["trusted-path.example.com"],
                verify_server_headless=False,
            )
            # Passing a rogue snapshot_dir not matching trusted DB path -> PlanIntegrityError
            rogue_snap = os.path.join(tmp2, "rogue_templates")
            os.makedirs(rogue_snap, exist_ok=True)
            with pytest.raises(PlanIntegrityError, match="does not match trusted repository path"):
                validate_plan_for_execution(plan, snapshot_dir=rogue_snap, db=db_act)

            # Policy mismatch even with recomputed manifest_hash -> PlanIntegrityError
            bad_pol = SequentialExecutionPlan.from_manifest_dict(plan.to_manifest_dict())
            bad_pol.classification_policy_version = "v9.9.9"
            bad_pol.finalize()
            with pytest.raises(PlanIntegrityError, match="Classification policy mismatch"):
                validate_plan_for_execution(bad_pol, snapshot_dir=snap_act, db=db_act)
        finally:
            db_act.close()
            eng_act.dispose()


def test_06_iss02_execution_group_integrity_and_recomputed_hash_tamper_detection():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active", allow_invalid_engine=True)
        try:
            sdir = _create_lab_session_dir(
                tmp,
                target_domain="grp.example.com",
                httpx_records=[{
                    "url": "https://grp.example.com",
                    "scheme": "https",
                    "host": "grp.example.com",
                    "port": 443,
                }],
            )
            hl_ready = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
            planner = SequentialExecutionPlanner(db=db, headless_readiness_service=hl_ready)
            base_plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                authorized_scopes=["grp.example.com"],
                verify_server_headless=False,
            )
            ok, _ = validate_plan_for_execution(
                base_plan,
                snapshot_dir=snap,
                db=db,
                headless_service=hl_ready,
            )
            assert ok is True

            # Case 1: Tamper group target_inputs with unapproved host (even if scope were wildcard) + recompute hash -> rejected
            p1 = SequentialExecutionPlan.from_manifest_dict(base_plan.to_manifest_dict())
            g1 = next(g for g in p1.planned_execution_groups if g.protocols == ["http"] and not g.is_dast)
            g1.target_inputs[0]["input"] = "https://unapproved.grp.example.com"
            g1.target_inputs[0]["url"] = "https://unapproved.grp.example.com"
            p1.finalize()
            with pytest.raises(PlanIntegrityError, match="Unauthorized web_origin"):
                validate_plan_for_execution(p1, snapshot_dir=snap, db=db)

            # Case 2: Tamper required_flags to drop `intrusive` exclusion + recompute hash -> rejected
            p2 = SequentialExecutionPlan.from_manifest_dict(base_plan.to_manifest_dict())
            g2 = next(g for g in p2.planned_execution_groups if g.protocols == ["http"] and not g.is_dast)
            idx_et = g2.required_flags.index("-etags")
            g2.required_flags[idx_et + 1] = "local"
            p2.finalize()
            with pytest.raises(PlanIntegrityError, match="safety exclusion tags"):
                validate_plan_for_execution(p2, snapshot_dir=snap, db=db)

            # Case 3: Inject engine-pending (blocked) template into group/planned_templates + recompute hash -> rejected
            p3 = SequentialExecutionPlan.from_manifest_dict(base_plan.to_manifest_dict())
            http_grp = next(g for g in p3.planned_execution_groups if g.protocols == ["http"] and not g.is_dast)
            http_grp.template_ids.append("engine-pending-check")
            http_grp.template_paths["engine-pending-check"] = "http/exposures/engine-pending-check.yaml"
            http_grp.template_hashes["engine-pending-check"] = "0" * 64
            http_grp.template_count += 1
            http_grp.planned_pairs_count = http_grp.template_count * http_grp.target_count
            p3.finalize()
            with pytest.raises(PlanIntegrityError, match="unauthorized or blocked"):
                validate_plan_for_execution(p3, snapshot_dir=snap, db=db)

            # Case 4: Tamper template_paths in group != planned_templates + recompute hash -> rejected
            p4 = SequentialExecutionPlan.from_manifest_dict(base_plan.to_manifest_dict())
            g0 = next(g for g in p4.planned_execution_groups if g.protocols == ["http"] and not g.is_dast)
            tid0 = g0.template_ids[0]
            g0.template_paths[tid0] = "http/exposures/fake.yaml"
            p4.finalize()
            with pytest.raises(PlanIntegrityError, match="path/hash differs"):
                validate_plan_for_execution(p4, snapshot_dir=snap, db=db)

            # Case 5: Live headless readiness fails at execution time -> rejected even if planning saw ready=True
            hl_dead = HeadlessReadinessService(executor=_StubHeadlessExecutor(False))
            with pytest.raises(PlanIntegrityError, match="Headless runtime readiness failed"):
                validate_plan_for_execution(
                    base_plan,
                    snapshot_dir=snap,
                    db=db,
                    verify_live_headless=True,
                    headless_service=hl_dead,
                )
        finally:
            db.close()
            eng.dispose()


def test_07_iss03_dast_identity_preserves_header_cookie_and_body_variants():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        try:
            # Add a DAST header fuzzing template to this lab catalog
            dast_hdr_yaml = """id: dast-header-fuzz
info:
  name: DAST Header Fuzz
  severity: high
  tags: dast,header
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    fuzzing:
      - part: header
        type: postfix
        mode: single
        fuzz:
          - "test"
"""
            dast_hdr_path = os.path.join(snap, "dast", "vulnerabilities", "dast-header-fuzz.yaml")
            raw_b = dast_hdr_yaml.encode("utf-8")
            with open(dast_hdr_path, "wb") as fh:
                fh.write(raw_b)
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="dast-header-fuzz",
                    name="dast-header-fuzz",
                    description="",
                    severity="high",
                    tags=["dast", "header"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path="dast/vulnerabilities/dast-header-fuzz.yaml",
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={
                        "policy_version": "v1.2.0",
                        "headless_requirement": False,
                        "oast_requirement": False,
                        "authentication_requirements": False,
                        "required_variables": [],
                        "engine_validation": {"status": VALIDATION_STATUS_VALIDATED, "reason": None},
                    },
                )
            )
            db.commit()

            # Create two GET records with IDENTICAL URL & body, differing ONLY in non-sensitive header `X-Tenant`!
            # And two POST records with IDENTICAL URL & headers, differing ONLY in cookies/body!
            rec_h1 = DastInputRecord(
                url="https://api.hdr.example.com/v1/items?q=1",
                method="GET",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/items",
                has_non_root_path=True,
                query_params={"q": ["1"]},
                has_query_params=True,
                headers={"X-Tenant": "tenant-alpha"},
                has_custom_headers=True,
                body="",
                has_body=False,
                cookies={},
                has_cookies=False,
                source="httpx",
                in_scope=True,
            )
            rec_h2 = DastInputRecord(
                url="https://api.hdr.example.com/v1/items?q=1",
                method="GET",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/items",
                has_non_root_path=True,
                query_params={"q": ["1"]},
                has_query_params=True,
                headers={"X-Tenant": "tenant-beta"},
                has_custom_headers=True,
                body="",
                has_body=False,
                cookies={},
                has_cookies=False,
                source="httpx",
                in_scope=True,
            )
            rec_p1 = DastInputRecord(
                url="https://api.hdr.example.com/v1/submit",
                method="POST",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/submit",
                has_non_root_path=True,
                query_params={},
                has_query_params=False,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                has_custom_headers=True,
                body="item=first",
                has_body=True,
                cookies={},
                has_cookies=False,
                source="kiterunner",
                in_scope=True,
            )
            rec_p2 = DastInputRecord(
                url="https://api.hdr.example.com/v1/submit",
                method="POST",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/submit",
                has_non_root_path=True,
                query_params={},
                has_query_params=False,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                has_custom_headers=True,
                body="item=second",
                has_body=True,
                cookies={},
                has_cookies=False,
                source="kiterunner",
                in_scope=True,
            )

            assert _dast_input_identity_key(rec_h1) != _dast_input_identity_key(rec_h2)
            assert _dast_input_identity_key(rec_p1) != _dast_input_identity_key(rec_p2)

            inv = SequentialAssetInventory(
                primary_target="api.hdr.example.com",
                target_type="domain",
                authorized_scopes=["*.hdr.example.com"],
                domain_targets=["api.hdr.example.com"],
                web_origins=["https://api.hdr.example.com"],
                https_origins=["https://api.hdr.example.com"],
                domain_web_origins=["https://api.hdr.example.com"],
                web_urls=["https://api.hdr.example.com/v1/items?q=1", "https://api.hdr.example.com/v1/submit"],
                dast_context=DastInputContext(records=[rec_h1, rec_h2, rec_p1, rec_p2]),
            )
            sdir = _create_lab_session_dir(tmp, target_domain="api.hdr.example.com")
            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            plan = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                asset_inventory=inv,
                verify_server_headless=False,
            )

            hdr_grp = next(g for g in plan.planned_execution_groups if "dast-header-fuzz" in g.template_ids)
            assert hdr_grp.nuclei_input_mode == "jsonl"
            assert hdr_grp.target_count == 4
            tenants = {ti["jsonl_record"]["request"]["header"].get("X-Tenant") for ti in hdr_grp.target_inputs}
            assert {"tenant-alpha", "tenant-beta"} <= tenants
            post_hdr_bodies = {ti["jsonl_record"]["request"]["body"] for ti in hdr_grp.target_inputs}
            assert {"item=first", "item=second"} <= post_hdr_bodies

            post_grp = next(g for g in plan.planned_execution_groups if "dast-post-body" in g.template_ids)
            assert post_grp.nuclei_input_mode == "jsonl"
            assert post_grp.target_count == 2
            bodies = {ti["jsonl_record"]["request"]["body"] for ti in post_grp.target_inputs}
            assert bodies == {"item=first", "item=second"}

            ok_v, _ = validate_plan_for_execution(plan, snapshot_dir=snap, db=db)
            assert ok_v is True

            # Cookie-only difference with protected_input_store MUST ALSO remain distinct without secret leakage!
            rec_c1 = DastInputRecord(
                url="https://api.hdr.example.com/v1/submit",
                method="POST",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/submit",
                has_non_root_path=True,
                query_params={},
                has_query_params=False,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                has_custom_headers=True,
                body="item=same",
                has_body=True,
                cookies={"pref": "cookie_variant_alpha"},
                has_cookies=True,
                source="kiterunner",
                in_scope=True,
            )
            rec_c2 = DastInputRecord(
                url="https://api.hdr.example.com/v1/submit",
                method="POST",
                scheme="https",
                host="api.hdr.example.com",
                port=443,
                path="/v1/submit",
                has_non_root_path=True,
                query_params={},
                has_query_params=False,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                has_custom_headers=True,
                body="item=same",
                has_body=True,
                cookies={"pref": "cookie_variant_beta"},
                has_cookies=True,
                source="kiterunner",
                in_scope=True,
            )
            inv_c = SequentialAssetInventory(
                primary_target="api.hdr.example.com",
                target_type="domain",
                authorized_scopes=["*.hdr.example.com"],
                domain_targets=["api.hdr.example.com"],
                web_origins=["https://api.hdr.example.com"],
                https_origins=["https://api.hdr.example.com"],
                domain_web_origins=["https://api.hdr.example.com"],
                web_urls=["https://api.hdr.example.com/v1/submit"],
                dast_context=DastInputContext(records=[rec_c1, rec_c2]),
            )
            c_store = EphemeralProtectedInputStore()
            plan_c = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                asset_inventory=inv_c,
                protected_input_store=c_store,
                verify_server_headless=False,
            )
            post_c = next(g for g in plan_c.planned_execution_groups if "dast-post-body" in g.template_ids)
            assert post_c.target_count == 2
            refs = {ti["protected_input_ref"] for ti in post_c.target_inputs}
            assert len(refs) == 2
            c_manifest = json.dumps(plan_c.to_manifest_dict())
            assert "cookie_variant_alpha" not in c_manifest
            assert "cookie_variant_beta" not in c_manifest
            c_store.clear()
        finally:
            db.close()
            eng.dispose()


def test_08_iss04_secret_hygiene_redaction_and_protected_input_store():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        try:
            sec_query_val = "SuperSecretTokenQuery_999"
            sec_userinfo_pw = "PlaintextUserinfoPass_777"
            sec_header_val = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sigXYZ99"
            sec_body_val = "BodySecretPass_555"

            sdir = _create_lab_session_dir(
                tmp,
                target_domain="sec.example.com",
                httpx_records=[
                    {
                        "url": f"https://admin:{sec_userinfo_pw}@sec.example.com/login?token={sec_query_val}&q=hello",
                        "scheme": "https",
                        "host": "sec.example.com",
                        "port": 443,
                        "scope_tag": "in_scope_full",
                    },
                    {
                        "url": f"https://thirdparty.evil.net/cb?api_key=ThirdPartySecret_444",
                        "scheme": "https",
                        "host": "thirdparty.evil.net",
                        "port": 443,
                        "scope_tag": "third_party_passive",
                    },
                ],
                api_records=[
                    {"url": f"https://sec.example.com/api/me?access_token=KiterunnerSecret_333", "method": "GET"}
                ],
            )
            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )

            # 1) Without protected_input_store: sensitive DAST inputs are marked unready & zero plaintext leaks into manifest!
            plan_unready = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                authorized_scopes=["sec.example.com"],
                verify_server_headless=False,
            )
            m_path, _ = plan_unready.save_manifest(sdir)
            with open(m_path, "r", encoding="utf-8") as fh:
                raw_manifest_text = fh.read()
            for leaked in (sec_query_val, sec_userinfo_pw, "ThirdPartySecret_444", "KiterunnerSecret_333"):
                assert leaked not in raw_manifest_text

            assert plan_unready.coverage_statistics["sensitive_inputs_unready_count"] >= 1
            blocked_map = {b.template_id: b for b in plan_unready.blocked_templates}
            assert blocked_map["dast-sqli-query"].primary_blocking_category == "sensitive_input_unready"

            # 2) With EphemeralProtectedInputStore + sensitive header/cookie/body in DastInputRecord:
            # Manifest STILL has zero plaintext, while target_inputs get protected_input_ref resolvable in RAM!
            inv_hdr = SequentialAssetInventory(
                primary_target="sec.example.com",
                target_type="domain",
                authorized_scopes=["sec.example.com"],
                domain_targets=["sec.example.com"],
                web_origins=["https://sec.example.com"],
                https_origins=["https://sec.example.com"],
                domain_web_origins=["https://sec.example.com"],
                web_urls=["https://sec.example.com/api/post"],
                dast_context=DastInputContext(
                    records=[
                        DastInputRecord(
                            url=f"https://sec.example.com/api/post?token={sec_query_val}",
                            method="POST",
                            scheme="https",
                            host="sec.example.com",
                            port=443,
                            path="/api/post",
                            has_non_root_path=True,
                            query_params={"token": [sec_query_val]},
                            has_query_params=True,
                            headers={"Authorization": sec_header_val},
                            has_custom_headers=True,
                            body=f"username=alice&password={sec_body_val}",
                            has_body=True,
                            cookies={"sid": "CookieSecret_111"},
                            has_cookies=True,
                            source="httpx",
                            in_scope=True,
                        )
                    ]
                ),
            )
            store = EphemeralProtectedInputStore()
            plan_prot = planner.build_execution_plan(
                session_dir=sdir,
                repository_version_id=ver_id,
                asset_inventory=inv_hdr,
                protected_input_store=store,
                verify_server_headless=False,
            )
            prot_manifest = json.dumps(plan_prot.to_manifest_dict())
            for leaked in (sec_query_val, sec_header_val, sec_body_val, "CookieSecret_111"):
                assert leaked not in prot_manifest
            assert plan_prot.coverage_statistics["protected_sensitive_inputs_count"] == 1

            post_grp = next(g for g in plan_prot.planned_execution_groups if "dast-post-body" in g.template_ids)
            ref_id = post_grp.target_inputs[0].get("protected_input_ref")
            assert ref_id and ref_id.startswith("sec-ref-")
            resolved = store.resolve(ref_id)
            assert resolved is not None
            assert sec_query_val in resolved["url"]
            assert sec_header_val in resolved["headers_json"]
            assert sec_body_val in resolved["body"]
            store.clear()
        finally:
            db.close()
            eng.dispose()


def test_09_iss05_protocol_and_port_compatibility_and_inline_js_vs_network_js():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        try:
            # Add 4 representative real-world ISS-05 templates:
            # 1) cookies-without-secure-lab (http+javascript local helper -> NO Naabu required)
            # 2) js-net-443-lab (http+javascript with require('nuclei/net') & Port: 443 -> requires Naabu 443)
            # 3) cve-mail-25-lab (http+network port: 25)
            # 4) c2-jarm-unresolved-lab (network host: ["{{Hostname}}"] with NO port/Port -> unresolved compatibility!)
            extra_specs = [
                (
                    "cookies-without-secure-lab",
                    "http/miscellaneous/cookies-without-secure-lab.yaml",
                    ["http", "javascript"],
                    "info",
                    ["misc", "http"],
                    """id: cookies-without-secure-lab
info:
  name: Cookie Without Secure Flag
  severity: info
  tags: misc,http
http:
  - method: GET
    path:
      - "{{BaseURL}}"
javascript:
  - code: |
      content = template.http_all_headers
      content.split("\\r\\n")
""",
                ),
                (
                    "js-net-443-lab",
                    "http/cves/js-net-443-lab.yaml",
                    ["http", "javascript"],
                    "high",
                    ["cve", "js"],
                    """id: js-net-443-lab
info:
  name: HTTP + JS Socket Probe Port 443
  severity: high
  tags: cve,js
http:
  - method: GET
    path:
      - "{{BaseURL}}"
javascript:
  - code: |
      let net = require("nuclei/net");
      net.Open("tcp", Host + ":" + Port);
    args:
      Host: "{{Host}}"
      Port: 443
""",
                ),
                (
                    "c2-jarm-unresolved-lab",
                    "network/c2-jarm-unresolved-lab.yaml",
                    ["network"],
                    "info",
                    ["c2", "jarm"],
                    """id: c2-jarm-unresolved-lab
info:
  name: Unresolved Port JARM Probe
  severity: info
  tags: c2,jarm
tcp:
  - inputs:
      - data: "\\r\\n"
    host:
      - "{{Hostname}}"
""",
                ),
                (
                    "dynamic-port-tcp-lab",
                    "network/dynamic-port-tcp-lab.yaml",
                    ["network"],
                    "medium",
                    ["network"],
                    """id: dynamic-port-tcp-lab
info:
  name: Dynamic Port Probe
  severity: medium
  tags: network
tcp:
  - inputs:
      - data: "PING\\r\\n"
    host:
      - "{{Hostname}}"
    port: "{{Port}}"
""",
                ),
            ]
            for tid, rp, protos, sev, tags, yaml_body in extra_specs:
                fpath = os.path.join(snap, rp)
                os.makedirs(os.path.dirname(fpath), exist_ok=True)
                raw_b = yaml_body.encode("utf-8")
                with open(fpath, "wb") as fh:
                    fh.write(raw_b)
                db.add(
                    NucleiTemplate(
                        id=str(uuid.uuid4()),
                        repository_version_id=ver_id,
                        template_id=tid,
                        name=tid,
                        description="",
                        severity=sev,
                        tags=tags,
                        protocols=protos,
                        cve_ids=[],
                        cwe_ids=[],
                        relative_path=rp,
                        content_hash=_sha256_bytes(raw_b),
                        security_status="eligible",
                        sequential_eligible=True,
                        independent_eligible=True,
                        template_metadata={},
                        policy_details={
                            "policy_version": "v1.2.0",
                            "headless_requirement": False,
                            "oast_requirement": False,
                            "authentication_requirements": False,
                            "required_variables": [],
                            "engine_validation": {"status": VALIDATION_STATUS_VALIDATED, "reason": None},
                        },
                    )
                )
            db.commit()

            # Scenario A: Session has ONLY HTTPX web origin (NO Naabu ports at all!)
            sdir_no_naabu = _create_lab_session_dir(
                tmp,
                target_domain="webonly.example.com",
                httpx_records=[{
                    "url": "https://webonly.example.com",
                    "scheme": "https",
                    "host": "webonly.example.com",
                    "port": 443,
                }],
            )
            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=HeadlessReadinessService(executor=_StubHeadlessExecutor(True)),
            )
            plan_a = planner.build_execution_plan(
                session_dir=sdir_no_naabu,
                repository_version_id=ver_id,
                authorized_scopes=["webonly.example.com"],
                verify_server_headless=False,
            )
            planned_a = {t.template_id for t in plan_a.planned_templates}
            blocked_a = {b.template_id: b for b in plan_a.blocked_templates}

            # Local JS helper works WITHOUT Naabu; socket JS requires Naabu!
            assert "cookies-without-secure-lab" in planned_a
            assert "js-net-443-lab" in blocked_a
            # Unresolved JARM reported distinctly under unresolved_compatibility
            assert blocked_a["c2-jarm-unresolved-lab"].primary_blocking_category == "unresolved_compatibility"
            assert plan_a.coverage_statistics["unresolved_compatibility_cases_count"] >= 1

            # Scenario B: Session has Naabu ports 21 and 8080 (NOT 443 and NOT 25!)
            sdir_ports = os.path.join(tmp, "sess_ports")
            os.makedirs(sdir_ports, exist_ok=True)
            with open(os.path.join(sdir_ports, "status.json"), "w", encoding="utf-8") as fh:
                json.dump({"target_domain": "svc.example.com"}, fh)
            with open(os.path.join(sdir_ports, "ports.txt"), "w", encoding="utf-8") as fh:
                fh.write("svc.example.com:21\nsvc.example.com:8080\n")
            with open(os.path.join(sdir_ports, "active_urls.json"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"url": "http://svc.example.com:8080", "scheme": "http", "host": "svc.example.com", "port": 8080}) + "\n")

            plan_b = planner.build_execution_plan(
                session_dir=sdir_ports,
                repository_version_id=ver_id,
                authorized_scopes=["svc.example.com"],
                verify_server_headless=False,
            )
            planned_b = {t.template_id for t in plan_b.planned_templates}
            blocked_b = {b.template_id: b for b in plan_b.blocked_templates}

            assert "net-banner-check" in planned_b  # requires port 21 -> present!
            net21_g = next(g for g in plan_b.planned_execution_groups if "net-banner-check" in g.template_ids)
            assert [ti["endpoint"] for ti in net21_g.target_inputs] == ["svc.example.com:21"]

            assert "dynamic-port-tcp-lab" in planned_b  # {{Port}} -> gets both 21 & 8080
            dyn_g = next(g for g in plan_b.planned_execution_groups if "dynamic-port-tcp-lab" in g.template_ids)
            assert {ti["endpoint"] for ti in dyn_g.target_inputs} == {"svc.example.com:21", "svc.example.com:8080"}

            # Port-25 http+network AND Port-443 http+js MUST be blocked when only 21 & 8080 exist!
            assert "multi-proto-http-net" in blocked_b
            assert any("required_ports=25" in r for r in blocked_b["multi-proto-http-net"].blocking_reasons)
            assert "js-net-443-lab" in blocked_b
            assert any("required_ports=443" in r for r in blocked_b["js-net-443-lab"].blocking_reasons)
            assert blocked_b["c2-jarm-unresolved-lab"].primary_blocking_category == "unresolved_compatibility"
            assert plan_b.coverage_statistics["unresolved_compatibility_cases_count"] == 1
        finally:
            db.close()
            eng.dispose()


def test_10_scope_semantic_validation_distinguishes_non_dest_tokens_from_real_egress():
    from core.auth_vars_readiness import analyze_template_auth_and_vars, evaluate_template_auth_and_vars, AuthVarsContext

    # 1. Generic semantic checks (arbitrary template IDs — proves ZERO hardcoded template ID exemptions)
    ctx = AuthVarsContext.for_sequential_scan(target="https://example.com", authorized_scopes=["example.com"])

    # Empty URI `GET  HTTP/1.1` + `Host: {{Hostname}}` -> Target-only (no `'http'` false host!)
    req_empty_uri = analyze_template_auth_and_vars(
        doc={
            "id": "custom-cors-probe-abc",
            "info": {"name": "Custom", "severity": "info"},
            "http": [{"raw": ["GET  HTTP/1.1\nHost: {{Hostname}}\nOrigin: https://evil.test\n"]}],
        },
        template_id="custom-cors-probe-abc",
        relative_path="http/vulnerabilities/generic/custom-cors-probe-abc.yaml",
    )
    ok_e, r_e, _ = evaluate_template_auth_and_vars(req_empty_uri, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
    assert ok_e is True
    assert r_e == []

    # HTTP header `Host: localhost` WITHOUT `@Host:` on `self-contained: false` -> Target-only!
    req_hdr_localhost = analyze_template_auth_and_vars(
        doc={
            "id": "custom-vhost-header-probe",
            "info": {"name": "Custom VHost", "severity": "critical"},
            "http": [{"raw": ["POST /mgmt/tm/util/bash HTTP/1.1\nHost: localhost\nContent-Length: 0\n\n"]}],
        },
        template_id="custom-vhost-header-probe",
        relative_path="http/cves/custom-vhost-header-probe.yaml",
    )
    ok_h, r_h, _ = evaluate_template_auth_and_vars(req_hdr_localhost, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
    assert ok_h is True

    # `@Host: localhost` MUST STILL BE BLOCKED (dialing scanner loopback!)
    req_at_host_localhost = analyze_template_auth_and_vars(
        doc={
            "id": "custom-at-host-localhost",
            "info": {"name": "Custom AtHost", "severity": "low"},
            "http": [{"raw": ["@Host: localhost\nGET /nginx_status HTTP/1.1\nHost: localhost\n"]}],
        },
        template_id="custom-at-host-localhost",
        relative_path="http/misconfiguration/custom-at-host-localhost.yaml",
    )
    ok_ah, r_ah, _ = evaluate_template_auth_and_vars(req_at_host_localhost, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
    assert ok_ah is False
    assert r_ah == ["target_out_of_scope_hardcoded_host:['localhost']"]

    # Relative path missing leading `/` + Intruder `§endpoint§` payload marker -> NO false external host!
    req_rel = analyze_template_auth_and_vars(
        doc={
            "id": "custom-rel-uri",
            "info": {"name": "Custom Rel", "severity": "high"},
            "http": [{
                "raw": ["GET wp-login.php?action=logout&_wpnonce={{nonce}} HTTP/1.1\nHost: {{Hostname}}\n"],
                "payloads": {"ep": ["/invoker/JMXInvokerServlet"]},
            }],
        },
        template_id="custom-rel-uri",
        relative_path="http/cves/custom-rel-uri.yaml",
    )
    assert req_rel.hardcoded_destination_hosts == []

    # 2. Verify live v10.5.1 templates on disk behave identically to audit expectations
    if os.path.isdir(LIVE_SNAP_DIR):
        av_svc = AuthVarsReadinessService(snapshot_dir=LIVE_SNAP_DIR)
        for tid, rel in (
            ("cors-misconfig", "http/vulnerabilities/generic/cors-misconfig.yaml"),
            ("CVE-2025-12480", "http/cves/2025/CVE-2025-12480.yaml"),
        ):
            r = av_svc.inspect_template(tid, rel)
            ok, rs, _ = evaluate_template_auth_and_vars(r, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
            assert ok is True and rs == [], f"{tid} unexpected block: {rs}"

        # CVE-2022-1388 is scope-compatible (target socket), yet MUST be blocked for active command execution!
        r_1388 = av_svc.inspect_template("CVE-2022-1388", "http/cves/2022/CVE-2022-1388.yaml")
        ok_1388, rs_1388, _ = evaluate_template_auth_and_vars(r_1388, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
        assert ok_1388 is False
        assert not any(x.startswith("target_out_of_scope_hardcoded_host:") for x in rs_1388)
        assert "operational_policy_active_command_execution" in rs_1388

        # External supporting & unresolved loopback & OSINT/Token-spray MUST stay blocked!
        for tid, rel, expected_host in (
            ("nginx-status-403-bypass", "http/misconfiguration/nginx/nginx-status-403-bypass.yaml", "localhost"),
            ("azure-domain-tenant", "http/exposures/configs/azure-domain-tenant.yaml", "login.microsoftonline.com"),
            ("intercom-identity-misconfiguration", "http/misconfiguration/intercom-identity-misconfiguration.yaml", "api-iam.intercom.io"),
            ("CVE-2023-34362", "http/cves/2023/CVE-2023-34362.yaml", "checkip.amazonaws.com"),
            ("symantec-phishing-panel", "http/exposed-panels/symantec/symantec-phishing-panel.yaml", "*.securitytraining.io"),
        ):
            r = av_svc.inspect_template(tid, rel)
            ok, rs, _ = evaluate_template_auth_and_vars(r, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
            assert ok is False
            assert any(expected_host in item for item in rs if item.startswith("target_out_of_scope_hardcoded_host:")), (tid, rs)

        # False-scope + Auth/Vars/Intrusive/OAST templates lose out_of_scope yet STAY BLOCKED by true gates!
        for tid, rel, expected_reason_prefix in (
            ("CVE-2023-41954", "http/cves/2023/CVE-2023-41954.yaml", "unresolved_variables:"),
            ("CVE-2024-4439", "http/cves/2024/CVE-2024-4439.yaml", "auth_credentials_missing"),
            ("CVE-2025-5961", "http/cves/2025/CVE-2025-5961.yaml", "operational_policy_restricted_tag:intrusive"),
            ("watu-xss", "http/vulnerabilities/wordpress/watu-xss.yaml", "auth_credentials_missing"),
            ("CVE-2019-1943", "http/cves/2019/CVE-2019-1943.yaml", None),
            ("CVE-2021-40822", "http/cves/2021/CVE-2021-40822.yaml", None),
            ("CVE-2026-25545", "http/cves/2026/CVE-2026-25545.yaml", None),
            ("tls-sni-proxy", "http/misconfiguration/tls-sni-proxy.yaml", None),
            ("CVE-2015-7501", "http/cves/2015/CVE-2015-7501.yaml", "operational_policy_restricted_tag:intrusive"),
        ):
            r = av_svc.inspect_template(tid, rel)
            ok, rs, _ = evaluate_template_auth_and_vars(r, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
            assert not any(x.startswith("target_out_of_scope_hardcoded_host:") for x in rs), (tid, rs)
            if expected_reason_prefix is not None:
                assert ok is False and any(x.startswith(expected_reason_prefix) for x in rs), (tid, rs)


def test_11_operational_safety_semantic_validation_blocks_active_exploits_preserves_passive_checks():
    from core.auth_vars_readiness import analyze_template_auth_and_vars, evaluate_template_auth_and_vars, AuthVarsContext

    ctx = AuthVarsContext.for_sequential_scan(target="https://example.com", authorized_scopes=["example.com"])

    # 1. Generic non-intrusive-tagged templates with active exploit behavior MUST be blocked by general semantic rules
    unsafe_cases = [
        (
            "custom-bash-rce-poc",
            "http/cves/custom-bash-rce-poc.yaml",
            ["cve", "rce"],
            {
                "id": "custom-bash-rce-poc",
                "info": {"name": "Custom Bash RCE", "severity": "critical", "tags": "cve,rce"},
                "variables": {"cmd": "echo SAFE_CHECK | rev"},
                "http": [{"raw": ["POST /mgmt/tm/util/bash HTTP/1.1\nHost: localhost\n\n{\"command\":\"run\",\"utilCmdArgs\":\"-c '{{cmd}}'\"}\n"]}],
            },
            "operational_policy_active_command_execution",
        ),
        (
            "custom-raw-patch-bypass",
            "http/cves/custom-raw-patch-bypass.yaml",
            ["cve", "bypass"],
            {
                "id": "custom-raw-patch-bypass",
                "info": {"name": "Custom Raw PATCH", "severity": "critical", "tags": "cve,bypass"},
                "http": [{"raw": ["PATCH /api/users/1 HTTP/1.1\nHost: {{Hostname}}\n\n{\"Password\":\"x\"}\n"]}],
            },
            "operational_policy_mutating_http_method:PATCH",
        ),
        (
            "custom-sql-insert-poc",
            "http/vulnerabilities/custom-sql-insert-poc.yaml",
            ["sqli"],
            {
                "id": "custom-sql-insert-poc",
                "info": {"name": "Custom SQL Insert", "severity": "high", "tags": "sqli"},
                "http": [{"raw": ["POST /api/search HTTP/1.1\nHost: {{Hostname}}\n\nq='); INSERT INTO users VALUES ('x'); --\n"]}],
            },
            "operational_policy_mutating_sql_payload",
        ),
        (
            "custom-webshell-upload-poc",
            "http/cves/custom-webshell-upload-poc.yaml",
            ["file-upload"],
            {
                "id": "custom-webshell-upload-poc",
                "info": {"name": "Custom Webshell Upload", "severity": "critical", "tags": "file-upload"},
                "http": [{"raw": ["POST /upload HTTP/1.1\nHost: {{Hostname}}\n\nContent-Disposition: form-data; name=\"file\"; filename=\"probe.php\"\n\n<?php echo md5('x'); ?>\n"]}],
            },
            "operational_policy_file_or_state_mutation",
        ),
        (
            "custom-unresolved-rce-post",
            "http/cves/custom-unresolved-rce-post.yaml",
            ["cve", "rce"],
            {
                "id": "custom-unresolved-rce-post",
                "info": {"name": "Custom Unresolved RCE POST", "severity": "critical", "tags": "cve,rce"},
                "http": [{"raw": ["POST /invoke HTTP/1.1\nHost: {{Hostname}}\n\naction={{cmd}}&param=val\n"]}],
            },
            "operational_policy_unresolved_active_safety",
        ),
    ]
    for tid, rel, tgs, doc, exp_prefix in unsafe_cases:
        req = analyze_template_auth_and_vars(doc=doc, template_id=tid, relative_path=rel, protocols=["http"], tags=tgs)
        ok, reasons, _ = evaluate_template_auth_and_vars(req, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"])
        assert ok is False, (tid, reasons)
        assert any(r.startswith(exp_prefix) for r in reasons), (tid, reasons)

    # 2. Safe Critical / RCE-tagged passive GET indicator detection MUST REMAIN ALLOWED!
    passive_critical_rce = analyze_template_auth_and_vars(
        doc={
            "id": "custom-rce-version-banner",
            "info": {
                "name": "Passive Version Check for Critical RCE",
                "severity": "critical",
                "tags": "cve,rce,exposure",
                "description": "Mentions system('id') in prose only, never executes commands.",
            },
            "http": [{
                "method": "GET",
                "path": ["{{BaseURL}}/api/version"],
                "matchers": [{"type": "word", "words": ["1.2.3-vulnerable"]}],
            }],
        },
        template_id="custom-rce-version-banner",
        relative_path="http/cves/custom-rce-version-banner.yaml",
        protocols=["http"],
        tags=["cve", "rce", "exposure"],
    )
    ok_p, rs_p, _ = evaluate_template_auth_and_vars(
        passive_critical_rce, auth_vars_context=ctx, target="https://example.com", authorized_scopes=["example.com"]
    )
    assert ok_p is True and rs_p == []

    # 3. Verify planner categorizes active exploitation as safety_policy_restricted while preserving passive RCE indicator
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active")
        hl_svc = HeadlessReadinessService(executor=_StubHeadlessExecutor(True))
        sdir = _create_lab_session_dir(
            tmp,
            target_domain="example.com",
            ports=["example.com:443"],
            httpx_records=[{
                "url": "https://example.com",
                "scheme": "https",
                "host": "example.com",
                "port": 443,
                "status_code": 200,
                "scope_tag": "in_scope_full",
            }],
        )
        try:
            active_yaml = """id: synthetic-active-rce
info:
  name: Synthetic Active Command Exec
  severity: critical
  tags: cve,rce
variables:
  cmd: "echo test | rev"
http:
  - raw:
      - |
        POST /api/bash HTTP/1.1
        Host: localhost
        Content-Type: application/json

        {"utilCmdArgs": "-c '{{cmd}}'"}
"""
            rel_a = "http/cves/synthetic-active-rce.yaml"
            with open(os.path.join(snap, rel_a), "wb") as fh:
                fh.write(active_yaml.encode("utf-8"))
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="synthetic-active-rce",
                    name="synthetic-active-rce",
                    description="",
                    severity="critical",
                    tags=["cve", "rce"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=rel_a,
                    content_hash=_sha256_bytes(active_yaml.encode("utf-8")),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
                )
            )
            passive_yaml = """id: synthetic-passive-rce-check
info:
  name: Passive RCE Version Indicator
  severity: critical
  tags: cve,rce
http:
  - method: GET
    path:
      - "{{BaseURL}}/version.json"
"""
            rel_p = "http/cves/synthetic-passive-rce-check.yaml"
            with open(os.path.join(snap, rel_p), "wb") as fh:
                fh.write(passive_yaml.encode("utf-8"))
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="synthetic-passive-rce-check",
                    name="synthetic-passive-rce-check",
                    description="",
                    severity="critical",
                    tags=["cve", "rce"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=rel_p,
                    content_hash=_sha256_bytes(passive_yaml.encode("utf-8")),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
                )
            )
            db.commit()

            planner = SequentialExecutionPlanner(
                db=db,
                headless_readiness_service=hl_svc,
                auth_vars_readiness_service=AuthVarsReadinessService(snapshot_dir=snap),
            )
            plan = planner.build_execution_plan(session_dir=sdir, repository_version_id=ver_id, verify_server_headless=False)
            planned_ids = {t.template_id for t in plan.planned_templates}
            blocked_by_id = {b.template_id: b for b in plan.blocked_templates}
            assert "synthetic-active-rce" not in planned_ids
            assert blocked_by_id["synthetic-active-rce"].primary_blocking_category == "safety_policy_restricted"
            assert "operational_policy_active_command_execution" in blocked_by_id["synthetic-active-rce"].blocking_reasons
            assert "synthetic-passive-rce-check" in planned_ids
        finally:
            db.close()
            eng.dispose()



