"""
Task 5 Execution Engine, Snapshot Integrity, 7-State Lifecycle & Findings Persistence Tests.
Runs against isolated PostgreSQL (`yemenscan_test_db`) without touching `yemenscan_db` or sequential scans.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import uuid
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core.nuclei_standalone import (
    build_catalog_nuclei_args,
    run_catalog_nuclei_scan,
    verify_and_stage_template_bundle,
)
from core.security import get_password_hash
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    create_session,
)
from core.session import get_session_dir, get_status
from core.tasks import celery_run_standalone_tool
from database import Base, SessionLocal, engine
from main import app
from models.scan import ScanSessions, Targets
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion
from models.user import User, UserRole
from models import VulnerabilityCatalog, VulnerabilityFindings


def _sha256_bytes(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _headers_for(user: User) -> Dict[str, str]:
    rec = create_session(
        user_id=int(user.id),
        username=user.username,
        role=user.role,
        auth_version=int(getattr(user, "auth_version", 1) or 1),
    )
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={rec['session_id']}; {CSRF_COOKIE_NAME}={rec['csrf_token']}",
        CSRF_HEADER_NAME: rec["csrf_token"],
    }


@pytest.fixture(scope="module")
def exec_env(tmp_path_factory):
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, f"Safety abort: tests must run against PostgreSQL yemenscan_test_db, got {db_url!r}"

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    run_tag = uuid.uuid4().hex[:8]
    snap_dir = str(tmp_path_factory.mktemp(f"nuc_snap_{run_tag}"))

    created_users: List[int] = []
    created_versions: List[str] = []
    parked_actives: List[str] = []
    created_scans: List[str] = []
    created_catalog_ids: List[int] = []

    yaml_tpl_1 = (
        "id: exec-test-cve-1\n"
        "info:\n"
        "  name: Exec Test Critical CVE\n"
        "  author: yemenscan\n"
        "  severity: critical\n"
        "  description: Real YAML test template\n"
        "  reference:\n"
        "    - https://nvd.nist.gov/vuln/detail/CVE-2024-8888\n"
        "  classification:\n"
        "    cve-id: CVE-2024-8888\n"
        "    cwe-id: CWE-94\n"
        "    cvss-score: 9.8\n"
        "    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n"
        "  remediation: Patch immediately.\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/vuln'\n"
    )
    yaml_tpl_2 = (
        "id: exec-test-info-2\n"
        "info:\n"
        "  name: Exec Test Info Tech Detect\n"
        "  author: yemenscan\n"
        "  severity: info\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/'\n"
    )

    try:
        # Park existing active versions in test_db safely
        for v in db.query(TemplateRepositoryVersion).filter(TemplateRepositoryVersion.status == "active").all():
            parked_actives.append(v.id)
            v.status = "retained"
        db.commit()

        # Write snapshot YAML files on disk
        rel1 = "http/cves/exec-test-cve-1.yaml"
        rel2 = "http/technologies/exec-test-info-2.yaml"
        for rel, body in ((rel1, yaml_tpl_1), (rel2, yaml_tpl_2)):
            fp = os.path.join(snap_dir, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(body)
        with open(os.path.join(snap_dir, ".nuclei-ignore"), "w", encoding="utf-8") as ih:
            ih.write("dos/\n")

        user_op = User(
            username=f"nuc_exec_op_{run_tag}",
            email=f"nuc_exec_{run_tag}@example.test",
            hashed_password=get_password_hash("TestPass!2026"),
            role=UserRole.user.value,
            is_active=True,
        )
        db.add(user_op)
        db.commit()
        db.refresh(user_op)
        created_users.append(user_op.id)

        active_vid = str(uuid.uuid4())
        staging_vid = str(uuid.uuid4())
        created_versions.extend([active_vid, staging_vid])

        db.add_all([
            TemplateRepositoryVersion(
                id=active_vid,
                upstream_version=f"v10.5.1-exec-active-{run_tag}",
                upstream_commit=_sha256_bytes(f"c-act-{run_tag}")[:40],
                repository_path=snap_dir,
                snapshot_hash=_sha256_bytes(f"s-act-{run_tag}"),
                policy_version="v1.2.0",
                status="active",
            ),
            TemplateRepositoryVersion(
                id=staging_vid,
                upstream_version=f"v10.5.1-exec-staging-{run_tag}",
                upstream_commit=_sha256_bytes(f"c-stg-{run_tag}")[:40],
                repository_path=snap_dir,
                snapshot_hash=_sha256_bytes(f"s-stg-{run_tag}"),
                policy_version="v1.2.0",
                status="staging",
            ),
        ])
        db.commit()

        db.add_all([
            NucleiTemplate(
                id=uuid.uuid4(),
                repository_version_id=active_vid,
                template_id="exec-test-cve-1",
                name="Exec Test Critical CVE",
                description="Real YAML test template",
                severity="critical",
                tags=["cve", "rce"],
                protocols=["http"],
                cve_ids=["CVE-2024-8888"],
                cwe_ids=["CWE-94"],
                relative_path=rel1,
                content_hash=_sha256_bytes(yaml_tpl_1),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={
                    "author": "yemenscan",
                    "cvss_score": 9.8,
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-8888"],
                },
                policy_details={
                    "policy_version": "v1.2.0",
                    "engine_validation": {"status": "validated", "reason": None},
                },
            ),
            NucleiTemplate(
                id=uuid.uuid4(),
                repository_version_id=active_vid,
                template_id="exec-test-info-2",
                name="Exec Test Info Tech Detect",
                description="Info template",
                severity="info",
                tags=["tech"],
                protocols=["http"],
                cve_ids=[],
                cwe_ids=[],
                relative_path=rel2,
                content_hash=_sha256_bytes(yaml_tpl_2),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={"author": "yemenscan"},
                policy_details={
                    "policy_version": "v1.2.0",
                    "engine_validation": {"status": "validated", "reason": None},
                },
            ),
            NucleiTemplate(
                id=uuid.uuid4(),
                repository_version_id=staging_vid,
                template_id="exec-test-cve-1",
                name="Exec Test Staging",
                description="Staging template",
                severity="critical",
                tags=["cve"],
                protocols=["http"],
                cve_ids=["CVE-2024-8888"],
                cwe_ids=["CWE-94"],
                relative_path=rel1,
                content_hash=_sha256_bytes(yaml_tpl_1),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={"author": "yemenscan"},
                policy_details={
                    "policy_version": "v1.2.0",
                    "engine_validation": {"status": "validated", "reason": None},
                },
            ),
        ])
        db.commit()

        yield {
            "client": TestClient(app),
            "db": db,
            "snap_dir": snap_dir,
            "rel1": rel1,
            "rel2": rel2,
            "hash1": _sha256_bytes(yaml_tpl_1),
            "hash2": _sha256_bytes(yaml_tpl_2),
            "yaml1": yaml_tpl_1,
            "active_vid": active_vid,
            "staging_vid": staging_vid,
            "user_op": user_op,
            "headers_op": _headers_for(user_op),
            "track_scan": created_scans.append,
            "track_catalog": created_catalog_ids.append,
        }
    finally:
        for sid in created_scans:
            try:
                sdir = get_session_dir(sid)
                if os.path.isdir(sdir):
                    shutil.rmtree(sdir, ignore_errors=True)
            except Exception:
                pass
        try:
            db.rollback()
            if created_scans:
                f_rows = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id.in_(created_scans)).all()
                c_ids = [f.catalog_id for f in f_rows if f.catalog_id]
                db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id.in_(created_scans)).delete(synchronize_session=False)
                db.query(ScanSessions).filter(ScanSessions.scan_id.in_(created_scans)).delete(synchronize_session=False)
                if c_ids:
                    db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.id.in_(c_ids)).delete(synchronize_session=False)
            if created_users:
                db.query(Targets).filter(Targets.owner_id.in_(created_users)).delete(synchronize_session=False)
            if created_versions:
                db.query(NucleiTemplate).filter(NucleiTemplate.repository_version_id.in_(created_versions)).delete(synchronize_session=False)
                db.query(TemplateRepositoryVersion).filter(TemplateRepositoryVersion.id.in_(created_versions)).delete(synchronize_session=False)
            if created_users:
                db.query(User).filter(User.id.in_(created_users)).delete(synchronize_session=False)
            if parked_actives:
                db.query(TemplateRepositoryVersion).filter(TemplateRepositoryVersion.id.in_(parked_actives)).update({"status": "active"}, synchronize_session=False)
            db.commit()
        finally:
            db.close()


def test_01_snapshot_staging_and_sha256_integrity(exec_env: Dict[str, Any], tmp_path):
    snap_dir = exec_env["snap_dir"]
    bundle_dir = str(tmp_path / "bundle_ok")

    specs = {
        "exec-test-cve-1": {"relative_path": exec_env["rel1"], "content_hash": exec_env["hash1"]},
        "exec-test-info-2": {"relative_path": exec_env["rel2"], "content_hash": exec_env["hash2"]},
    }
    verified = verify_and_stage_template_bundle(snap_dir, bundle_dir, specs)
    assert set(verified) == {"exec-test-cve-1", "exec-test-info-2"}
    assert os.path.isfile(os.path.join(bundle_dir, exec_env["rel1"]))
    assert os.path.isfile(os.path.join(bundle_dir, ".nuclei-ignore"))

    # Tampered hash must raise ValueError (fail-closed)
    bad_specs = {
        "exec-test-cve-1": {"relative_path": exec_env["rel1"], "content_hash": "0" * 64},
    }
    with pytest.raises(ValueError):
        verify_and_stage_template_bundle(snap_dir, str(tmp_path / "bundle_tampered"), bad_specs)

    # Path traversal must raise ValueError
    trav_specs = {
        "evil": {"relative_path": "../etc/passwd", "content_hash": exec_env["hash1"]},
    }
    with pytest.raises(ValueError):
        verify_and_stage_template_bundle(snap_dir, str(tmp_path / "bundle_trav"), trav_specs)


def test_02_catalog_args_and_fail_closed_staging_block(exec_env: Dict[str, Any], tmp_path):
    # CLI args honor selected protocols & preserve info/low without hardcoding -severity medium,high,critical
    args = build_catalog_nuclei_args(
        targets_path="/data/nuclei_targets.txt",
        bundle_dir="/data/nuclei_bundle",
        output_path="/data/nuclei_raw.jsonl",
        protocols=["http", "dns"],
        rate_limit=120,
        concurrency=20,
        interactsh_enabled=False,
    )
    assert "-t" in args and "/data/nuclei_bundle" in args
    assert "-pt" in args and "dns,http" in args
    assert "-stats" in args and "-sj" in args
    assert "-severity" not in args
    assert "-ni" in args

    # Staging manifest in worker MUST fail closed and NEVER run Docker
    fake_session = str(tmp_path / "sess_staging")
    os.makedirs(fake_session, exist_ok=True)
    with open(os.path.join(fake_session, "nuclei_frozen_selection.json"), "w", encoding="utf-8") as fh:
        json.dump({
            "scan_id": "standalone_nuclei_staging_test",
            "target": "https://example.com",
            "repository_version_id": exec_env["staging_vid"],
            "frozen_selected_ids": ["exec-test-cve-1"],
            "frozen_ready_ids": ["exec-test-cve-1"],
        }, fh)

    mock_docker = MagicMock()
    res = run_catalog_nuclei_scan(fake_session, "standalone_nuclei_staging_test", db=exec_env["db"], run_docker_tool_fn=mock_docker)
    assert res["status"] == "failed"
    assert res["template_lifecycle"]["executed"] == 0
    mock_docker.assert_not_called()


def test_03_anti_false_success_zero_templates_loaded(exec_env: Dict[str, Any]):
    client: TestClient = exec_env["client"]
    mock_task = MagicMock(id="celery_zero_tpl_01")
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True), patch(
        "core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task
    ):
        resp = client.post(
            "/api/tools/nuclei/scans",
            headers=exec_env["headers_op"],
            json={
                "version_id": exec_env["active_vid"],
                "target": "https://example.com",
                "template_ids": ["exec-test-cve-1", "exec-test-info-2"],
            },
        )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    exec_env["track_scan"](scan_id)

    # Mock Docker returning rc=0 BUT Nuclei stats saying templates=0 (anti-false-success!)
    def _zero_loaded_docker(**kwargs):
        return True, '{"templates": 0, "requests": 0, "matched": 0}\n'

    with patch("core.nuclei_standalone.run_docker_tool", side_effect=_zero_loaded_docker):
        celery_res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            {"profile": "independent_catalog", "targets": ["exec-test-cve-1", "exec-test-info-2"]},
        )

    assert celery_res["status"] == "failed"
    assert celery_res["template_lifecycle"]["dispatched"] == 2
    assert celery_res["template_lifecycle"]["executed"] == 0
    assert celery_res["template_lifecycle"]["failed"] == 2

    # /results must NOT return 200 success on failed zero-finding scan
    r_resp = client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=exec_env["headers_op"])
    assert r_resp.status_code == 500


def test_04_full_celery_execution_seven_states_and_db_persistence(exec_env: Dict[str, Any]):
    client: TestClient = exec_env["client"]
    mock_task = MagicMock(id="celery_exec_ok_01")
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True), patch(
        "core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task
    ):
        resp = client.post(
            "/api/tools/nuclei/scans",
            headers=exec_env["headers_op"],
            json={
                "version_id": exec_env["active_vid"],
                "target": "https://example.com",
                "template_ids": ["exec-test-cve-1", "exec-test-info-2"],
                "rate_limit": 80,
                "concurrency": 10,
            },
        )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    exec_env["track_scan"](scan_id)

    # Confirm web staged verified YAML bundle inside session_dir
    assert os.path.isfile(os.path.join(get_session_dir(scan_id), "nuclei_bundle", exec_env["rel1"]))

    def _mock_nuclei_success(**kwargs):
        vol_dir = kwargs["volume_dir"]
        args = kwargs["args"]
        # Verify real staged bundle passed via -t /data/nuclei_bundle
        assert "/data/nuclei_bundle" in args
        raw_out = os.path.join(vol_dir, "nuclei_raw.jsonl")
        finding_line = {
            "template-id": "exec-test-cve-1",
            "matched-at": "https://example.com/vuln",
            "matcher-name": "rce-body",
            "curl-command": "curl -s https://example.com/vuln",
            "info": {
                "name": "Exec Test Critical CVE",
                "severity": "critical",
                "description": "Verified finding description",
                "remediation": "Patch immediately.",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2024-8888"],
                "tags": ["cve", "rce"],
                "classification": {
                    "cve-id": ["CVE-2024-8888"],
                    "cwe-id": ["CWE-94"],
                    "cvss-score": 9.8,
                    "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                },
            },
        }
        with open(raw_out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(finding_line) + "\n")
        return True, '{"templates": 2, "requests": 4, "matched": 1, "errors": 0}\n'

    with patch("core.nuclei_standalone.run_docker_tool", side_effect=_mock_nuclei_success):
        celery_res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            {"profile": "independent_catalog", "targets": ["exec-test-cve-1", "exec-test-info-2"]},
        )

    assert celery_res["status"] == "success"
    lc = celery_res["template_lifecycle"]
    assert lc == {
        "selected": 2,
        "compatible": 2,
        "ready": 2,
        "dispatched": 2,
        "executed": 2,
        "failed": 0,
        "with_findings": 1,
    }
    assert os.path.isfile(os.path.join(get_session_dir(scan_id), "nuclei_raw.jsonl"))

    # Status endpoint reports 7 states cleanly
    st_resp = client.get(f"/api/tools/nuclei/scans/{scan_id}/status", headers=exec_env["headers_op"])
    assert st_resp.status_code == 200
    st_data = st_resp.json()
    assert st_data["status"] == "completed"
    assert st_data["template_lifecycle"]["executed"] == 2
    assert st_data["template_lifecycle"]["with_findings"] == 1

    # Results endpoint returns enriched finding fields
    res_resp = client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=exec_env["headers_op"])
    assert res_resp.status_code == 200
    r_data = res_resp.json()
    assert r_data["repository_version_id"] == exec_env["active_vid"]
    assert len(r_data["findings"]) == 1
    f0 = r_data["findings"][0]
    assert f0["template_id"] == "exec-test-cve-1"
    assert f0["cve_ids"] == ["CVE-2024-8888"]
    assert f0["cwe_ids"] == ["CWE-94"]
    assert f0["scanner_cvss_score"] == 9.8
    assert f0["category"] == "CVEs"
    assert f0["template_path"] == exec_env["rel1"]
    assert f0["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-8888"]
    assert f0["remediation"] == "Patch immediately."
    assert f0["evidence"]
    assert f0["detection_status"] == "confirmed"
    assert r_data["diagnosis_status"] == "findings_found"
    assert r_data["severity_counts"]["critical"] == 1
    assert r_data["execution_duration_seconds"] >= 0

    # Findings persisted in PostgreSQL & linked to ScanSessions + VulnerabilityCatalog
    db_sess = exec_env["db"].query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    assert db_sess is not None
    assert db_sess.owner_id == exec_env["user_op"].id
    assert db_sess.status == "completed"
    assert isinstance(db_sess.stats_summary, dict)
    assert db_sess.stats_summary.get("repository_version_id") == exec_env["active_vid"]
    assert db_sess.stats_summary.get("diagnosis_status") == "findings_found"
    db_findings = exec_env["db"].query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == scan_id).all()
    assert len(db_findings) == 1
    assert db_findings[0].catalog_entry is not None
    assert db_findings[0].catalog_entry.cve_id == "CVE-2024-8888"
    assert db_findings[0].raw_output.get("repository_version_id") == exec_env["active_vid"]


def test_05_partial_execution_returns_available_findings(exec_env: Dict[str, Any]):
    client: TestClient = exec_env["client"]
    mock_task = MagicMock(id="celery_exec_partial_01")
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True), patch(
        "core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task
    ):
        resp = client.post(
            "/api/tools/nuclei/scans",
            headers=exec_env["headers_op"],
            json={
                "version_id": exec_env["active_vid"],
                "target": "https://example.com",
                "template_ids": ["exec-test-cve-1", "exec-test-info-2"],
            },
        )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    exec_env["track_scan"](scan_id)

    def _mock_partial_docker(**kwargs):
        raw_out = os.path.join(kwargs["volume_dir"], "nuclei_raw.jsonl")
        partial_finding = {
            "template-id": "exec-test-info-2",
            "matched-at": "https://example.com/",
            "matcher-name": "tech-tag",
            "info": {"name": "Exec Test Info Tech Detect", "severity": "info"},
        }
        with open(raw_out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(partial_finding) + "\n")
        return False, "Process exited with code 137 (partial abort)"

    with patch("core.nuclei_standalone.run_docker_tool", side_effect=_mock_partial_docker):
        celery_res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            {"profile": "independent_catalog", "targets": ["exec-test-cve-1", "exec-test-info-2"]},
        )

    assert celery_res["status"] == "partial"
    assert celery_res["template_lifecycle"]["executed"] == 1
    assert celery_res["template_lifecycle"]["failed"] == 1
    assert celery_res["template_lifecycle"]["with_findings"] == 1

    res_resp = client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=exec_env["headers_op"])
    assert res_resp.status_code == 200
    r_data = res_resp.json()
    assert r_data["status"] == "partial"
    assert len(r_data["findings"]) == 1
    assert r_data["findings"][0]["template_id"] == "exec-test-info-2"
    assert r_data["error_message"]


def test_06_cancellation_mid_run_preserves_partial_findings(exec_env: Dict[str, Any]):
    from core.runner import ScanCancelledException

    client: TestClient = exec_env["client"]
    mock_task = MagicMock(id="celery_exec_cancel_01")
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True), patch(
        "core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task
    ):
        resp = client.post(
            "/api/tools/nuclei/scans",
            headers=exec_env["headers_op"],
            json={
                "version_id": exec_env["active_vid"],
                "target": "https://example.com",
                "template_ids": ["exec-test-cve-1", "exec-test-info-2"],
            },
        )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    exec_env["track_scan"](scan_id)

    def _mock_cancelled_docker(**kwargs):
        raw_out = os.path.join(kwargs["volume_dir"], "nuclei_raw.jsonl")
        partial_finding = {
            "template-id": "exec-test-info-2",
            "matched-at": "https://example.com/",
            "matcher-name": "stopped-before-finish",
            "info": {"name": "Exec Test Info Tech Detect", "severity": "info"},
        }
        with open(raw_out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(partial_finding) + "\n")
        raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

    with patch("core.nuclei_standalone.run_docker_tool", side_effect=_mock_cancelled_docker):
        celery_res = celery_run_standalone_tool(
            scan_id,
            "nuclei",
            "https://example.com",
            {"profile": "independent_catalog", "targets": ["exec-test-cve-1", "exec-test-info-2"]},
        )

    assert celery_res["status"] == "stopped"
    assert celery_res["template_lifecycle"]["with_findings"] == 1

    res_resp = client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=exec_env["headers_op"])
    assert res_resp.status_code == 200
    r_data = res_resp.json()
    assert r_data["status"] == "stopped"
    assert len(r_data["findings"]) == 1


def test_07_real_docker_bundle_validation_smoke(exec_env: Dict[str, Any]):
    import subprocess
    from core.nuclei_shared import NUCLEI_DOCKER_IMAGE
    from core.runner import get_docker_cmd, get_docker_volume_path, is_docker_available
    from core.session import SCANS_DIR

    if not is_docker_available():
        pytest.skip("Docker daemon not available")

    tmp_root = os.path.join(SCANS_DIR, f".tmp_smoke_{uuid.uuid4().hex[:6]}")
    bundle_dir = os.path.join(tmp_root, "nuclei_bundle")
    try:
        specs = {
            "exec-test-cve-1": {"relative_path": exec_env["rel1"], "content_hash": exec_env["hash1"]},
            "exec-test-info-2": {"relative_path": exec_env["rel2"], "content_hash": exec_env["hash2"]},
        }
        verify_and_stage_template_bundle(exec_env["snap_dir"], bundle_dir, specs)
        vol_host = get_docker_volume_path(bundle_dir)
        cmd = [
            get_docker_cmd(),
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{vol_host}:/data/nuclei_bundle:ro",
            NUCLEI_DOCKER_IMAGE,
            "-no-stdin",
            "-duc",
            "-nc",
            "-validate",
            "-t",
            "/data/nuclei_bundle",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, f"Nuclei Docker validate failed: {proc.stderr}\n{proc.stdout}"
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

