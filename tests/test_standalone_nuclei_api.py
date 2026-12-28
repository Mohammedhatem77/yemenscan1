"""
Comprehensive Backend API & Service Integration Tests for Task 3:
Independent Nuclei Template Catalog, Filtering, Server-Side Selection,
Paginated Preview, 5-Dimension Readiness Evaluation, Staging Prohibition,
Input Sanitization, and Per-User Ownership Isolation.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import uuid
from contextlib import contextmanager
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core.security import get_password_hash
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    create_session,
    revoke_all_user_sessions,
)
from core.session import get_session_dir
from core.standalone_nuclei_service import _selection_file_path
from database import Base, SessionLocal, engine
from main import app
from models.scan import ScanSessions, Targets
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion
from models.user import User, UserRole


def _sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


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


def _make_template_row(
    version_id: str,
    template_id: str,
    rel_path: str,
    severity: str = "medium",
    protocols: List[str] | None = None,
    tags: List[str] | None = None,
    cve_ids: List[str] | None = None,
    independent_eligible: bool = True,
    sequential_eligible: bool = True,
    security_status: str = "eligible",
    requires_headless: bool = False,
    requires_interactsh: bool = False,
    requires_authentication: bool = False,
    requires_variables: List[str] | None = None,
    engine_status: str = "validated",
) -> NucleiTemplate:
    return NucleiTemplate(
        id=uuid.uuid4(),
        repository_version_id=version_id,
        template_id=template_id,
        name=f"Template {template_id}",
        description=f"Detailed security check for {template_id}",
        severity=severity,
        tags=tags or ["misc"],
        protocols=protocols or ["http"],
        cve_ids=cve_ids or [],
        cwe_ids=["CWE-79"] if cve_ids else [],
        relative_path=rel_path,
        content_hash=_sha256(f"{version_id}:{rel_path}:{template_id}"),
        security_status=security_status,
        sequential_eligible=sequential_eligible,
        independent_eligible=independent_eligible,
        template_metadata={
            "author": "yemenscan-test",
            "cvss_score": 9.8 if severity == "critical" else 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "references": ["https://nvd.nist.gov/"],
            "remediation": "Upgrade affected component to patched release.",
        },
        policy_details={
            "policy_version": "v1.2.0",
            "eligibility_reasons": ["approved"] if independent_eligible else ["excluded_by_policy"],
            "headless_requirement": requires_headless,
            "oast_requirement": requires_interactsh,
            "authentication_requirements": requires_authentication,
            "required_variables": requires_variables or [],
            "execution_requirements": {
                "headless": requires_headless,
                "interactsh": requires_interactsh,
                "authentication": requires_authentication,
                "required_variables": requires_variables or [],
            },
            "engine_validation": {
                "status": engine_status,
                "reason": None if engine_status == "validated" else "mock_reason",
            },
            "indexed_at": "2026-11-28T00:00:00+00:00",
        },
    )


@pytest.fixture(scope="module")
def api_env():
    """
    Isolated real-PostgreSQL (yemenscan_test_db) fixture.
    Never modifies yemenscan_db; creates unique users, versions, and 67 templates
    spanning >55 tags so pagination/search beyond top 50 are tested thoroughly.
    """
    db_url = os.environ.get("DATABASE_URL", "")
    assert "yemenscan_test_db" in db_url, (
        f"Safety abort: tests must run against PostgreSQL yemenscan_test_db, got {db_url!r}"
    )

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    run_tag = uuid.uuid4().hex[:8]
    created_user_ids: List[int] = []
    created_version_ids: List[str] = []
    parked_active_version_ids: List[str] = []
    created_scan_ids: List[str] = []
    created_selection_ids: List[str] = []

    try:
        # Temporarily park any pre-existing active version in test_db so partial unique index holds
        existing_actives = (
            db.query(TemplateRepositoryVersion)
            .filter(TemplateRepositoryVersion.status == "active")
            .all()
        )
        for v in existing_actives:
            parked_active_version_ids.append(v.id)
            v.status = "retained"
        db.commit()

        # Create 4 isolated RBAC test users
        pw_hash = get_password_hash("TestPass!2026")
        analyst_a = User(
            username=f"nuc_analyst_a_{run_tag}",
            email=f"nuc_a_{run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
        )
        analyst_b = User(
            username=f"nuc_analyst_b_{run_tag}",
            email=f"nuc_b_{run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
        )
        viewer_c = User(
            username=f"nuc_viewer_{run_tag}",
            email=f"nuc_v_{run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.user.value,
            is_active=True,
        )
        admin_u = User(
            username=f"nuc_admin_{run_tag}",
            email=f"nuc_adm_{run_tag}@example.test",
            hashed_password=pw_hash,
            role=UserRole.admin.value,
            is_active=True,
        )
        db.add_all([analyst_a, analyst_b, viewer_c, admin_u])
        db.commit()
        for u in (analyst_a, analyst_b, viewer_c, admin_u):
            db.refresh(u)
            created_user_ids.append(u.id)

        # Create staging & active repository versions
        staging_vid = str(uuid.uuid4())
        active_vid = str(uuid.uuid4())
        created_version_ids.extend([staging_vid, active_vid])

        ver_staging = TemplateRepositoryVersion(
            id=staging_vid,
            upstream_version=f"v10.5.1-staging-{run_tag}",
            upstream_commit=_sha256(f"commit-staging-{run_tag}")[:40],
            repository_path=f"/app/storage/test_staging_{run_tag}",
            snapshot_hash=_sha256(f"snap-staging-{run_tag}"),
            policy_version="v1.2.0",
            status="staging",
        )
        ver_active = TemplateRepositoryVersion(
            id=active_vid,
            upstream_version=f"v10.5.1-active-{run_tag}",
            upstream_commit=_sha256(f"commit-active-{run_tag}")[:40],
            repository_path=f"/app/storage/test_active_{run_tag}",
            snapshot_hash=_sha256(f"snap-active-{run_tag}"),
            policy_version="v1.2.0",
            status="active",
        )
        db.add_all([ver_staging, ver_active])
        db.commit()

        # Populate staging with 2 templates
        db.add_all([
            _make_template_row(
                staging_vid,
                "tid-staging-http-1",
                "http/cves/staging-1.yaml",
                severity="high",
                protocols=["http"],
                tags=["cve", "staging-only"],
                cve_ids=["CVE-2024-9999"],
            ),
            _make_template_row(
                staging_vid,
                "tid-staging-ineligible",
                "dos/staging-dos.yaml",
                severity="high",
                protocols=["http"],
                tags=["dos"],
                independent_eligible=False,
                sequential_eligible=False,
                security_status="ineligible",
            ),
        ])

        # Populate active with 65 eligible templates + 2 ineligible templates (total 67 rows)
        rows: List[NucleiTemplate] = []
        rows.append(
            _make_template_row(
                active_vid,
                "tid-http-ready-1",
                "http/cves/2024/cve-2024-1001.yaml",
                severity="critical",
                protocols=["http"],
                tags=["cve", "rce", "ztag-00"],
                cve_ids=["CVE-2024-1001"],
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-http-ready-2",
                "http/vulnerabilities/app-xss.yaml",
                severity="high",
                protocols=["http"],
                tags=["xss", "ztag-01"],
                cve_ids=["CVE-2024-1002"],
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-dns-only",
                "dns/dns-spf-check.yaml",
                severity="medium",
                protocols=["dns"],
                tags=["dns", "exposure", "ztag-02"],
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-headless-req",
                "headless/dom-xss-headless.yaml",
                severity="high",
                protocols=["headless"],
                tags=["xss", "headless", "ztag-03"],
                requires_headless=True,
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-oast-req",
                "http/cves/2024/ssrf-oast.yaml",
                severity="critical",
                protocols=["http"],
                tags=["ssrf", "oast", "ztag-04"],
                requires_interactsh=True,
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-auth-req",
                "http/vulnerabilities/admin-panel.yaml",
                severity="medium",
                protocols=["http"],
                tags=["auth", "panel", "ztag-05"],
                requires_authentication=True,
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-vars-req",
                "http/vulnerabilities/token-check.yaml",
                severity="low",
                protocols=["http"],
                tags=["token", "ztag-06"],
                requires_variables=["api_key"],
            )
        )

        # 58 more HTTP templates generating unique ztag-07..ztag-64 (>50 tags total!)
        for idx in range(7, 65):
            sev = "info" if idx % 2 == 0 else "low"
            rows.append(
                _make_template_row(
                    active_vid,
                    f"tid-http-bulk-{idx:03d}",
                    f"http/misconfiguration/bulk-{idx:03d}.yaml",
                    severity=sev,
                    protocols=["http"],
                    tags=[f"ztag-{idx:02d}", "misconfig"],
                )
            )

        # 2 ineligible templates that MUST be hidden & rejected
        rows.append(
            _make_template_row(
                active_vid,
                "tid-ineligible-dos",
                "http/dos/slowloris.yaml",
                severity="high",
                protocols=["http"],
                tags=["dos"],
                independent_eligible=False,
                sequential_eligible=False,
                security_status="ineligible",
            )
        )
        rows.append(
            _make_template_row(
                active_vid,
                "tid-ineligible-seq-only",
                "http/helpers/seq-helper.yaml",
                severity="info",
                protocols=["http"],
                tags=["helper"],
                independent_eligible=False,
                sequential_eligible=True,
                security_status="eligible",
            )
        )

        db.add_all(rows)
        db.commit()

        client = TestClient(app)

        yield {
            "client": client,
            "db": db,
            "staging_vid": staging_vid,
            "active_vid": active_vid,
            "analyst_a": analyst_a,
            "analyst_b": analyst_b,
            "viewer_c": viewer_c,
            "admin_u": admin_u,
            "headers_a": _headers_for(analyst_a),
            "headers_b": _headers_for(analyst_b),
            "headers_viewer": _headers_for(viewer_c),
            "headers_admin": _headers_for(admin_u),
            "track_scan": created_scan_ids.append,
            "track_selection": created_selection_ids.append,
        }
    finally:
        for uid in created_user_ids:
            try:
                revoke_all_user_sessions(uid, reason="test_teardown")
            except Exception:
                pass
        # Clean up selections files
        for sid in created_selection_ids:
            try:
                p = _selection_file_path(sid)
                if os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass

        # Clean up disk scan session dirs
        for scan_id in created_scan_ids:
            try:
                sdir = get_session_dir(scan_id)
                if os.path.isdir(sdir):
                    shutil.rmtree(sdir, ignore_errors=True)
            except Exception:
                pass

        # Clean up DB rows in FK-safe order
        try:
            db.rollback()
            if created_scan_ids:
                db.query(ScanSessions).filter(ScanSessions.scan_id.in_(created_scan_ids)).delete(
                    synchronize_session=False
                )
            if created_user_ids:
                db.query(ScanSessions).filter(ScanSessions.owner_id.in_(created_user_ids)).delete(
                    synchronize_session=False
                )
                db.query(Targets).filter(Targets.owner_id.in_(created_user_ids)).delete(
                    synchronize_session=False
                )
            if created_version_ids:
                db.query(NucleiTemplate).filter(
                    NucleiTemplate.repository_version_id.in_(created_version_ids)
                ).delete(synchronize_session=False)
                db.query(TemplateRepositoryVersion).filter(
                    TemplateRepositoryVersion.id.in_(created_version_ids)
                ).delete(synchronize_session=False)
            if created_user_ids:
                db.query(User).filter(User.id.in_(created_user_ids)).delete(synchronize_session=False)
            if parked_active_version_ids:
                db.query(TemplateRepositoryVersion).filter(
                    TemplateRepositoryVersion.id.in_(parked_active_version_ids)
                ).update({"status": "active"}, synchronize_session=False)
            db.commit()
        finally:
            db.close()


def test_01_auth_and_rbac_enforcement(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    active_vid: str = api_env["active_vid"]

    # 1. Unauthenticated requests MUST return 401
    assert client.get("/api/tools/nuclei/versions").status_code == 401
    assert client.post("/api/tools/nuclei/templates/query", json={"version_id": active_vid}).status_code == 401
    assert client.post(
        "/api/tools/nuclei/selections/manage",
        json={"version_id": active_vid, "add_ids": ["tid-http-ready-1"]},
    ).status_code == 401
    assert client.post(
        "/api/tools/nuclei/scans",
        json={"version_id": active_vid, "target": "https://example.com", "template_ids": ["tid-http-ready-1"]},
    ).status_code == 401

    # 2. Standard user CAN read catalog versions; unrecognized role CANNOT manage selections or start scans (403)
    assert client.get("/api/tools/nuclei/versions", headers=api_env["headers_viewer"]).status_code == 200
    from core.dependencies import get_current_user
    prev_override = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: User(
        id=999991, username="invalid_role_probe", role="invalid_role", is_active=True
    )
    try:
        assert client.post(
            "/api/tools/nuclei/selections/manage",
            json={"version_id": active_vid, "add_ids": ["tid-http-ready-1"]},
        ).status_code == 403
        assert client.post(
            "/api/tools/nuclei/scans",
            json={"version_id": active_vid, "target": "https://example.com", "template_ids": ["tid-http-ready-1"]},
        ).status_code == 403
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_current_user] = prev_override
        else:
            app.dependency_overrides.pop(get_current_user, None)


def test_02_versions_filters_and_paginated_tags(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers = api_env["headers_a"]
    active_vid = api_env["active_vid"]
    staging_vid = api_env["staging_vid"]

    # 1. Dynamic versions discovery
    resp = client.get("/api/tools/nuclei/versions", headers=headers)
    assert resp.status_code == 200
    v_data = resp.json()
    assert v_data["active_version_id"] == active_vid
    assert v_data["default_version_id"] == active_vid
    versions_by_id = {v["version_id"]: v for v in v_data["versions"]}
    assert versions_by_id[staging_vid]["status"] == "staging"
    assert versions_by_id[staging_vid]["is_usable_for_scan"] is False
    assert versions_by_id[active_vid]["status"] == "active"
    assert versions_by_id[active_vid]["is_usable_for_scan"] is True

    # 2. Available filters (excludes ineligible templates!)
    f_resp = client.get(f"/api/tools/nuclei/filters?version_id={active_vid}", headers=headers)
    assert f_resp.status_code == 200
    f_data = f_resp.json()
    assert f_data["total_eligible_independent"] == 65
    assert f_data["has_cve_templates"] is True
    assert len(f_data["top_tags"]) <= 50
    assert f_data["total_tags_count"] >= 60

    # 3. Full-catalog paginated tag search finds tags beyond top 50
    t_resp = client.get(
        f"/api/tools/nuclei/tags?version_id={active_vid}&search=ztag-57&page=1&page_size=20",
        headers=headers,
    )
    assert t_resp.status_code == 200
    t_data = t_resp.json()
    assert t_data["total_tags"] == 1
    assert t_data["tags"][0]["tag"] == "ztag-57"

    # Paginating full tag list across pages works
    t_p1 = client.get(f"/api/tools/nuclei/tags?version_id={active_vid}&page=1&page_size=30", headers=headers)
    t_p2 = client.get(f"/api/tools/nuclei/tags?version_id={active_vid}&page=2&page_size=30", headers=headers)
    assert t_p1.status_code == 200 and t_p2.status_code == 200
    tags_p1 = {item["tag"] for item in t_p1.json()["tags"]}
    tags_p2 = {item["tag"] for item in t_p2.json()["tags"]}
    assert len(tags_p1) == 30 and len(tags_p2) == 30
    assert tags_p1.isdisjoint(tags_p2)


def test_03_catalog_query_filters_and_single_template(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers = api_env["headers_a"]
    active_vid = api_env["active_vid"]

    # 1. Server pagination & exclusion of ineligible templates
    p1 = client.post(
        "/api/tools/nuclei/templates/query",
        headers=headers,
        json={"version_id": active_vid, "page": 1, "page_size": 20, "sort_by": "severity"},
    ).json()
    p4 = client.post(
        "/api/tools/nuclei/templates/query",
        headers=headers,
        json={"version_id": active_vid, "page": 4, "page_size": 20, "sort_by": "severity"},
    ).json()
    assert p1["total_count"] == 65
    assert p1["total_pages"] == 4
    assert len(p1["templates"]) == 20
    assert len(p4["templates"]) == 5

    # Ineligible templates MUST NEVER appear in catalog query or matching-ids
    all_ids_resp = client.post(
        "/api/tools/nuclei/templates/matching-ids",
        headers=headers,
        json={"version_id": active_vid},
    )
    assert all_ids_resp.status_code == 200
    matching_ids = all_ids_resp.json()["template_ids"]
    assert len(matching_ids) == 65
    assert "tid-ineligible-dos" not in matching_ids
    assert "tid-ineligible-seq-only" not in matching_ids

    # 2. OR within filter + AND across filters
    q_or_and = client.post(
        "/api/tools/nuclei/templates/query",
        headers=headers,
        json={
            "version_id": active_vid,
            "severities": ["critical", "high"],
            "protocols": ["http"],
            "tags": ["rce", "xss"],
        },
    )
    assert q_or_and.status_code == 200
    q_data = q_or_and.json()
    returned_ids = {t["template_id"] for t in q_data["templates"]}
    assert returned_ids == {"tid-http-ready-1", "tid-http-ready-2"}

    # Verify full UI fields on record
    rec = next(t for t in q_data["templates"] if t["template_id"] == "tid-http-ready-1")
    assert rec["description"]
    assert rec["cve_ids"] == ["CVE-2024-1001"]
    assert rec["cvss_score"] == 9.8
    assert rec["remediation"]
    assert rec["engine_validation_status"] == "validated"
    assert rec["policy_version"] == "v1.2.0"

    # 3. GET /templates parity
    g_resp = client.get(
        f"/api/tools/nuclei/templates?version_id={active_vid}&severities=critical&protocols=http",
        headers=headers,
    )
    assert g_resp.status_code == 200
    g_ids = {t["template_id"] for t in g_resp.json()["templates"]}
    assert g_ids == {"tid-http-ready-1", "tid-oast-req"}

    # 4. Single template endpoint + sanitization check against .yaml suffix
    s_ok = client.get(f"/api/tools/nuclei/templates/tid-http-ready-1?version_id={active_vid}", headers=headers)
    assert s_ok.status_code == 200
    assert s_ok.json()["template"]["template_id"] == "tid-http-ready-1"

    s_bad = client.get(f"/api/tools/nuclei/templates/tid-http-ready-1.yaml?version_id={active_vid}", headers=headers)
    assert s_bad.status_code == 400

    # 5. Stats endpoint
    st_resp = client.post(
        "/api/tools/nuclei/stats",
        headers=headers,
        json={"version_id": active_vid},
    )
    assert st_resp.status_code == 200
    st = st_resp.json()
    assert st["total_matching"] == 65
    assert st["requires_headless_count"] == 1
    assert st["requires_interactsh_count"] == 1
    assert st["requires_authentication_count"] == 1
    assert st["requires_variables_count"] == 1


def test_04_selection_management_and_ownership(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers_a = api_env["headers_a"]
    headers_b = api_env["headers_b"]
    headers_admin = api_env["headers_admin"]
    active_vid = api_env["active_vid"]
    staging_vid = api_env["staging_vid"]

    # 1. Select All Matching across entire catalog (filter matching 58 info/low bulk templates)
    sel_all = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_a,
        json={
            "version_id": active_vid,
            "select_all_matching": True,
            "filters": {"severities": ["info"], "protocols": ["http"]},
        },
    )
    assert sel_all.status_code == 200
    sel_data = sel_all.json()
    sid = sel_data["selection_id"]
    api_env["track_selection"](sid)
    assert sel_data["total_selected"] == 29  # even idx 8..64 -> 29 templates

    # 2. Incremental add (with duplicate!) + remove
    sel_upd = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_a,
        json={
            "version_id": active_vid,
            "selection_id": sid,
            "add_ids": ["tid-http-ready-1", "tid-http-ready-1", "tid-http-ready-2"],
            "remove_ids": ["tid-http-bulk-008"],
        },
    )
    assert sel_upd.status_code == 200
    assert sel_upd.json()["total_selected"] == 30  # 29 - 1 + 2 unique

    # 3. Reject ineligible or nonexistent templates strictly with 400
    rej_inelig = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_a,
        json={
            "version_id": active_vid,
            "selection_id": sid,
            "add_ids": ["tid-ineligible-dos"],
        },
    )
    assert rej_inelig.status_code == 400
    assert "tid-ineligible-dos" in rej_inelig.json()["detail"]["rejected_ineligible"]

    rej_seq = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_a,
        json={"version_id": active_vid, "add_ids": ["tid-ineligible-seq-only"]},
    )
    assert rej_seq.status_code == 400

    # 4. Ownership isolation: analyst_b cannot read or mutate analyst_a's selection -> 404 (IAM.4.8 anti-enumeration)
    assert client.get(f"/api/tools/nuclei/selections/{sid}", headers=headers_b).status_code == 404
    assert client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_b,
        json={"version_id": active_vid, "selection_id": sid, "add_ids": ["tid-http-ready-1"]},
    ).status_code == 404

    # Admin is strictly isolated from another user's private selection (Deny-by-Default)
    admin_get = client.get(f"/api/tools/nuclei/selections/{sid}?page=1&page_size=10", headers=headers_admin)
    assert admin_get.status_code == 404

    # 5. Cross-version mixing rejected -> 409
    mix_resp = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers_a,
        json={"version_id": staging_vid, "selection_id": sid, "add_ids": ["tid-staging-http-1"]},
    )
    assert mix_resp.status_code == 409

    # 6. Validate endpoint flags ineligible templates cleanly
    val_resp = client.post(
        "/api/tools/nuclei/validate",
        headers=headers_a,
        json={"version_id": active_vid, "template_ids": ["tid-http-ready-1", "tid-ineligible-dos"]},
    )
    assert val_resp.status_code == 200
    v_body = val_resp.json()
    assert v_body["valid"] is False
    assert "tid-http-ready-1" in v_body["eligible_ids"]
    assert "tid-ineligible-dos" in v_body["ineligible_ids"]


def test_05_preview_and_five_dimension_readiness(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers = api_env["headers_a"]
    active_vid = api_env["active_vid"]
    staging_vid = api_env["staging_vid"]

    # 1. Paginated preview on active version with mixed target-compatible / incompatible templates
    prev = client.post(
        "/api/tools/nuclei/preview",
        headers=headers,
        json={
            "version_id": active_vid,
            "template_ids": ["tid-http-ready-1", "tid-dns-only", "tid-headless-req"],
            "target": "https://example.com",
            "page": 1,
            "page_size": 2,
        },
    )
    assert prev.status_code == 200
    p_data = prev.json()
    assert p_data["is_staging"] is False
    assert p_data["total_selected"] == 3  # NO silent dropping!
    assert len(p_data["templates"]) == 2
    assert p_data["total_pages"] == 2
    assert p_data["execution_requirements_summary"]["requires_headless_count"] == 1
    assert p_data["target_evaluation"] is not None

    # 2. Preview on staging flags is_staging=True and emits warning
    prev_st = client.post(
        "/api/tools/nuclei/preview",
        headers=headers,
        json={
            "version_id": staging_vid,
            "template_ids": ["tid-staging-http-1"],
            "target": "https://example.com",
        },
    )
    assert prev_st.status_code == 200
    st_data = prev_st.json()
    assert st_data["is_staging"] is True
    assert st_data["is_usable_for_scan"] is False
    assert len(st_data["warnings"]) >= 1

    # 3. 5-Dimension Readiness Evaluation (with headless disabled on server env)
    with patch.dict(os.environ, {"YEMENSCAN_HEADLESS_ENABLED": "false"}, clear=False):
        ev = client.post(
            "/api/tools/nuclei/evaluate",
            headers=headers,
            json={
                "version_id": active_vid,
                "target": "https://example.com",
                "template_ids": ["tid-http-ready-1", "tid-dns-only", "tid-headless-req"],
                "page": 1,
                "page_size": 10,
            },
        )
    assert ev.status_code == 200
    e_data = ev.json()
    by_tid = {item["template_id"]: item for item in e_data["templates"]}

    assert by_tid["tid-http-ready-1"]["policy_eligible"] is True
    assert by_tid["tid-http-ready-1"]["engine_validation_status"] == "validated"
    assert by_tid["tid-http-ready-1"]["target_compatible"] is True
    assert by_tid["tid-http-ready-1"]["in_scope"] is True
    assert by_tid["tid-http-ready-1"]["execution_ready"] is True
    assert by_tid["tid-http-ready-1"]["overall_ready"] is True

    # DNS template against URL hostname is compatible; headless is compatible but not execution_ready
    assert by_tid["tid-dns-only"]["policy_eligible"] is True
    assert by_tid["tid-dns-only"]["target_compatible"] is True
    assert by_tid["tid-headless-req"]["policy_eligible"] is True
    assert by_tid["tid-headless-req"]["target_compatible"] is True
    assert by_tid["tid-headless-req"]["execution_ready"] is False
    assert by_tid["tid-headless-req"]["overall_ready"] is False

    # DNS template against bare public IP -> target_compatible=False (incompatible_target_type:ip)
    ev_ip = client.post(
        "/api/tools/nuclei/evaluate",
        headers=headers,
        json={
            "version_id": active_vid,
            "target": "93.184.216.34",
            "template_ids": ["tid-http-ready-1", "tid-dns-only"],
            "page": 1,
            "page_size": 10,
        },
    )
    assert ev_ip.status_code == 200
    ip_by_tid = {item["template_id"]: item for item in ev_ip.json()["templates"]}
    assert ip_by_tid["tid-http-ready-1"]["target_compatible"] is True
    assert ip_by_tid["tid-http-ready-1"]["overall_ready"] is True
    assert ip_by_tid["tid-dns-only"]["policy_eligible"] is True
    assert ip_by_tid["tid-dns-only"]["target_compatible"] is False
    assert ip_by_tid["tid-dns-only"]["overall_ready"] is False
    assert "incompatible_target_type:ip" in ip_by_tid["tid-dns-only"]["blocking_reasons"]

    # Out-of-scope dimension evaluated independently from compatibility/eligibility
    with patch.dict(os.environ, {"YEMENSCAN_AUTHORIZED_SCOPES": "internal-scope.org"}, clear=False):
        ev_scope = client.post(
            "/api/tools/nuclei/evaluate",
            headers=headers,
            json={
                "version_id": active_vid,
                "target": "https://example.com",
                "template_ids": ["tid-http-ready-1"],
            },
        )
    assert ev_scope.status_code == 200
    sc_item = ev_scope.json()["templates"][0]
    assert sc_item["policy_eligible"] is True
    assert sc_item["target_compatible"] is True
    assert sc_item["in_scope"] is False
    assert sc_item["overall_ready"] is False

    # 4. SSRF / loopback blocked -> 403 via Unified Target Validation (no bypass allowed)
    ssrf_resp = client.post(
        "/api/tools/nuclei/evaluate",
        headers=headers,
        json={"version_id": active_vid, "target": "http://127.0.0.1:8080", "template_ids": ["tid-http-ready-1"]},
    )
    assert ssrf_resp.status_code == 403

    # 5. Client readiness spoofing / extra fields forbidden -> 422
    spoof_resp = client.post(
        "/api/tools/nuclei/evaluate",
        headers=headers,
        json={
            "version_id": active_vid,
            "target": "https://example.com",
            "template_ids": ["tid-headless-req"],
            "execution_ready": True,
        },
    )
    assert spoof_resp.status_code == 422


def test_06_scan_lifecycle_staging_block_and_isolation(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers_a = api_env["headers_a"]
    headers_b = api_env["headers_b"]
    headers_viewer = api_env["headers_viewer"]
    headers_admin = api_env["headers_admin"]
    active_vid = api_env["active_vid"]
    staging_vid = api_env["staging_vid"]

    # 1. Staging execution strictly forbidden -> 409 Conflict
    st_scan = client.post(
        "/api/tools/nuclei/scans",
        headers=headers_a,
        json={
            "version_id": staging_vid,
            "target": "https://example.com",
            "template_ids": ["tid-staging-http-1"],
        },
    )
    assert st_scan.status_code == 409

    # 2. Path traversal / yaml filename / shell args injection blocked
    bad_path = client.post(
        "/api/tools/nuclei/scans",
        headers=headers_a,
        json={
            "version_id": active_vid,
            "target": "https://example.com",
            "template_ids": ["../etc/passwd"],
        },
    )
    assert bad_path.status_code == 400

    bad_extra = client.post(
        "/api/tools/nuclei/scans",
        headers=headers_a,
        json={
            "version_id": active_vid,
            "target": "https://example.com",
            "template_ids": ["tid-http-ready-1"],
            "cli_args": "-rl 9999 -t /tmp/evil.yaml",
        },
    )
    assert bad_extra.status_code == 422

    # 3. Partial readiness without confirmation rejected -> 422
    with patch.dict(os.environ, {"YEMENSCAN_HEADLESS_ENABLED": "false"}, clear=False):
        unready_scan = client.post(
            "/api/tools/nuclei/scans",
            headers=headers_a,
            json={
                "version_id": active_vid,
                "target": "https://example.com",
                "template_ids": ["tid-http-ready-1", "tid-headless-req"],
                "allow_partial_ready": False,
            },
        )
    assert unready_scan.status_code == 422

    # 4. Valid scan on active version dispatches cleanly via mocked Celery broker
    mock_task = MagicMock()
    mock_task.id = "celery_nuclei_test_001"
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True), patch(
        "core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task
    ) as mock_apply:
        ok_scan = client.post(
            "/api/tools/nuclei/scans",
            headers=headers_a,
            json={
                "version_id": active_vid,
                "target": "https://example.com",
                "template_ids": ["tid-http-ready-1", "tid-http-ready-2"],
                "rate_limit": 100,
                "concurrency": 15,
            },
        )
    assert ok_scan.status_code == 200
    s_data = ok_scan.json()
    scan_id = s_data["scan_id"]
    api_env["track_scan"](scan_id)

    assert s_data["status"] == "scheduled"
    assert scan_id.startswith("standalone_nuclei_")
    assert s_data["repository_version_id"] == active_vid
    assert s_data["template_lifecycle"]["selected"] == 2
    assert s_data["template_lifecycle"]["ready"] == 2
    mock_apply.assert_called_once()

    # Verify frozen selection manifest was persisted with owner_id
    manifest_path = os.path.join(get_session_dir(scan_id), "nuclei_frozen_selection.json")
    assert os.path.exists(manifest_path)
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    assert manifest["owner_id"] == api_env["analyst_a"].id
    assert manifest["repository_version_id"] == active_vid
    assert set(manifest["frozen_ready_ids"]) == {"tid-http-ready-1", "tid-http-ready-2"}

    # 5. Per-user ownership isolation on list, status, results, and stop
    list_a = client.get("/api/tools/nuclei/scans", headers=headers_a).json()
    assert any(item["scan_id"] == scan_id for item in list_a["scans"])

    list_b = client.get("/api/tools/nuclei/scans", headers=headers_b).json()
    assert not any(item["scan_id"] == scan_id for item in list_b["scans"])

    assert client.get(f"/api/tools/nuclei/scans/{scan_id}/status", headers=headers_b).status_code == 404
    assert client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=headers_b).status_code == 404
    assert client.post(f"/api/tools/nuclei/scans/{scan_id}/stop", headers=headers_b).status_code == 404
    assert client.post(f"/api/tools/nuclei/scans/{scan_id}/stop", headers=headers_viewer).status_code == 404

    # Owner can inspect status & results; admin is strictly isolated from other users' scans
    st_a = client.get(f"/api/tools/nuclei/scans/{scan_id}/status", headers=headers_a)
    assert st_a.status_code == 200
    assert st_a.json()["template_lifecycle"]["selected"] == 2

    res_a = client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=headers_a)
    assert res_a.status_code == 200
    assert res_a.json()["is_completed"] is False

    st_adm = client.get(f"/api/tools/nuclei/scans/{scan_id}/status", headers=headers_admin)
    assert st_adm.status_code == 404
    assert client.get(f"/api/tools/nuclei/scans/{scan_id}/results", headers=headers_admin).status_code == 404
    list_adm = client.get("/api/tools/nuclei/scans", headers=headers_admin).json()
    assert not any(item["scan_id"] == scan_id for item in list_adm["scans"])

    # Owner can stop scan cleanly
    stop_a = client.post(f"/api/tools/nuclei/scans/{scan_id}/stop", headers=headers_a)
    assert stop_a.status_code == 200
    assert stop_a.json()["status"] == "stopped"


def test_07_exclusions_sorting_shell_injection_and_broker_503(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers = api_env["headers_a"]
    active_vid = api_env["active_vid"]

    # 1. Exclusion flags drop all 4 special-requirement templates cleanly (65 -> 61)
    q_excl = client.post(
        "/api/tools/nuclei/templates/query",
        headers=headers,
        json={
            "version_id": active_vid,
            "exclude_requires_headless": True,
            "exclude_requires_interactsh": True,
            "exclude_requires_authentication": True,
            "exclude_requires_variables": True,
            "sort_by": "template_id",
        },
    )
    assert q_excl.status_code == 200
    assert q_excl.json()["total_count"] == 61

    # Invalid sort field rejected -> 400
    bad_sort = client.post(
        "/api/tools/nuclei/templates/query",
        headers=headers,
        json={"version_id": active_vid, "sort_by": "drop_table"},
    )
    assert bad_sort.status_code == 400

    # 2. Shell metacharacter & YAML filename/path injections strictly blocked -> 400
    for malicious_tag in ("xss;cat /etc/passwd", "sqli|id", "$(whoami)"):
        bad_t = client.post(
            "/api/tools/nuclei/templates/query",
            headers=headers,
            json={"version_id": active_vid, "tags": [malicious_tag]},
        )
        assert bad_t.status_code == 400

    bad_tid = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers,
        json={"version_id": active_vid, "add_ids": ["http/cves/CVE-2021-44228.yaml"]},
    )
    assert bad_tid.status_code == 400

    # Empty selection on scan start rejected -> 400
    empty_scan = client.post(
        "/api/tools/nuclei/scans",
        headers=headers,
        json={"version_id": active_vid, "target": "https://example.com", "template_ids": []},
    )
    assert empty_scan.status_code == 400

    # 3. Redis broker unreachable -> 503 Service Unavailable
    with patch("core.standalone_nuclei_service.is_celery_broker_reachable", return_value=False):
        r503 = client.post(
            "/api/tools/nuclei/scans",
            headers=headers,
            json={"version_id": active_vid, "target": "https://example.com", "template_ids": ["tid-http-ready-1"]},
        )
    assert r503.status_code == 503


def test_08_partial_ready_confirmed_allowed_with_selection_id(api_env: Dict[str, Any]):
    client: TestClient = api_env["client"]
    headers = api_env["headers_a"]
    active_vid = api_env["active_vid"]

    sel_resp = client.post(
        "/api/tools/nuclei/selections/manage",
        headers=headers,
        json={"version_id": active_vid, "add_ids": ["tid-http-ready-1", "tid-headless-req"]},
    )
    assert sel_resp.status_code == 200
    sid = sel_resp.json()["selection_id"]
    api_env["track_selection"](sid)

    mock_task = MagicMock(id="celery_partial_ready_ok")
    with patch.dict(os.environ, {"YEMENSCAN_HEADLESS_ENABLED": "false"}, clear=False), patch(
        "core.standalone_nuclei_service.is_celery_broker_reachable", return_value=True
    ), patch("core.tasks.celery_run_standalone_tool.apply_async", return_value=mock_task):
        scan_resp = client.post(
            "/api/tools/nuclei/scans",
            headers=headers,
            json={
                "version_id": active_vid,
                "target": "https://example.com",
                "selection_id": sid,
                "allow_partial_ready": True,
            },
        )
    assert scan_resp.status_code == 200
    s_data = scan_resp.json()
    scan_id = s_data["scan_id"]
    api_env["track_scan"](scan_id)
    assert s_data["template_lifecycle"]["selected"] == 2
    assert s_data["template_lifecycle"]["ready"] == 1

    with open(os.path.join(get_session_dir(scan_id), "nuclei_frozen_selection.json"), "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    assert set(manifest["frozen_selected_ids"]) == {"tid-http-ready-1", "tid-headless-req"}
    assert manifest["frozen_ready_ids"] == ["tid-http-ready-1"]
