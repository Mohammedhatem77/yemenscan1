"""
Isolated PostgreSQL Schema Alignment Tests (DB.1-DB.2 Verification).

SAFETY GUARANTEES:
  - Runs ONLY against a dedicated, isolated PostgreSQL database passed via
    `YEMENSCAN_ALIGN_TEST_DATABASE_URL` (never `yemenscan_db`, never `yemenscan_test_db`,
    never SQLite fallback).
  - Never touches `scans/` filesystem artifacts or the live Nuclei template catalog.
  - Verifies that `models.target_schema.TargetBase` is completely isolated from
    `database.Base` so application startup (`main.py`) cannot auto-create tables.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from models.target_schema import (
    TargetAIAnalysis,
    TargetAsset,
    TargetAssetRelationship,
    TargetBase,
    TargetFinding,
    TargetFindingReference,
    TargetFindingSource,
    TargetNucleiTemplate,
    TargetReport,
    TargetScanArtifact,
    TargetScanJob,
    TargetScanStage,
    TargetSecurityReference,
    TargetTemplateRepositoryVersion,
    TargetUser,
    target_metadata,
)


# DB3 Revision 1 (DB.1–DB.2) baseline counts — preserved verbatim for revision traceability
EXPECTED_REV1_ENTITY_COUNTS = {
    "users": 9,
    "scan_jobs": 15,
    "scan_stages": 13,
    "scan_artifacts": 10,
    "assets": 9,
    "asset_relationships": 4,
    "template_repository_versions": 10,
    "nuclei_templates": 17,
    "findings": 11,
    "finding_sources": 6,
    "security_references": 5,
    "finding_references": 3,
    "ai_analyses": 8,
    "reports": 10,
}

# DB3 Revision 2 (Phase 11 ISAE) entity counts:
# - All 12 non-AI/non-report baseline entities remain 100% unchanged (112 attributes)
# - `ai_analyses` upgraded 8 -> 26 attributes; `reports` upgraded 10 -> 12 attributes
# - 4 ISAE supporting entities added (55 attributes) => 18 entities, 205 attributes total
EXPECTED_REV2_ENTITY_COUNTS = {
    **EXPECTED_REV1_ENTITY_COUNTS,
    "ai_analyses": 26,
    "reports": 12,
    "ai_analysis_checkpoints": 20,
    "ai_analysis_repair_budgets": 10,
    "ai_human_reviews": 20,
    "ai_privacy_attestation_uses": 5,
}
EXPECTED_ENTITY_COUNTS = EXPECTED_REV2_ENTITY_COUNTS

VALID_HASH_A = "a" * 64
VALID_HASH_B = "b" * 64
VALID_HASH_C = "c" * 64
VALID_HASH_D = "d" * 64


def _require_isolated_pg_url() -> str:
    url = os.getenv("YEMENSCAN_ALIGN_TEST_DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError(
            "YEMENSCAN_ALIGN_TEST_DATABASE_URL must be explicitly set to an isolated PostgreSQL test database."
        )
    if url.startswith("sqlite"):
        raise RuntimeError("SQLite is prohibited for DB.2 PostgreSQL constraint verification.")
    forbidden_dbs = ("/yemenscan_db", "/yemenscan_test_db", "/postgres", "/template0", "/template1")
    lowered = url.lower().split("?")[0]
    if any(lowered.endswith(db) for db in forbidden_dbs):
        raise RuntimeError(f"Refusing to run destructive DDL tests on protected database URL: {url}")
    return url


@pytest.fixture(scope="module")
def isolated_engine():
    url = _require_isolated_pg_url()
    eng = create_engine(url, echo=False, pool_pre_ping=True)
    with eng.connect() as conn:
        current_db = conn.execute(text("SELECT current_database();")).scalar_one()
        assert current_db not in {"yemenscan_db", "yemenscan_test_db", "postgres", "template0", "template1"}, (
            f"Safety block triggered for database '{current_db}'"
        )

    # Clean slate strictly inside the dedicated isolated test database
    target_metadata.drop_all(bind=eng)
    target_metadata.create_all(bind=eng)
    try:
        yield eng
    finally:
        target_metadata.drop_all(bind=eng)
        eng.dispose()


@pytest.fixture()
def db(isolated_engine):
    SessionFactory = sessionmaker(bind=isolated_engine, autocommit=False, autoflush=False)
    session = SessionFactory()
    try:
        yield session
    finally:
        session.rollback()
        # Truncate synthetic rows cleanly between tests without touching schema
        session.execute(
            text(
                "TRUNCATE TABLE reports, ai_privacy_attestation_uses, ai_human_reviews, "
                "ai_analysis_repair_budgets, ai_analysis_checkpoints, ai_analyses, "
                "finding_references, security_references, finding_sources, findings, "
                "asset_relationships, assets, scan_artifacts, scan_stages, scan_jobs, "
                "nuclei_templates, template_repository_versions, users "
                "RESTART IDENTITY CASCADE;"
            )
        )
        session.commit()
        session.close()


def _seed_user(db, username: str = "analyst_1", with_envelope: bool = False) -> TargetUser:
    user = TargetUser(
        username=username,
        full_name="Synthetic Analyst",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$synthetic$synthetic",
        role="User",
        status="active",
        encryption_metadata=(
            {
                "algorithm": "AES-256-GCM",
                "kek_version": "v1",
                "nonce": "synthetic-nonce",
                "tag": "synthetic-tag",
                "wrapped_key": "synthetic-wrapped-dek-placeholder",
            }
            if with_envelope
            else None
        ),
    )
    db.add(user)
    db.flush()
    return user


def _seed_repo_and_template(db) -> tuple[TargetTemplateRepositoryVersion, TargetNucleiTemplate]:
    repo = TargetTemplateRepositoryVersion(
        id=str(uuid.uuid4()),
        upstream_version="v10.5.1-test",
        upstream_commit="1" * 40,
        repository_path="/isolated/synthetic/repo",
        snapshot_hash=VALID_HASH_A,
        policy_version="v1.2.0",
        status="active",
    )
    db.add(repo)
    db.flush()

    tmpl = TargetNucleiTemplate(
        id=uuid.uuid4(),
        repository_version_id=repo.id,
        template_id="cve-2024-synthetic-test",
        name="Synthetic CVE Template",
        severity="high",
        tags=["cve", "http"],
        protocols=["http"],
        cve_ids=["CVE-2024-99999"],
        cwe_ids=["CWE-89"],
        relative_path="http/cves/2024/CVE-2024-99999.yaml",
        content_hash=VALID_HASH_B,
        security_status="eligible",
        sequential_eligible=True,
        independent_eligible=True,
        template_metadata={"author": "synthetic"},
        policy_details={"indexed_at": "2026-12-02T00:00:00Z"},
    )
    db.add(tmpl)
    db.flush()
    return repo, tmpl


def _seed_scan_with_root_asset(
    db,
    user: TargetUser,
    target: str = "example.test",
    scan_mode: str = "sequential",
    repo_version_id: str | None = None,
) -> tuple[TargetScanJob, TargetScanStage, TargetAsset]:
    scan = TargetScanJob(
        id=uuid.uuid4(),
        user_id=user.id,
        repository_version_id=repo_version_id,
        target=target,
        target_type="domain",
        scan_mode=scan_mode,
        status="running",
        configuration={"unified_sequential": True} if scan_mode == "sequential" else {"mode": "independent"},
        task_id=f"celery-task-{uuid.uuid4().hex[:8]}",
    )
    db.add(scan)
    db.flush()

    stage = TargetScanStage(
        id=uuid.uuid4(),
        scan_id=scan.id,
        stage_name="stage1_discovery",
        tool_name="subfinder",
        execution_order=1,
        status="running",
        configuration={},
        attempt_count=1,
    )
    db.add(stage)
    db.flush()

    root_asset = TargetAsset(
        id=uuid.uuid4(),
        scan_id=scan.id,
        discovered_stage_id=None,
        asset_type="root_target",
        value=target,
        scope_status="in_scope",
        scope_reason="Primary target anchor (Root Target Asset)",
        asset_metadata={"is_root_target": True},
    )
    db.add(root_asset)
    db.flush()
    return scan, stage, root_asset


def test_01_live_models_import_and_metadata_isolation():
    """Active live ORM models import cleanly and remain 100% isolated from target_metadata."""
    import database
    import models

    assert target_metadata is not database.Base.metadata
    # DB3 Revision 2: 18 entities total (14 Rev 1 entities + 4 ISAE supporting entities)
    assert len(target_metadata.tables) == len(EXPECTED_REV2_ENTITY_COUNTS)
    assert set(EXPECTED_REV1_ENTITY_COUNTS.keys()).issubset(set(target_metadata.tables.keys()))

    expected_live = {
        "users",
        "targets",
        "scan_sessions",
        "assets",
        "vulnerability_catalog",
        "vulnerability_findings",
        "finding_cve_links",
        "cwe_definitions",
        "cisa_kev_entries",
        "enrichment_sync_metadata",
        "ai_reports",
        "system_settings",
        "template_repository_versions",
        "nuclei_templates",
    }
    live_tables = set(database.Base.metadata.tables.keys())
    assert expected_live == live_tables

    # Verify TargetBase tables not present in database.Base were NOT leaked
    for new_tbl in ("scan_jobs", "scan_stages", "scan_artifacts", "findings", "reports", "ai_analyses"):
        assert new_tbl not in live_tables

    assert hasattr(models, "User")
    assert hasattr(models, "ScanSessions")
    assert hasattr(models, "TemplateRepositoryVersion")
    assert hasattr(models, "NucleiTemplate")


def test_02_schema_creation_14_entities_130_attributes_and_exact_types(isolated_engine):
    """Target schema creates all 18 DB3 Rev 2 entities (205 attrs), preserving all 12 Rev 1 baseline entities verbatim."""
    inspector = inspect(isolated_engine)
    tables = set(inspector.get_table_names(schema="public"))
    assert tables == set(EXPECTED_REV2_ENTITY_COUNTS.keys())
    assert set(EXPECTED_REV1_ENTITY_COUNTS.keys()).issubset(tables)

    with isolated_engine.connect() as conn:
        col_rows = conn.execute(
            text(
                "SELECT table_name, column_name, data_type, udt_name, character_maximum_length, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = 'public' "
                "ORDER BY table_name, ordinal_position;"
            )
        ).fetchall()

        total_cols = len(col_rows)
        assert total_cols == sum(EXPECTED_REV2_ENTITY_COUNTS.values()), (
            f"Expected {sum(EXPECTED_REV2_ENTITY_COUNTS.values())} attributes total, got {total_cols}"
        )

        by_table = {}
        for tname, cname, dtype, udt, maxlen, nullable in col_rows:
            by_table.setdefault(tname, {})[cname] = (dtype, udt, maxlen, nullable)

        # Verify all 12 unchanged Rev 1 baseline entities kept EXACT original column counts
        for tname, rev1_cnt in EXPECTED_REV1_ENTITY_COUNTS.items():
            if tname not in ("ai_analyses", "reports"):
                assert len(by_table[tname]) == rev1_cnt, (
                    f"Rev 1 unchanged entity '{tname}' expected {rev1_cnt} fields, got {len(by_table[tname])}"
                )

        for tname, expected_cnt in EXPECTED_REV2_ENTITY_COUNTS.items():
            assert len(by_table[tname]) == expected_cnt, (
                f"Rev 2 entity '{tname}' expected {expected_cnt} fields, got {len(by_table[tname])}"
            )

        # Decision 1: Preserved PKs vs UUID new PKs & matching FKs
        assert by_table["users"]["id"][1] == "int4"
        assert by_table["scan_jobs"]["user_id"][1] == "int4"
        assert by_table["scan_jobs"]["user_id"][3] == "NO"

        assert by_table["template_repository_versions"]["id"][1] == "varchar"
        assert by_table["template_repository_versions"]["id"][2] == 36
        assert by_table["scan_jobs"]["repository_version_id"][1] == "varchar"
        assert by_table["scan_jobs"]["repository_version_id"][2] == 36
        assert by_table["scan_jobs"]["repository_version_id"][3] == "YES"

        assert by_table["nuclei_templates"]["id"][1] == "uuid"
        assert by_table["finding_sources"]["nuclei_template_id"][1] == "uuid"
        assert by_table["finding_sources"]["nuclei_template_id"][3] == "YES"

        for uuid_pk_table in (
            "scan_jobs",
            "scan_stages",
            "scan_artifacts",
            "assets",
            "findings",
            "finding_sources",
            "security_references",
            "ai_analyses",
            "reports",
        ):
            assert by_table[uuid_pk_table]["id"][1] == "uuid", f"{uuid_pk_table}.id must be uuid"

        # Decision 2: 9 approved fields in isolated users table (no email in DB.2 isolated target model)
        assert "email" not in by_table["users"]
        assert "encryption_metadata" in by_table["users"]
        assert by_table["users"]["encryption_metadata"][1] == "jsonb"

        # Decision 4: findings.asset_id strictly NOT NULL
        assert by_table["findings"]["asset_id"][1] == "uuid"
        assert by_table["findings"]["asset_id"][3] == "NO"

        # Composite Primary Keys verification
        pk_rel = inspector.get_pk_constraint("asset_relationships")["constrained_columns"]
        assert pk_rel == ["scan_id", "source_asset_id", "target_asset_id", "relationship_type"]

        pk_fref = inspector.get_pk_constraint("finding_references")["constrained_columns"]
        assert pk_fref == ["finding_id", "reference_id"]

        # Verify zero duplicate index definitions on identical (table, normalized index expression)
        idx_rows = conn.execute(
            text(
                "SELECT tablename, indexname, "
                "regexp_replace(indexdef, '^CREATE (UNIQUE )?INDEX [^ ]+ ON ', 'CREATE \\1INDEX _ ON ') AS norm_def "
                "FROM pg_indexes WHERE schemaname = 'public';"
            )
        ).fetchall()
        seen_defs = {}
        duplicates = []
        for tname, iname, norm_def in idx_rows:
            key = (tname, norm_def)
            if key in seen_defs:
                duplicates.append((tname, seen_defs[key], iname, norm_def))
            seen_defs[key] = iname
        assert not duplicates, f"Duplicate indexes detected: {duplicates}"


def test_03_user_encryption_metadata_and_scan_owner_not_null(db):
    """users.encryption_metadata supports JSONB DEK envelope & NULL legacy rows; scan_jobs.user_id rejects NULL."""
    u_legacy = _seed_user(db, username="legacy_compat_user", with_envelope=False)
    u_crypto = _seed_user(db, username="envelope_ready_user", with_envelope=True)
    db.commit()

    assert u_legacy.encryption_metadata is None
    assert u_crypto.encryption_metadata["algorithm"] == "AES-256-GCM"

    orphan_scan = TargetScanJob(
        id=uuid.uuid4(),
        user_id=None,
        target="orphan.test",
        target_type="domain",
        scan_mode="sequential",
        status="created",
        configuration={},
    )
    db.add(orphan_scan)
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_04_sequential_unified_and_independent_synthetic_scans(db):
    """Supports unified Sequential Scanning (no Safe/Deep) and Independent Scanning (Nuclei & non-Nuclei)."""
    user = _seed_user(db, username="operator_1", with_envelope=True)
    repo, tmpl = _seed_repo_and_template(db)

    # 1. Unified Sequential scan
    seq_scan, seq_stage, seq_root = _seed_scan_with_root_asset(
        db, user, target="seq.example.test", scan_mode="sequential", repo_version_id=repo.id
    )
    web_asset = TargetAsset(
        id=uuid.uuid4(),
        scan_id=seq_scan.id,
        discovered_stage_id=seq_stage.id,
        asset_type="web_service",
        value="https://seq.example.test:443",
        scope_status="in_scope",
        asset_metadata={"status_code": 200},
    )
    db.add(web_asset)
    db.flush()

    rel = TargetAssetRelationship(
        scan_id=seq_scan.id,
        source_asset_id=seq_root.id,
        target_asset_id=web_asset.id,
        relationship_type="exposes_service",
    )
    db.add(rel)

    # Finding tied to Root Target Asset (Decision 4)
    root_finding = TargetFinding(
        id=uuid.uuid4(),
        scan_id=seq_scan.id,
        asset_id=seq_root.id,
        finding_key="dns-missing-dmarc",
        title="Missing DMARC Policy",
        severity="low",
        detection_status="confirmed",
        details={"scope": "root_target"},
    )
    db.add(root_asset := seq_root)
    db.add(root_finding)

    # 2. Independent non-Nuclei scan (repository_version_id nullable)
    ind_wapiti, _, wapiti_root = _seed_scan_with_root_asset(
        db, user, target="https://app.example.test", scan_mode="independent", repo_version_id=None
    )
    wapiti_finding = TargetFinding(
        id=uuid.uuid4(),
        scan_id=ind_wapiti.id,
        asset_id=wapiti_root.id,
        finding_key="wapiti-sqli-login",
        title="SQL Injection (Synthetic Wapiti)",
        severity="critical",
        detection_status="confirmed",
        details={"engine": "wapiti"},
    )
    db.add(wapiti_finding)
    db.flush()

    wapiti_source = TargetFindingSource(
        id=uuid.uuid4(),
        scan_id=ind_wapiti.id,
        finding_id=wapiti_finding.id,
        artifact_id=None,
        nuclei_template_id=None,
        source_locator="wapiti_raw.json#sqli[0]",
    )
    db.add(wapiti_source)

    # 3. Independent Nuclei scan with pinned template reference
    ind_nuclei, _, nuclei_root = _seed_scan_with_root_asset(
        db, user, target="https://api.example.test", scan_mode="independent", repo_version_id=repo.id
    )
    nuclei_finding = TargetFinding(
        id=uuid.uuid4(),
        scan_id=ind_nuclei.id,
        asset_id=nuclei_root.id,
        finding_key="cve-2024-synthetic-test",
        title="Synthetic CVE Finding",
        severity="high",
        detection_status="confirmed",
        details={"engine": "nuclei"},
    )
    db.add(nuclei_finding)
    db.flush()

    nuclei_source = TargetFindingSource(
        id=uuid.uuid4(),
        scan_id=ind_nuclei.id,
        finding_id=nuclei_finding.id,
        artifact_id=None,
        nuclei_template_id=tmpl.id,
        source_locator="nuclei_raw.jsonl:line=1",
    )
    db.add(nuclei_source)
    db.commit()

    assert db.query(TargetScanJob).count() == 3
    assert ind_wapiti.repository_version_id is None
    assert ind_nuclei.repository_version_id == repo.id


def test_05_cross_scan_integrity_and_not_null_asset_enforcement(db):
    """PostgreSQL strictly rejects cross-scan joins across stages, artifacts, assets, findings, sources, and reports."""
    user = _seed_user(db, username="cross_guard_user")
    scan_a, stage_a, asset_a = _seed_scan_with_root_asset(db, user, target="a.test")
    scan_b, stage_b, asset_b = _seed_scan_with_root_asset(db, user, target="b.test")
    db.commit()

    # 5.1 scan_artifacts cannot link scan_a to stage_b
    with pytest.raises(IntegrityError):
        db.add(
            TargetScanArtifact(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                stage_id=stage_b.id,
                artifact_type="raw_jsonl",
                file_path="scans/a/cross.jsonl",
                file_format="jsonl",
                file_size_bytes=128,
                content_hash=VALID_HASH_A,
                attempt_number=1,
            )
        )
        db.commit()
    db.rollback()

    # 5.2 assets cannot link scan_a to discovered_stage_id=stage_b
    with pytest.raises(IntegrityError):
        db.add(
            TargetAsset(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                discovered_stage_id=stage_b.id,
                asset_type="subdomain",
                value="sub.a.test",
                scope_status="in_scope",
                asset_metadata={},
            )
        )
        db.commit()
    db.rollback()

    # 5.3 asset_relationships blocks cross-scan asset link & blocks self-loop
    with pytest.raises(IntegrityError):
        db.add(
            TargetAssetRelationship(
                scan_id=scan_a.id,
                source_asset_id=asset_a.id,
                target_asset_id=asset_b.id,
                relationship_type="resolves_to",
            )
        )
        db.commit()
    db.rollback()

    with pytest.raises(IntegrityError):
        db.add(
            TargetAssetRelationship(
                scan_id=scan_a.id,
                source_asset_id=asset_a.id,
                target_asset_id=asset_a.id,
                relationship_type="self_loop",
            )
        )
        db.commit()
    db.rollback()

    # 5.4 findings.asset_id rejects NULL (Decision 4) and rejects cross-scan asset_id
    with pytest.raises(IntegrityError):
        db.add(
            TargetFinding(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                asset_id=None,
                finding_key="missing-asset-test",
                title="Orphan Finding",
                severity="medium",
                detection_status="confirmed",
                details={},
            )
        )
        db.commit()
    db.rollback()

    with pytest.raises(IntegrityError):
        db.add(
            TargetFinding(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                asset_id=asset_b.id,
                finding_key="cross-scan-asset-test",
                title="Cross Scan Asset Finding",
                severity="high",
                detection_status="confirmed",
                details={},
            )
        )
        db.commit()
    db.rollback()

    # 5.5 finding_sources cannot cross scan boundary between finding (scan_a) and artifact (scan_b)
    finding_a = TargetFinding(
        id=uuid.uuid4(),
        scan_id=scan_a.id,
        asset_id=asset_a.id,
        finding_key="valid-a-finding",
        title="Valid A Finding",
        severity="high",
        detection_status="confirmed",
        details={},
    )
    artifact_b = TargetScanArtifact(
        id=uuid.uuid4(),
        scan_id=scan_b.id,
        stage_id=stage_b.id,
        artifact_type="raw_jsonl",
        file_path="scans/b/nuclei.jsonl",
        file_format="jsonl",
        file_size_bytes=512,
        content_hash=VALID_HASH_C,
        attempt_number=1,
    )
    db.add_all([finding_a, artifact_b])
    db.commit()

    with pytest.raises(IntegrityError):
        db.add(
            TargetFindingSource(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                finding_id=finding_a.id,
                artifact_id=artifact_b.id,
                nuclei_template_id=None,
                source_locator="cross_artifact:1",
            )
        )
        db.commit()
    db.rollback()

    # 5.6 reports cannot link to ai_analyses belonging to another scan
    analysis_b = TargetAIAnalysis(
        id=uuid.uuid4(),
        scan_id=scan_b.id,
        model_name="gemini-1.5-flash",
        input_fingerprint=VALID_HASH_A,
        effective_config_hash=VALID_HASH_B,
        analysis_result={"summary": "B"},
        status="completed",
        completed_at=datetime.now(timezone.utc),
    )
    db.add(analysis_b)
    db.commit()

    with pytest.raises(IntegrityError):
        db.add(
            TargetReport(
                id=uuid.uuid4(),
                scan_id=scan_a.id,
                analysis_id=analysis_b.id,
                report_type="executive",
                status="created",
            )
        )
        db.commit()
    db.rollback()


def test_06_reports_lifecycle_checks_and_multi_reports_per_analysis(db):
    """Validates all 5 report statuses, conditional completeness at 'completed', and 1:N reports per analysis."""
    user = _seed_user(db, username="reporter_user")
    scan, _, _ = _seed_scan_with_root_asset(db, user, target="rep.test")
    analysis = TargetAIAnalysis(
        id=uuid.uuid4(),
        scan_id=scan.id,
        model_name="gemini-1.5-flash",
        input_fingerprint=VALID_HASH_A,
        effective_config_hash=VALID_HASH_B,
        analysis_result={"exec": "ok", "tech": "ok"},
        status="completed",
        completed_at=datetime.now(timezone.utc),
    )
    db.add(analysis)
    db.commit()

    # Non-completed states permit NULL file_path / content_hash / completed_at
    for st, rtype in (("created", "json"), ("scheduled", "csv"), ("running", "html"), ("failed", "xml")):
        db.add(
            TargetReport(
                id=uuid.uuid4(),
                scan_id=scan.id,
                analysis_id=analysis.id,
                report_type=rtype,
                status=st,
                error_message="Sanitized transient error" if st == "failed" else None,
            )
        )
    db.commit()

    # Invalid status rejected
    with pytest.raises(IntegrityError):
        db.add(
            TargetReport(
                id=uuid.uuid4(),
                scan_id=scan.id,
                analysis_id=analysis.id,
                report_type="pdf",
                status="unknown_state",
            )
        )
        db.commit()
    db.rollback()

    # 'completed' without file_path, content_hash, or completed_at is rejected
    now = datetime.now(timezone.utc)
    invalid_completed_cases = [
        {"file_path": None, "content_hash": VALID_HASH_D, "completed_at": now},
        {"file_path": "   ", "content_hash": VALID_HASH_D, "completed_at": now},
        {"file_path": "scans/r/rep.pdf", "content_hash": None, "completed_at": now},
        {"file_path": "scans/r/rep.pdf", "content_hash": "z" * 64, "completed_at": now},
        {"file_path": "scans/r/rep.pdf", "content_hash": VALID_HASH_D, "completed_at": None},
    ]
    for payload in invalid_completed_cases:
        with pytest.raises(IntegrityError):
            db.add(
                TargetReport(
                    id=uuid.uuid4(),
                    scan_id=scan.id,
                    analysis_id=analysis.id,
                    report_type="pdf",
                    status="completed",
                    **payload,
                )
            )
            db.commit()
        db.rollback()

    # Multiple valid completed reports can share one analysis
    for rtype, ext in (("pdf", "pdf"), ("markdown", "md"), ("html", "html")):
        db.add(
            TargetReport(
                id=uuid.uuid4(),
                scan_id=scan.id,
                analysis_id=analysis.id,
                report_type=rtype,
                file_path=f"scans/{scan.id}/report.{ext}",
                content_hash=VALID_HASH_D,
                status="completed",
                completed_at=now,
            )
        )
    db.commit()
    assert db.query(TargetReport).filter(TargetReport.status == "completed").count() == 3


def test_07_finding_dedup_within_scan_vs_cross_user_and_multi_provenance(db):
    """Prevents duplicate finding_key inside one scan, allows same key across separate scans/users, supports multi sources/refs."""
    u1 = _seed_user(db, username="tenant_alpha")
    u2 = _seed_user(db, username="tenant_beta")
    _, tmpl = _seed_repo_and_template(db)

    scan1, stage1, asset1 = _seed_scan_with_root_asset(db, u1, target="alpha.test")
    scan2, _, asset2 = _seed_scan_with_root_asset(db, u2, target="beta.test")

    art1 = TargetScanArtifact(
        id=uuid.uuid4(),
        scan_id=scan1.id,
        stage_id=stage1.id,
        artifact_type="nuclei_raw",
        file_path="scans/s1/nuclei_raw.jsonl",
        file_format="jsonl",
        file_size_bytes=2048,
        content_hash=VALID_HASH_A,
        attempt_number=1,
    )
    db.add(art1)
    db.flush()

    f1 = TargetFinding(
        id=uuid.uuid4(),
        scan_id=scan1.id,
        asset_id=asset1.id,
        finding_key="shared-vuln-key-001",
        title="Exposed Git Directory",
        severity="high",
        detection_status="confirmed",
        details={},
    )
    # Same finding_key in scan2 owned by u2 MUST succeed (no cross-tenant dedup!)
    f2 = TargetFinding(
        id=uuid.uuid4(),
        scan_id=scan2.id,
        asset_id=asset2.id,
        finding_key="shared-vuln-key-001",
        title="Exposed Git Directory",
        severity="high",
        detection_status="confirmed",
        details={},
    )
    db.add_all([f1, f2])
    db.commit()

    # Duplicate finding_key inside scan1 MUST fail
    with pytest.raises(IntegrityError):
        db.add(
            TargetFinding(
                id=uuid.uuid4(),
                scan_id=scan1.id,
                asset_id=asset1.id,
                finding_key="shared-vuln-key-001",
                title="Duplicate Key Inside Same Scan",
                severity="high",
                detection_status="confirmed",
                details={},
            )
        )
        db.commit()
    db.rollback()

    # Multi-source provenance on f1 (Nuclei template + Wapiti without template_id)
    src_nuclei = TargetFindingSource(
        id=uuid.uuid4(),
        scan_id=scan1.id,
        finding_id=f1.id,
        artifact_id=art1.id,
        nuclei_template_id=tmpl.id,
        source_locator="nuclei_raw.jsonl:line=4",
    )
    src_wapiti = TargetFindingSource(
        id=uuid.uuid4(),
        scan_id=scan1.id,
        finding_id=f1.id,
        artifact_id=None,
        nuclei_template_id=None,
        source_locator="wapiti_raw.json#finding[2]",
    )
    db.add_all([src_nuclei, src_wapiti])
    db.commit()

    # Exact duplicate NULL-template source rejected (PG15 NULLS NOT DISTINCT)
    with pytest.raises(IntegrityError):
        db.add(
            TargetFindingSource(
                id=uuid.uuid4(),
                scan_id=scan1.id,
                finding_id=f1.id,
                artifact_id=None,
                nuclei_template_id=None,
                source_locator="wapiti_raw.json#finding[2]",
            )
        )
        db.commit()
    db.rollback()

    # Multiple normalized security references via finding_references (CVE + CWE + OWASP)
    ref_cve = TargetSecurityReference(
        id=uuid.uuid4(),
        reference_type="CVE",
        identifier="CVE-2024-99999",
        title="Synthetic CVE",
        reference_url="https://nvd.nist.gov/vuln/detail/CVE-2024-99999",
    )
    ref_cwe = TargetSecurityReference(
        id=uuid.uuid4(),
        reference_type="CWE",
        identifier="CWE-538",
        title="Insertion of Sensitive Information into Externally-Accessible File",
    )
    db.add_all([ref_cve, ref_cwe])
    db.flush()

    db.add_all(
        [
            TargetFindingReference(finding_id=f1.id, reference_id=ref_cve.id, mapping_details={"primary": True}),
            TargetFindingReference(finding_id=f1.id, reference_id=ref_cwe.id, mapping_details={"primary": False}),
        ]
    )
    db.commit()
    assert db.query(TargetFindingSource).filter(TargetFindingSource.finding_id == f1.id).count() == 2
    assert db.query(TargetFindingReference).filter(TargetFindingReference.finding_id == f1.id).count() == 2


def test_08_on_delete_policies_and_full_scan_cascade(db):
    """Validates RESTRICT protection on parents, partial-column SET NULL on stages, and clean full scan cascade."""
    user = _seed_user(db, username="delete_policy_user")
    repo, tmpl = _seed_repo_and_template(db)
    scan, stage, root_asset = _seed_scan_with_root_asset(
        db, user, target="del.test", scan_mode="sequential", repo_version_id=repo.id
    )

    art = TargetScanArtifact(
        id=uuid.uuid4(),
        scan_id=scan.id,
        stage_id=stage.id,
        artifact_type="httpx_json",
        file_path="scans/del/active_urls.json",
        file_format="json",
        file_size_bytes=512,
        content_hash=VALID_HASH_A,
        attempt_number=1,
    )
    sub_asset = TargetAsset(
        id=uuid.uuid4(),
        scan_id=scan.id,
        discovered_stage_id=stage.id,
        asset_type="subdomain",
        value="api.del.test",
        scope_status="in_scope",
        asset_metadata={},
    )
    db.add_all([art, sub_asset])
    db.flush()

    finding = TargetFinding(
        id=uuid.uuid4(),
        scan_id=scan.id,
        asset_id=sub_asset.id,
        finding_key="del-finding-1",
        title="Test Finding",
        severity="medium",
        detection_status="confirmed",
        details={},
    )
    db.add(finding)
    db.flush()

    src = TargetFindingSource(
        id=uuid.uuid4(),
        scan_id=scan.id,
        finding_id=finding.id,
        artifact_id=art.id,
        nuclei_template_id=tmpl.id,
        source_locator="line=1",
    )
    analysis = TargetAIAnalysis(
        id=uuid.uuid4(),
        scan_id=scan.id,
        model_name="gemini-1.5-flash",
        input_fingerprint=VALID_HASH_A,
        effective_config_hash=VALID_HASH_B,
        status="completed",
        completed_at=datetime.now(timezone.utc),
    )
    db.add_all([src, analysis])
    db.flush()

    rep = TargetReport(
        id=uuid.uuid4(),
        scan_id=scan.id,
        analysis_id=analysis.id,
        report_type="html",
        file_path="scans/del/report.html",
        content_hash=VALID_HASH_B,
        status="completed",
        completed_at=datetime.now(timezone.utc),
    )
    db.add(rep)
    db.commit()

    # RESTRICT protections
    with pytest.raises(IntegrityError):
        db.delete(user)
        db.commit()
    db.rollback()

    with pytest.raises(IntegrityError):
        db.delete(repo)
        db.commit()
    db.rollback()

    with pytest.raises(IntegrityError):
        db.delete(tmpl)
        db.commit()
    db.rollback()

    # Direct delete of referenced asset or ai_analysis blocked (NO ACTION)
    with pytest.raises(IntegrityError):
        db.delete(db.get(TargetAsset, sub_asset.id))
        db.commit()
    db.rollback()

    with pytest.raises(IntegrityError):
        db.delete(db.get(TargetAIAnalysis, analysis.id))
        db.commit()
    db.rollback()

    # PG15 partial-column ON DELETE SET NULL clears stage_id/discovered_stage_id without breaking NOT NULL scan_id
    db.delete(db.get(TargetScanStage, stage.id))
    db.commit()
    db.refresh(art)
    db.refresh(sub_asset)
    assert art.stage_id is None
    assert art.scan_id == scan.id
    assert sub_asset.discovered_stage_id is None
    assert sub_asset.scan_id == scan.id

    # Deleting top-level scan_job cascades cleanly across all scan children while keeping user/repo/tmpl intact
    db.delete(db.get(TargetScanJob, scan.id))
    db.commit()
    assert db.query(TargetScanJob).count() == 0
    assert db.query(TargetAsset).count() == 0
    assert db.query(TargetFinding).count() == 0
    assert db.query(TargetFindingSource).count() == 0
    assert db.query(TargetAIAnalysis).count() == 0
    assert db.query(TargetReport).count() == 0
    assert db.query(TargetUser).count() == 1
    assert db.query(TargetTemplateRepositoryVersion).count() == 1
    assert db.query(TargetNucleiTemplate).count() == 1
