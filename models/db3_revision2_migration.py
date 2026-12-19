"""
Isolated DB3 Revision 1 -> Revision 2 Reversible PostgreSQL Migration (Phase 11 — Section 3).

Safety Guarantees:
- Strictly refuses to execute against production database names (`yemenscan_db`) unless explicitly
  running against an isolated test database (`allow_isolated_test_only=True`).
- NEVER touches `database.Base.metadata` or live legacy tables.
- Preserves existing synthetic Revision 1 `ai_analyses` and `reports` rows during upgrade,
  backfilling deterministic safe defaults (`publishable = FALSE`, `validation_status = 'not_validated'`,
  `coverage_status = 'incomplete'`, `report_origin = 'ai_assisted_validated'`).
- Provides both `upgrade_db3_rev1_to_rev2(conn)` and `downgrade_db3_rev2_to_rev1(conn)` plus
  `create_db3_rev2_schema(engine)` for isolated PostgreSQL test databases.
"""

from __future__ import annotations

import os
from typing import Optional

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from models.target_schema import target_metadata

DB3_REVISION_ID: str = "db3_rev2_isae_phase11"
FORBIDDEN_PRODUCTION_DB_NAMES = frozenset(
    {"yemenscan_db", "yemenscan_prod", "yemenscan_test_db", "production", "postgres", "template0", "template1"}
)
FORBIDDEN_PRODUCTION_ENVS = frozenset({"prod", "production", "staging", "live"})
LEGACY_LIVE_PRODUCTION_TABLES = frozenset(
    {
        "scan_sessions",
        "targets",
        "vulnerabilities",
        "ai_reports",
        "vulnerability_catalog",
        "subdomains",
        "discovered_endpoints",
    }
)


def assert_isolated_test_database(
    conn: Connection,
    *,
    allow_isolated_test_context: Optional[bool] = None,
) -> str:
    """
    Multi-layer Fail-Closed guard verifying that DB3 Revision 2 migration ONLY executes
    against a genuinely isolated test PostgreSQL database — NEVER merely relying on DB name:
    1. Rejects production/staging runtime environment variables (`YEMENSCAN_ENV`, `APP_ENV`, `ENVIRONMENT`).
    2. Requires explicit isolated test opt-in (`ISAE_ALLOW_ISOLATED_DB3_MIGRATION=true` or
       `allow_isolated_test_context=True`).
    3. Rejects forbidden protected database names (`yemenscan_db`, `yemenscan_prod`, `postgres`, etc.).
    4. Inspects `information_schema.tables` for ANY live legacy YemScan tables (`scan_sessions`,
       `targets`, `vulnerabilities`, `ai_reports`, etc.) so renaming a real production database
       CANNOT bypass this guard.
    """
    for env_key in ("YEMENSCAN_ENV", "APP_ENV", "ENVIRONMENT"):
        env_val = str(os.getenv(env_key, "")).strip().lower()
        if env_val in FORBIDDEN_PRODUCTION_ENVS:
            raise RuntimeError(
                f"PRODUCTION_MIGRATION_BLOCKED: Environment variable {env_key}={env_val!r} "
                "forbids isolated Phase 11 DB3 Revision 2 test migrations."
            )

    opt_in_env = str(os.getenv("ISAE_ALLOW_ISOLATED_DB3_MIGRATION", "")).strip().lower() == "true"
    effective_opt_in = opt_in_env if allow_isolated_test_context is None else bool(allow_isolated_test_context)
    if not effective_opt_in:
        raise RuntimeError(
            "PRODUCTION_MIGRATION_BLOCKED: Explicit isolated test opt-in is required "
            "(set ISAE_ALLOW_ISOLATED_DB3_MIGRATION=true or pass allow_isolated_test_context=True)."
        )

    db_name = str(conn.execute(text("SELECT current_database()")).scalar() or "").strip().lower()
    if not db_name or db_name in FORBIDDEN_PRODUCTION_DB_NAMES:
        raise RuntimeError(
            f"PRODUCTION_MIGRATION_BLOCKED: Refusing to apply Phase 11 DB3 Revision 2 migration "
            f"against protected database {db_name!r}. Use an isolated test PostgreSQL database only."
        )

    # Layer 4: Live legacy table fingerprinting (prevents bypass via renaming a real DB!)
    existing_tables = {
        str(row[0]).strip().lower()
        for row in conn.execute(
            text(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema NOT IN ('pg_catalog', 'information_schema');"
            )
        ).fetchall()
    }
    legacy_overlap = sorted(existing_tables & LEGACY_LIVE_PRODUCTION_TABLES)
    if legacy_overlap:
        raise RuntimeError(
            f"PRODUCTION_MIGRATION_BLOCKED: LEGACY_LIVE_TABLES_DETECTED ({', '.join(legacy_overlap)}) "
            f"in database {db_name!r}. Refusing to execute DB3 Revision 2 migration on a live or copied legacy DB."
        )

    return db_name


def create_db3_rev1_ai_tables_for_migration_test(conn: Connection) -> None:
    """
    Creates the exact pre-Revision-2 (DB.2 baseline) `ai_analyses` (8 cols) and `reports` (10 cols)
    alongside all prerequisite parent tables inside an isolated test database so the real
    Rev1 -> Rev2 upgrade migration can be tested end-to-end with existing synthetic rows.
    """
    assert_isolated_test_database(conn)
    # Create all parent tables except the Rev 2 upgraded/new AI tables first
    rev2_only = {
        "ai_analyses",
        "ai_analysis_checkpoints",
        "ai_analysis_repair_budgets",
        "ai_human_reviews",
        "ai_privacy_attestation_uses",
        "reports",
    }
    parent_tables = [t for name, t in target_metadata.tables.items() if name not in rev2_only]
    target_metadata.create_all(bind=conn, tables=parent_tables)

    conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS ai_analyses (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                scan_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
                model_name VARCHAR(100) NOT NULL,
                analysis_result JSONB NULL,
                status VARCHAR(50) NOT NULL,
                error_message TEXT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                completed_at TIMESTAMPTZ NULL,
                CONSTRAINT uq_ai_analyses_id_scan UNIQUE (id, scan_id)
            );
            CREATE INDEX IF NOT EXISTS ix_ai_analyses_scan_status ON ai_analyses (scan_id, status);

            CREATE TABLE IF NOT EXISTS reports (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                scan_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
                analysis_id UUID NOT NULL,
                report_type VARCHAR(50) NOT NULL,
                file_path VARCHAR(1024) NULL,
                content_hash VARCHAR(64) NULL,
                status VARCHAR(50) NOT NULL DEFAULT 'created',
                error_message TEXT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                completed_at TIMESTAMPTZ NULL,
                CONSTRAINT fk_reports_analysis_scan
                    FOREIGN KEY (analysis_id, scan_id) REFERENCES ai_analyses(id, scan_id) ON DELETE NO ACTION,
                CONSTRAINT ck_reports_status
                    CHECK (status IN ('created', 'scheduled', 'running', 'completed', 'failed')),
                CONSTRAINT ck_reports_content_hash_hex
                    CHECK (content_hash IS NULL OR content_hash ~ '^[0-9a-fA-F]{64}$'),
                CONSTRAINT ck_reports_completed_fields
                    CHECK ((status <> 'completed') OR (
                        file_path IS NOT NULL AND length(trim(file_path)) > 0
                        AND content_hash IS NOT NULL AND completed_at IS NOT NULL
                    ))
            );
            CREATE INDEX IF NOT EXISTS ix_reports_scan_type_status ON reports (scan_id, report_type, status);
            CREATE INDEX IF NOT EXISTS ix_reports_analysis_id ON reports (analysis_id);
            """
        )
    )


def upgrade_db3_rev1_to_rev2(conn: Connection) -> None:
    """
    Upgrades an isolated DB3 Revision 1 PostgreSQL database to DB3 Revision 2 (`db3_rev2_isae_phase11`)
    while preserving existing synthetic `ai_analyses` and `reports` rows safely.
    """
    assert_isolated_test_database(conn)

    # 1. Normalize any non-ISAE status in existing Rev 1 rows before adding CHECK constraint
    conn.execute(
        text(
            """
            UPDATE ai_analyses
            SET status = CASE
                WHEN status IN ('pending','preparing','analyzing','validating','completed','rejected','failed','cancelled')
                    THEN status
                ELSE 'failed'
            END;
            """
        )
    )

    # 2. Extend `ai_analyses` additively with deterministic safe defaults (preserving existing rows)
    conn.execute(
        text(
            """
            ALTER TABLE ai_analyses
                ALTER COLUMN status TYPE VARCHAR(32),
                ADD COLUMN IF NOT EXISTS provider_name VARCHAR(100) NOT NULL DEFAULT 'gemini',
                ADD COLUMN IF NOT EXISTS input_fingerprint VARCHAR(64) NOT NULL DEFAULT repeat('0', 64),
                ADD COLUMN IF NOT EXISTS effective_config_hash VARCHAR(64) NOT NULL DEFAULT repeat('0', 64),
                ADD COLUMN IF NOT EXISTS content_hash VARCHAR(64) NULL,
                ADD COLUMN IF NOT EXISTS validation_status VARCHAR(32) NOT NULL DEFAULT 'not_validated',
                ADD COLUMN IF NOT EXISTS coverage_status VARCHAR(40) NOT NULL DEFAULT 'incomplete',
                ADD COLUMN IF NOT EXISTS publishable BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS repair_attempts_used INTEGER NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS versions_manifest JSONB NOT NULL DEFAULT '{}'::jsonb,
                ADD COLUMN IF NOT EXISTS reference_snapshot JSONB NULL,
                ADD COLUMN IF NOT EXISTS validation_report JSONB NULL,
                ADD COLUMN IF NOT EXISTS data_protection_envelope JSONB NULL,
                ADD COLUMN IF NOT EXISTS celery_task_id VARCHAR(255) NULL,
                ADD COLUMN IF NOT EXISTS worker_claim_id VARCHAR(128) NULL,
                ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ NULL,
                ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ NULL,
                ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ NULL;
            """
        )
    )

    # 3. Add DB3 Revision 2 CHECK constraints & partial unique index on `ai_analyses`
    conn.execute(
        text(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_status') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_status
                        CHECK (status IN ('pending', 'preparing', 'analyzing', 'validating', 'completed', 'rejected', 'failed', 'cancelled'));
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_validation_status') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_validation_status
                        CHECK (validation_status IN ('not_validated', 'accepted', 'accepted_with_warnings', 'review_required', 'rejected'));
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_coverage_status') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_coverage_status
                        CHECK (coverage_status IN ('complete', 'incomplete', 'zero_findings_completed_scan',
                            'zero_findings_incomplete_scan', 'zero_findings_failed_scan', 'zero_findings_no_vuln_scanner'));
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_input_fp_hex') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_input_fp_hex
                        CHECK (input_fingerprint ~ '^[0-9a-fA-F]{64}$');
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_config_hash_hex') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_config_hash_hex
                        CHECK (effective_config_hash ~ '^[0-9a-fA-F]{64}$');
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_content_hash_hex') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_content_hash_hex
                        CHECK (content_hash IS NULL OR content_hash ~ '^[0-9a-fA-F]{64}$');
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_repair_attempts_bounds') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_repair_attempts_bounds
                        CHECK (repair_attempts_used >= 0 AND repair_attempts_used <= 2);
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_ai_analyses_publishable_invariants') THEN
                    ALTER TABLE ai_analyses ADD CONSTRAINT ck_ai_analyses_publishable_invariants
                        CHECK (
                            (publishable = FALSE) OR (
                                status = 'completed'
                                AND validation_status IN ('accepted', 'accepted_with_warnings')
                                AND coverage_status IN ('complete', 'zero_findings_completed_scan')
                                AND content_hash IS NOT NULL
                                AND completed_at IS NOT NULL
                            )
                        );
                END IF;
            END$$;

            CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_analyses_active_run
                ON ai_analyses (scan_id, input_fingerprint, provider_name, model_name, effective_config_hash)
                WHERE status IN ('pending', 'preparing', 'analyzing', 'validating');

            CREATE INDEX IF NOT EXISTS ix_ai_analyses_scan_created
                ON ai_analyses (scan_id, created_at DESC);

            CREATE INDEX IF NOT EXISTS ix_ai_analyses_celery_task
                ON ai_analyses (celery_task_id)
                WHERE celery_task_id IS NOT NULL;
            """
        )
    )

    # 4. Upgrade `reports` for `ai_assisted_validated` vs `deterministic_rule_engine`
    conn.execute(
        text(
            """
            ALTER TABLE reports
                ALTER COLUMN analysis_id DROP NOT NULL,
                ADD COLUMN IF NOT EXISTS report_origin VARCHAR(40) NOT NULL DEFAULT 'ai_assisted_validated',
                ADD COLUMN IF NOT EXISTS data_protection_envelope JSONB NULL;

            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_reports_origin') THEN
                    ALTER TABLE reports ADD CONSTRAINT ck_reports_origin
                        CHECK (report_origin IN ('ai_assisted_validated', 'deterministic_rule_engine'));
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_reports_origin_analysis_binding') THEN
                    ALTER TABLE reports ADD CONSTRAINT ck_reports_origin_analysis_binding
                        CHECK (
                            (report_origin = 'deterministic_rule_engine' AND analysis_id IS NULL) OR
                            (report_origin = 'ai_assisted_validated' AND analysis_id IS NOT NULL)
                        );
                END IF;
            END$$;
            """
        )
    )

    # 5. Create the 4 new Revision 2 ISAE supporting tables via SQLAlchemy TargetBase metadata
    new_tables = [
        target_metadata.tables["ai_analysis_checkpoints"],
        target_metadata.tables["ai_analysis_repair_budgets"],
        target_metadata.tables["ai_human_reviews"],
        target_metadata.tables["ai_privacy_attestation_uses"],
    ]
    target_metadata.create_all(bind=conn, tables=new_tables, checkfirst=True)


def downgrade_db3_rev2_to_rev1(conn: Connection) -> None:
    """Cleanly reverts DB3 Revision 2 additions back to Revision 1 inside an isolated test database."""
    assert_isolated_test_database(conn)

    conn.execute(
        text(
            """
            DROP TABLE IF EXISTS ai_privacy_attestation_uses CASCADE;
            DROP TABLE IF EXISTS ai_human_reviews CASCADE;
            DROP TABLE IF EXISTS ai_analysis_repair_budgets CASCADE;
            DROP TABLE IF EXISTS ai_analysis_checkpoints CASCADE;

            DELETE FROM reports WHERE analysis_id IS NULL;
            ALTER TABLE reports
                DROP CONSTRAINT IF EXISTS ck_reports_origin_analysis_binding,
                DROP CONSTRAINT IF EXISTS ck_reports_origin,
                DROP COLUMN IF EXISTS data_protection_envelope,
                DROP COLUMN IF EXISTS report_origin,
                ALTER COLUMN analysis_id SET NOT NULL;

            DROP INDEX IF EXISTS uq_ai_analyses_active_run;
            DROP INDEX IF EXISTS ix_ai_analyses_scan_created;
            DROP INDEX IF EXISTS ix_ai_analyses_celery_task;

            ALTER TABLE ai_analyses
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_publishable_invariants,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_repair_attempts_bounds,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_content_hash_hex,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_config_hash_hex,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_input_fp_hex,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_coverage_status,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_validation_status,
                DROP CONSTRAINT IF EXISTS ck_ai_analyses_status,
                DROP COLUMN IF EXISTS cancelled_at,
                DROP COLUMN IF EXISTS started_at,
                DROP COLUMN IF EXISTS cancel_requested,
                DROP COLUMN IF EXISTS lease_expires_at,
                DROP COLUMN IF EXISTS worker_claim_id,
                DROP COLUMN IF EXISTS celery_task_id,
                DROP COLUMN IF EXISTS data_protection_envelope,
                DROP COLUMN IF EXISTS validation_report,
                DROP COLUMN IF EXISTS reference_snapshot,
                DROP COLUMN IF EXISTS versions_manifest,
                DROP COLUMN IF EXISTS repair_attempts_used,
                DROP COLUMN IF EXISTS publishable,
                DROP COLUMN IF EXISTS coverage_status,
                DROP COLUMN IF EXISTS validation_status,
                DROP COLUMN IF EXISTS content_hash,
                DROP COLUMN IF EXISTS effective_config_hash,
                DROP COLUMN IF EXISTS input_fingerprint,
                DROP COLUMN IF EXISTS provider_name,
                ALTER COLUMN status TYPE VARCHAR(50);
            """
        )
    )


def create_db3_rev2_schema(engine: Engine) -> None:
    """Creates the complete fresh DB3 Revision 2 schema inside an isolated test PostgreSQL database."""
    with engine.begin() as conn:
        assert_isolated_test_database(conn)
        target_metadata.create_all(bind=conn)
