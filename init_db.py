"""
Database Initialization & Enterprise Schema Migration for YemenScan.

Connects to PostgreSQL, executes non-destructive schema upgrades, quarantines
legacy fabricated enrichment metrics into audit snapshots without deleting data,
seeds official MITRE CWE / OWASP reference definitions, and optionally ingests
historical scan sessions from disk storage.

Usage:
    python init_db.py                     # Initialize schema, quarantine legacy data & seed settings
    python init_db.py --migrate-scans     # Ingest all historical disk scans
    python init_db.py --all               # Initialize, migrate schema & ingest scans
"""

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlalchemy import inspect as sa_inspect, text
from sqlalchemy.orm import Session

from database import Base, SessionLocal, engine
from models import (
    AuditLog,
    Targets,
    ScanSessions,
    Assets,
    VulnerabilityCatalog,
    FindingCVELink,
    VulnerabilityFindings,
    CWEDefinition,
    CISAKEVEntry,
    EnrichmentSyncMetadata,
    AIReports,
    SystemSettings,
    TemplateRepositoryVersion,
    NucleiTemplate,
)
from core.db_service import (
    ingest_scan_from_directory,
    get_or_set_system_setting,
)

from core.log_sanitizer import install_operational_log_sanitizer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("yemenscan.init_db")
install_operational_log_sanitizer(logger)


def _migrate_nuclei_templates_to_17_columns_pg(conn) -> None:
    """
    Preserves nuclei_templates.created_at inside policy_details.indexed_at
    before removing the extra 18th column to match the approved 17-column design.
    """
    has_created_at = conn.execute(text(
        "SELECT 1 FROM information_schema.columns "
        "WHERE table_schema = current_schema() "
        "AND table_name = 'nuclei_templates' "
        "AND column_name = 'created_at'"
    )).scalar()
    if not has_created_at:
        return

    conn.execute(text(
        "UPDATE nuclei_templates "
        "SET policy_details = jsonb_set("
        "    COALESCE(policy_details, '{}'::jsonb), "
        "    '{indexed_at}', "
        "    to_jsonb(created_at), "
        "    true"
        ") "
        "WHERE created_at IS NOT NULL "
        "AND NOT (COALESCE(policy_details, '{}'::jsonb) ? 'indexed_at')"
    ))

    unpreserved = conn.execute(text(
        "SELECT COUNT(*) FROM nuclei_templates "
        "WHERE created_at IS NOT NULL "
        "AND NOT (COALESCE(policy_details, '{}'::jsonb) ? 'indexed_at')"
    )).scalar_one()
    if unpreserved != 0:
        raise RuntimeError(
            f"Aborting nuclei_templates 17-column migration: {unpreserved} rows unpreserved"
        )

    conn.execute(text("ALTER TABLE nuclei_templates DROP COLUMN created_at;"))
    logger.info("Preserved created_at into policy_details.indexed_at and aligned nuclei_templates to 17 columns.")


def rollback_nuclei_templates_created_at_pg(conn) -> None:
    """Reversible rollback helper: restores nuclei_templates.created_at from policy_details.indexed_at."""
    conn.execute(text(
        "ALTER TABLE nuclei_templates "
        "ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITH TIME ZONE;"
    ))
    conn.execute(text(
        "UPDATE nuclei_templates "
        "SET created_at = COALESCE((policy_details->>'indexed_at')::timestamptz, NOW()) "
        "WHERE created_at IS NULL;"
    ))
    conn.execute(text(
        "ALTER TABLE nuclei_templates "
        "ALTER COLUMN created_at SET NOT NULL, "
        "ALTER COLUMN created_at SET DEFAULT NOW();"
    ))


def migrate_schema() -> bool:
    """
    Executes non-destructive schema migrations for PostgreSQL,
    ensuring newly added reference columns, provenance tables, and indexes exist
    without dropping historical scan findings or catalog records.
    """
    dialect = engine.dialect.name
    logger.info("Running schema migration for dialect: %s", dialect)

    if dialect == "postgresql":
        pg_migrations = [
            # Normalize legacy roles to the two-role model (admin, user) & enforce DB3-aligned role check
            "UPDATE users SET role = 'user' WHERE role NOT IN ('admin', 'user');",
            # IAM Phase 04: Profile persistence (full_name, updated_at) & atomic session revocation fence (auth_version)
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(255);",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW();",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_version INTEGER NOT NULL DEFAULT 1;",
            # IAM Phase 05 (IAM.5.1): Persistent, append-only immutable audit_logs table & PostgreSQL triggers
            """CREATE TABLE IF NOT EXISTS audit_logs (
                id SERIAL PRIMARY KEY,
                event_id VARCHAR(64) NOT NULL UNIQUE,
                created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
                category VARCHAR(40) NOT NULL,
                event_type VARCHAR(80) NOT NULL,
                severity VARCHAR(20) NOT NULL DEFAULT 'Info',
                actor_user_id INTEGER NULL,
                actor_username VARCHAR(120) NULL,
                actor_role VARCHAR(40) NULL,
                target_type VARCHAR(60) NULL,
                target_id VARCHAR(120) NULL,
                component VARCHAR(60) NOT NULL DEFAULT 'IAM',
                outcome VARCHAR(20) NOT NULL,
                summary VARCHAR(500) NOT NULL,
                ip_address VARCHAR(64) NULL,
                details JSONB NULL
            );""",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs (created_at DESC);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_category ON audit_logs (category);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_event_type ON audit_logs (event_type);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_outcome ON audit_logs (outcome);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_user_id ON audit_logs (actor_user_id);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_username ON audit_logs (actor_username);",
            """CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION 'audit_logs is append-only and immutable: % operations are strictly prohibited.', TG_OP;
            END;
            $$ LANGUAGE plpgsql;""",
            """DO $$ BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgname = 'trg_audit_logs_block_update_delete'
                      AND tgrelid = 'audit_logs'::regclass
                ) THEN
                    CREATE TRIGGER trg_audit_logs_block_update_delete
                    BEFORE UPDATE OR DELETE ON audit_logs
                    FOR EACH ROW EXECUTE FUNCTION prevent_audit_logs_mutation();
                END IF;
            END $$;""",
            """DO $$ BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgname = 'trg_audit_logs_block_truncate'
                      AND tgrelid = 'audit_logs'::regclass
                ) THEN
                    CREATE TRIGGER trg_audit_logs_block_truncate
                    BEFORE TRUNCATE ON audit_logs
                    FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_logs_mutation();
                END IF;
            END $$;""",
            """DO $$ BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'ck_users_role_valid' AND conrelid = 'users'::regclass
                ) THEN
                    ALTER TABLE users ADD CONSTRAINT ck_users_role_valid CHECK (role IN ('admin', 'user'));
                END IF;
            END $$;""",
            # Targets
            "ALTER TABLE targets ADD COLUMN IF NOT EXISTS organization VARCHAR(255);",
            "ALTER TABLE targets ADD COLUMN IF NOT EXISTS description TEXT;",
            "ALTER TABLE targets ADD COLUMN IF NOT EXISTS last_scanned_at TIMESTAMP WITH TIME ZONE;",
            "ALTER TABLE targets ADD COLUMN IF NOT EXISTS owner_id INTEGER REFERENCES users(id) ON DELETE RESTRICT;",
            # IAM.2.2 & IAM.2.8: Replace legacy global domain_name uniqueness with owner-scoped (owner_id, domain_name)
            "DROP INDEX IF EXISTS ix_targets_domain_name;",
            """DO $$ DECLARE
                c_name TEXT;
            BEGIN
                FOR c_name IN
                    SELECT con.conname
                    FROM pg_constraint con
                    JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = ANY(con.conkey)
                    WHERE con.conrelid = 'targets'::regclass
                      AND con.contype = 'u'
                      AND array_length(con.conkey, 1) = 1
                      AND att.attname = 'domain_name'
                LOOP
                    EXECUTE format('ALTER TABLE targets DROP CONSTRAINT IF EXISTS %I', c_name);
                END LOOP;
            END $$;""",
            "CREATE INDEX IF NOT EXISTS ix_targets_domain_name_lookup ON targets (domain_name);",
            "CREATE INDEX IF NOT EXISTS ix_targets_owner_id ON targets (owner_id);",
            """DO $$ BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'uq_targets_owner_domain' AND conrelid = 'targets'::regclass
                ) THEN
                    IF NOT EXISTS (
                        SELECT owner_id, domain_name FROM targets
                        WHERE owner_id IS NOT NULL
                        GROUP BY owner_id, domain_name HAVING COUNT(*) > 1
                    ) THEN
                        ALTER TABLE targets ADD CONSTRAINT uq_targets_owner_domain UNIQUE (owner_id, domain_name);
                    END IF;
                END IF;
            END $$;""",
            # ScanSessions
            "ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS current_stage VARCHAR(50);",
            "ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS progress INTEGER DEFAULT 0;",
            "ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS stats_summary JSONB;",
            "ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS execution_logs JSONB;",
            "ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS owner_id INTEGER REFERENCES users(id) ON DELETE RESTRICT;",
            "CREATE INDEX IF NOT EXISTS ix_scan_sessions_owner_id ON scan_sessions (owner_id);",
            "CREATE INDEX IF NOT EXISTS ix_scan_sessions_owner_started ON scan_sessions (owner_id, started_at DESC);",
            "CREATE INDEX IF NOT EXISTS ix_scan_sessions_status ON scan_sessions (status);",
            # IAM.2.8 (DB3-aligned): Tighten owner_id FKs to ON DELETE RESTRICT & NOT NULL once unowned rows are cleared
            """DO $$ BEGIN
                IF EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'targets_owner_id_fkey'
                      AND conrelid = 'targets'::regclass
                      AND confdeltype <> 'r'
                ) THEN
                    ALTER TABLE targets DROP CONSTRAINT targets_owner_id_fkey;
                    ALTER TABLE targets ADD CONSTRAINT targets_owner_id_fkey
                        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE RESTRICT;
                END IF;
            END $$;""",
            """DO $$ BEGIN
                IF EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'scan_sessions_owner_id_fkey'
                      AND conrelid = 'scan_sessions'::regclass
                      AND confdeltype <> 'r'
                ) THEN
                    ALTER TABLE scan_sessions DROP CONSTRAINT scan_sessions_owner_id_fkey;
                    ALTER TABLE scan_sessions ADD CONSTRAINT scan_sessions_owner_id_fkey
                        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE RESTRICT;
                END IF;
            END $$;""",
            """DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM targets WHERE owner_id IS NULL) THEN
                    ALTER TABLE targets ALTER COLUMN owner_id SET NOT NULL;
                END IF;
            END $$;""",
            """DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM scan_sessions WHERE owner_id IS NULL) THEN
                    ALTER TABLE scan_sessions ALTER COLUMN owner_id SET NOT NULL;
                END IF;
            END $$;""",
            # Assets
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS asset_type VARCHAR(50) DEFAULT 'web_service';",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS status_code INTEGER;",
            # VulnerabilityCatalog (Reference-Only Security Enrichment Extensions)
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS severity VARCHAR(20);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS reference_links JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_vector VARCHAR(255);",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN cvss_vector TYPE VARCHAR(255);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cve_ids JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cwe_ids JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cwe_status VARCHAR(30) NOT NULL DEFAULT 'UNAVAILABLE';",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS nvd_cwe_placeholders JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_version VARCHAR(10);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_severity VARCHAR(20);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_source VARCHAR(120);",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN cvss_source TYPE VARCHAR(120);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_source_type VARCHAR(50);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_reference_url VARCHAR(500);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_fetched_at TIMESTAMP WITH TIME ZONE;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_last_modified VARCHAR(60);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_status VARCHAR(30) NOT NULL DEFAULT 'UNAVAILABLE';",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cvss_assessments JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_api_category VARCHAR(255);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_2025_categories JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_2021_categories JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_api_2023_categories JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_mapping_version VARCHAR(120);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_mapping_source VARCHAR(160);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS owasp_status VARCHAR(30) NOT NULL DEFAULT 'UNAVAILABLE';",
            # Allow true tri-state (True / False / NULL) on is_cisa_kev
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS is_cisa_kev BOOLEAN;",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN is_cisa_kev DROP NOT NULL;",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN is_cisa_kev DROP DEFAULT;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS kev_status VARCHAR(30) NOT NULL DEFAULT 'NOT_APPLICABLE';",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS kev_checked_at TIMESTAMP WITH TIME ZONE;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cisa_kev_date_added VARCHAR(30);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cisa_kev_due_date VARCHAR(30);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS cisa_ransomware_use VARCHAR(50);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS epss_score DOUBLE PRECISION;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS epss_date VARCHAR(30);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS epss_status VARCHAR(30) NOT NULL DEFAULT 'NOT_APPLICABLE';",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS epss_fetched_at TIMESTAMP WITH TIME ZONE;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS risk_priority VARCHAR(100);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS vuln_status VARCHAR(50);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS is_disputed BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS enrichment_status VARCHAR(30) NOT NULL DEFAULT 'PENDING';",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN enrichment_status SET DEFAULT 'PENDING';",
            "ALTER TABLE system_settings ALTER COLUMN description TYPE TEXT;",
            "ALTER TABLE users ALTER COLUMN created_at SET DEFAULT NOW();",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS enrichment_source VARCHAR(160);",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN enrichment_source TYPE VARCHAR(160);",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS enrichment_error TEXT;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS source_provenance JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS legacy_audit_snapshot JSONB;",
            "ALTER TABLE vulnerability_catalog ADD COLUMN IF NOT EXISTS last_enriched_at TIMESTAMP WITH TIME ZONE;",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN cvss_vector TYPE VARCHAR(255);",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN cvss_source TYPE VARCHAR(120);",
            "ALTER TABLE vulnerability_catalog ALTER COLUMN enrichment_source TYPE VARCHAR(160);",
            # CWEDefinition Reference Table Extensions (zero default CVSS)
            """CREATE TABLE IF NOT EXISTS cwe_definitions (
                cwe_id VARCHAR(20) PRIMARY KEY,
                name VARCHAR(500) NOT NULL,
                description TEXT,
                abstraction VARCHAR(50),
                status VARCHAR(50),
                cwe_version VARCHAR(20),
                mapping_usage VARCHAR(50),
                mapping_rationale TEXT,
                owasp_2025 JSONB,
                owasp_2021 VARCHAR(120),
                owasp_2021_list JSONB,
                owasp_api_2023 VARCHAR(120),
                owasp_api_2023_list JSONB,
                remediation TEXT,
                parent_cwe_ids JSONB,
                source VARCHAR(50) NOT NULL DEFAULT 'mitre_cwe_official',
                source_url VARCHAR(500),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW() NOT NULL
            );""",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS cwe_version VARCHAR(20);",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS mapping_usage VARCHAR(50);",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS mapping_rationale TEXT;",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS owasp_2025 JSONB;",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS owasp_2021_list JSONB;",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS owasp_api_2023_list JSONB;",
            "ALTER TABLE cwe_definitions ADD COLUMN IF NOT EXISTS source_url VARCHAR(500);",
            # Remove deprecated default CVSS columns from legacy PG table (removed from CWEDefinition ORM)
            "ALTER TABLE cwe_definitions DROP COLUMN IF EXISTS default_cvss_score, DROP COLUMN IF EXISTS default_cvss_vector;",
            # CISAKEVEntry Atomic Mirror Table Extensions
            """CREATE TABLE IF NOT EXISTS cisa_kev_entries (
                cve_id VARCHAR(50) PRIMARY KEY,
                vendor_project VARCHAR(255),
                product VARCHAR(255),
                vulnerability_name VARCHAR(500),
                short_description TEXT,
                required_action TEXT,
                date_added VARCHAR(30),
                due_date VARCHAR(30),
                known_ransomware_campaign_use VARCHAR(50),
                cwe_ids JSONB,
                notes TEXT,
                catalog_version VARCHAR(50),
                date_released VARCHAR(30),
                source_url VARCHAR(500),
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                removed_at TIMESTAMP WITH TIME ZONE,
                synced_at TIMESTAMP WITH TIME ZONE DEFAULT NOW() NOT NULL
            );""",
            "ALTER TABLE cisa_kev_entries ADD COLUMN IF NOT EXISTS date_released VARCHAR(30);",
            "ALTER TABLE cisa_kev_entries ADD COLUMN IF NOT EXISTS source_url VARCHAR(500);",
            "ALTER TABLE cisa_kev_entries ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;",
            "ALTER TABLE cisa_kev_entries ADD COLUMN IF NOT EXISTS removed_at TIMESTAMP WITH TIME ZONE;",
            # EnrichmentSyncMetadata Table
            """CREATE TABLE IF NOT EXISTS enrichment_sync_metadata (
                source_name VARCHAR(80) PRIMARY KEY,
                source_url VARCHAR(500),
                source_version VARCHAR(80),
                source_published_at VARCHAR(60),
                last_successful_sync TIMESTAMP WITH TIME ZONE,
                last_attempt_at TIMESTAMP WITH TIME ZONE,
                record_count INTEGER,
                status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
                last_error TEXT,
                details JSONB
            );""",
            # FindingCVELink Multi-CVE Join Table
            """CREATE TABLE IF NOT EXISTS finding_cve_links (
                id SERIAL PRIMARY KEY,
                finding_id INTEGER NOT NULL REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
                catalog_id INTEGER NOT NULL REFERENCES vulnerability_catalog(id) ON DELETE CASCADE,
                cve_id VARCHAR(50) NOT NULL,
                is_primary BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW() NOT NULL,
                CONSTRAINT uq_finding_cve_links_finding_cve UNIQUE (finding_id, cve_id)
            );""",
            # VulnerabilityFindings Severity Separation Extensions
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS source VARCHAR(100) DEFAULT 'Vulnerability Engine';",
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS status VARCHAR(50) DEFAULT 'open';",
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS scanner_severity VARCHAR(20);",
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS effective_severity VARCHAR(20);",
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS severity_source VARCHAR(80);",
            "ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS is_api_context BOOLEAN NOT NULL DEFAULT FALSE;",
            # AIReports
            "ALTER TABLE ai_reports ADD COLUMN IF NOT EXISTS model_used VARCHAR(100);",
            "ALTER TABLE ai_reports ADD COLUMN IF NOT EXISTS report_metadata JSONB;",
            # SystemSettings
            "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS description TEXT;",
            "ALTER TABLE system_settings ALTER COLUMN description TYPE TEXT;",
            # TemplateRepositoryVersions
            """CREATE TABLE IF NOT EXISTS template_repository_versions (
                id VARCHAR(36) PRIMARY KEY,
                upstream_version VARCHAR(50) NOT NULL,
                upstream_commit VARCHAR(64) NOT NULL,
                repository_path VARCHAR(500) NOT NULL,
                snapshot_hash VARCHAR(64) NOT NULL,
                policy_version VARCHAR(50),
                status VARCHAR(20) NOT NULL DEFAULT 'staging' CHECK (status IN ('staging', 'active', 'retained', 'failed')),
                error_message TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW() NOT NULL,
                published_at TIMESTAMP WITH TIME ZONE
            );""",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_template_repo_single_active ON template_repository_versions (status) WHERE status = 'active';",
            "DROP INDEX IF EXISTS ix_template_repo_version_commit;",
            "DROP INDEX IF EXISTS ix_template_repo_version_hash;",
            # NucleiTemplates Catalog
            """CREATE TABLE IF NOT EXISTS nuclei_templates (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                repository_version_id VARCHAR(36) NOT NULL REFERENCES template_repository_versions(id) ON DELETE RESTRICT,
                template_id VARCHAR(255) NOT NULL,
                name VARCHAR(500),
                description TEXT,
                severity VARCHAR(20) NOT NULL DEFAULT 'unknown' CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical', 'unknown')),
                tags VARCHAR[] NOT NULL DEFAULT '{}',
                protocols VARCHAR[] NOT NULL DEFAULT '{}',
                cve_ids VARCHAR[] NOT NULL DEFAULT '{}',
                cwe_ids VARCHAR[] NOT NULL DEFAULT '{}',
                relative_path VARCHAR(500) NOT NULL,
                content_hash VARCHAR(64) NOT NULL CHECK (length(content_hash) = 64 AND content_hash ~ '^[0-9a-fA-F]{64}$'),
                security_status VARCHAR(20) NOT NULL DEFAULT 'ineligible' CHECK (security_status IN ('eligible', 'ineligible', 'conditional')),
                sequential_eligible BOOLEAN NOT NULL DEFAULT FALSE,
                independent_eligible BOOLEAN NOT NULL DEFAULT FALSE,
                metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                policy_details JSONB NOT NULL DEFAULT '{}'::jsonb,
                CONSTRAINT ck_nuclei_templates_ineligible_execution CHECK ((security_status = 'eligible') OR (sequential_eligible = FALSE AND independent_eligible = FALSE)),
                CONSTRAINT ck_nuclei_templates_path_safety CHECK (relative_path NOT LIKE '/%' AND relative_path NOT LIKE '\\%' AND relative_path NOT LIKE '..%' AND relative_path NOT LIKE '%/..%' AND relative_path NOT LIKE '%\\..%'),
                CONSTRAINT uq_nuclei_templates_repo_tid UNIQUE (repository_version_id, template_id),
                CONSTRAINT uq_nuclei_templates_repo_path UNIQUE (repository_version_id, relative_path)
            );""",
            "DROP INDEX IF EXISTS ix_nuclei_templates_repo_id;",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_template_id ON nuclei_templates (template_id);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_severity ON nuclei_templates (severity);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_repo_sev ON nuclei_templates (repository_version_id, severity);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_repo_status ON nuclei_templates (repository_version_id, security_status);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_tags_gin ON nuclei_templates USING gin (tags);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_protocols_gin ON nuclei_templates USING gin (protocols);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_cve_ids_gin ON nuclei_templates USING gin (cve_ids);",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_name_fts ON nuclei_templates USING gin (to_tsvector('english', COALESCE(name, '')));",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_seq_eligible ON nuclei_templates (repository_version_id) WHERE sequential_eligible = TRUE;",
            "CREATE INDEX IF NOT EXISTS ix_nuclei_templates_ind_eligible ON nuclei_templates (repository_version_id) WHERE independent_eligible = TRUE;",
            # Performance & Reference Enrichment Indexes (drop redundant/unused indexes)
            "CREATE INDEX IF NOT EXISTS ix_targets_owner_id ON targets (owner_id);",
            "CREATE INDEX IF NOT EXISTS ix_scan_sessions_owner_id ON scan_sessions (owner_id);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_findings_source ON vulnerability_findings (source);",
            "DROP INDEX IF EXISTS ix_vulnerability_findings_raw_gin;",
            "DROP INDEX IF EXISTS ix_cwe_definitions_owasp2021;",
            "DROP INDEX IF EXISTS ix_cisa_kev_entries_ransomware;",
            "DROP INDEX IF EXISTS ix_ai_reports_id;",
            "DROP INDEX IF EXISTS ix_assets_id;",
            "DROP INDEX IF EXISTS ix_audit_logs_id;",
            "DROP INDEX IF EXISTS ix_finding_cve_links_id;",
            "DROP INDEX IF EXISTS ix_scan_sessions_id;",
            "DROP INDEX IF EXISTS ix_system_settings_id;",
            "DROP INDEX IF EXISTS ix_targets_id;",
            "DROP INDEX IF EXISTS ix_users_id;",
            "DROP INDEX IF EXISTS ix_vulnerability_catalog_id;",
            "DROP INDEX IF EXISTS ix_vulnerability_findings_id;",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_is_cisa_kev ON vulnerability_catalog (is_cisa_kev);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_cvss_status ON vulnerability_catalog (cvss_status);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_enrichment_status ON vulnerability_catalog (enrichment_status);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_owasp_category ON vulnerability_catalog (owasp_category);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_refs_gin ON vulnerability_catalog USING gin (reference_links);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_cwe_ids_gin ON vulnerability_catalog USING gin (cwe_ids);",
            "CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_identity_key ON vulnerability_catalog ((source_provenance->>'catalog_identity_key')) WHERE cve_id IS NULL;",
            "CREATE INDEX IF NOT EXISTS ix_finding_cve_links_finding_id ON finding_cve_links (finding_id);",
            "CREATE INDEX IF NOT EXISTS ix_finding_cve_links_catalog_id ON finding_cve_links (catalog_id);",
            "CREATE INDEX IF NOT EXISTS ix_finding_cve_links_cve_id ON finding_cve_links (cve_id);",
            "CREATE INDEX IF NOT EXISTS ix_cisa_kev_entries_active ON cisa_kev_entries (is_active);",
            "CREATE INDEX IF NOT EXISTS ix_assets_asset_type ON assets (asset_type);",
            "CREATE INDEX IF NOT EXISTS ix_system_settings_key ON system_settings (key);",
            # Synchronize sequences after migrations/imports
            "SELECT setval(pg_get_serial_sequence('users', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM users HAVING pg_get_serial_sequence('users', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('targets', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM targets HAVING pg_get_serial_sequence('targets', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('scan_sessions', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM scan_sessions HAVING pg_get_serial_sequence('scan_sessions', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('assets', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM assets HAVING pg_get_serial_sequence('assets', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('vulnerability_catalog', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM vulnerability_catalog HAVING pg_get_serial_sequence('vulnerability_catalog', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('vulnerability_findings', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM vulnerability_findings HAVING pg_get_serial_sequence('vulnerability_findings', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('finding_cve_links', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM finding_cve_links HAVING pg_get_serial_sequence('finding_cve_links', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('ai_reports', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM ai_reports HAVING pg_get_serial_sequence('ai_reports', 'id') IS NOT NULL;",
            "SELECT setval(pg_get_serial_sequence('system_settings', 'id'), COALESCE(max(id), 1), max(id) IS NOT NULL) FROM system_settings HAVING pg_get_serial_sequence('system_settings', 'id') IS NOT NULL;",
        ]

        with engine.begin() as conn:
            for idx, stmt in enumerate(pg_migrations, start=1):
                try:
                    with conn.begin_nested():
                        conn.execute(text(stmt))
                except Exception as ex:
                    raise RuntimeError(
                        f"PostgreSQL migration failed at statement #{idx}: "
                        f"{stmt.strip()[:160]} -> {ex}"
                    ) from ex

            _migrate_nuclei_templates_to_17_columns_pg(conn)
            _verify_pg_schema(conn)

        logger.info("PostgreSQL schema migration and verification completed successfully.")
        return True

    raise RuntimeError(f"Unsupported database dialect '{dialect}'. YemenScan requires PostgreSQL.")


def _verify_pg_schema(conn) -> None:
    """
    Fail-closed post-migration schema verification against Base.metadata.
    Ensures every ORM table, column, and key index exists in PostgreSQL.
    """
    insp = sa_inspect(conn)
    schema = conn.execute(text("SELECT current_schema()")).scalar() or "public"
    existing_tables = set(insp.get_table_names(schema=schema))

    missing_tables = sorted(set(Base.metadata.tables.keys()) - existing_tables)
    if missing_tables:
        raise RuntimeError(f"Post-migration missing tables: {missing_tables}")

    missing_columns: Dict[str, List[str]] = {}
    missing_indexes: Dict[str, List[str]] = {}

    for table_name, table_obj in Base.metadata.tables.items():
        db_cols = {c["name"] for c in insp.get_columns(table_name, schema=schema)}
        expected_cols = {c.name for c in table_obj.columns}
        diff_cols = sorted(expected_cols - db_cols)
        if diff_cols:
            missing_columns[table_name] = diff_cols

        db_indexes = {ix["name"] for ix in insp.get_indexes(table_name, schema=schema) if ix.get("name")}
        db_uqs = {uq["name"] for uq in insp.get_unique_constraints(table_name, schema=schema) if uq.get("name")}
        expected_indexes = {ix.name for ix in table_obj.indexes if ix.name}
        diff_idx = sorted(expected_indexes - db_indexes - db_uqs)
        if diff_idx:
            missing_indexes[table_name] = diff_idx

    if missing_columns or missing_indexes:
        raise RuntimeError(
            f"Post-migration schema verification failed: "
            f"missing_columns={missing_columns}, missing_indexes={missing_indexes}"
        )

    nuclei_cols = [c["name"] for c in insp.get_columns("nuclei_templates", schema=schema)]
    if len(nuclei_cols) != 17 or "created_at" in nuclei_cols:
        raise RuntimeError(
            f"nuclei_templates schema invariant violated: expected 17 columns without created_at, found {len(nuclei_cols)}"
        )


def audit_and_quarantine_legacy_catalog(db: Session) -> Dict[str, int]:
    """
    Non-destructively audits existing `vulnerability_catalog` and `vulnerability_findings`
    rows to isolate legacy fabricated CVSS scores, default vectors, custom P1-P5
    `risk_priority` values, and prohibited/guessed CWE mappings (e.g. CWE-16 on WAF
    banners or CWE-200 on robots.txt) into `legacy_audit_snapshot`.

    NEVER deletes any finding or catalog record; preserves full historical audit trail.
    Idempotent across repeated executions.
    """
    from core.cwe_owasp_kb import get_cwe_mapping_assessment, resolve_owasp_for_cwes
    from core.cvss_validator import (
        normalize_scanner_severity,
        normalize_wapiti_level,
        resolve_effective_severity,
    )

    stats = {
        "catalog_rows_audited": 0,
        "non_cve_rows_quarantined": 0,
        "cve_rows_quarantined": 0,
        "synthetic_test_cves_quarantined": 0,
        "findings_backfilled": 0,
        "findings_severity_repaired": 0,
        "wapiti_findings_verified_against_raw": 0,
        "wapiti_findings_repaired_from_raw": 0,
        "wapiti_unverifiable_no_raw_evidence": 0,
        "wapiti_unverifiable_ambiguous": 0,
        "scan_stats_refreshed": 0,
        "cve_links_backfilled": 0,
    }
    now_iso = datetime.now(timezone.utc).isoformat()
    _SYNTHETIC_TEST_CVES = {"CVE-2023-45678", "CVE-2024-99999"}

    rows = db.query(VulnerabilityCatalog).all()
    for row in rows:
        stats["catalog_rows_audited"] += 1
        title_low = (row.title or "").lower()

        if not row.cve_id:
            # Non-CVE catalog record: official CVSS/EPSS/KEV MUST NOT be fabricated
            # Also quarantine legacy unverified Wapiti header/cookie CWEs and Discouraged Pillar CWE-693
            is_unverified_wapiti_cwe = (
                (row.cwe_id == "CWE-1021" and "clickjacking protection" in title_low)
                or (row.cwe_id in ("CWE-1004", "CWE-614") and "insecure cookie flag" in title_low)
                or (row.cwe_id == "CWE-319" and title_low == "unencrypted channels")
                or (row.cwe_id == "CWE-693" and any(k in title_low for k in ("header", "csp", "hsts", "mime type confusion", "content security policy", "strict transport security")))
            )
            has_legacy_pollution = (
                row.cvss_score is not None
                or row.cvss_vector is not None
                or row.risk_priority is not None
                or row.is_cisa_kev is not None
                or row.epss_score is not None
                or row.cwe_id == "CWE-16"
                or is_unverified_wapiti_cwe
                or (row.cwe_id == "CWE-200" and any(k in title_low for k in ("robots.txt", "security.txt", "waf", "cloudflare")))
                or row.owasp_2025_categories is None
            )
            if has_legacy_pollution:
                if row.legacy_audit_snapshot is None:
                    row.legacy_audit_snapshot = {
                        "quarantined_at": now_iso,
                        "reason": "legacy_non_cve_reference_cleanup",
                        "previous_cvss_score": row.cvss_score,
                        "previous_cvss_vector": row.cvss_vector,
                        "previous_cvss_source": row.cvss_source,
                        "previous_cwe_id": row.cwe_id,
                        "previous_owasp_category": row.owasp_category,
                        "previous_owasp_api_category": row.owasp_api_category,
                        "previous_is_cisa_kev": row.is_cisa_kev,
                        "previous_epss_score": row.epss_score,
                        "previous_risk_priority": row.risk_priority,
                        "previous_enrichment_status": row.enrichment_status,
                    }

                row.cvss_score = None
                row.cvss_vector = None
                row.cvss_version = None
                row.cvss_severity = None
                row.cvss_source = None
                row.cvss_source_type = None
                row.cvss_status = "UNAVAILABLE"
                row.cvss_assessments = []
                row.is_cisa_kev = None
                row.kev_status = "NOT_APPLICABLE"
                row.cisa_kev_date_added = None
                row.cisa_kev_due_date = None
                row.cisa_ransomware_use = None
                row.epss_score = None
                row.epss_percentile = None
                row.epss_date = None
                row.epss_status = "NOT_APPLICABLE"
                row.risk_priority = None

                # Quarantine prohibited CWE-16, discouraged pillar CWE-693 / unverified Wapiti header/cookie CWEs,
                # or heuristic CWE-200 on benign/informational probes
                if (
                    row.cwe_id == "CWE-16"
                    or is_unverified_wapiti_cwe
                    or any(k in title_low for k in ("robots.txt", "security.txt", "waf", "cloudflare firewall", "reverse proxy shield"))
                ):
                    row.cwe_id = None
                    row.cwe_ids = []
                    row.cwe_status = "UNAVAILABLE"
                elif row.cwe_id:
                    cwe_check = get_cwe_mapping_assessment(row.cwe_id)
                    if cwe_check.get("is_prohibited_or_discouraged") and cwe_check.get("status") == "Obsolete":
                        row.cwe_id = None
                        row.cwe_ids = []
                        row.cwe_status = "UNAVAILABLE"
                    else:
                        row.cwe_status = "VERIFIED" if cwe_check.get("known") else "UNAVAILABLE"
                else:
                    row.cwe_status = "UNAVAILABLE"

                # Re-resolve OWASP strictly from official reconciled OWASP 2025/2021 lists
                ow = resolve_owasp_for_cwes(
                    row.cwe_ids or ([row.cwe_id] if row.cwe_id else []),
                    is_api_context=False,
                )
                row.owasp_2025_categories = ow["owasp_2025_categories"]
                row.owasp_2021_categories = ow["owasp_2021_categories"]
                row.owasp_api_2023_categories = []
                row.owasp_category = ow["owasp_primary"]
                row.owasp_api_category = None
                row.owasp_mapping_version = ow["owasp_mapping_version"]
                row.owasp_mapping_source = ow["owasp_mapping_source"]
                row.owasp_status = ow["owasp_status"]
                row.enrichment_status = "NOT_APPLICABLE"
                stats["non_cve_rows_quarantined"] += 1
        elif str(row.cve_id).strip().upper() in _SYNTHETIC_TEST_CVES:
            # Isolate legacy synthetic test CVE records from operational catalog without deleting evidence
            if row.enrichment_status != "QUARANTINED_TEST":
                snap = dict(row.legacy_audit_snapshot or {})
                snap.update({
                    "quarantined_test_at": now_iso,
                    "reason": "synthetic_test_cve_isolated_from_operational_catalog",
                    "previous_enrichment_status": row.enrichment_status,
                })
                row.legacy_audit_snapshot = snap
                row.enrichment_status = "QUARANTINED_TEST"
                row.cvss_status = "NOT_APPLICABLE"
                row.epss_status = "NOT_APPLICABLE"
                row.kev_status = "NOT_APPLICABLE"
                row.risk_priority = None
                stats["synthetic_test_cves_quarantined"] += 1
        else:
            # CVE catalog record: quarantine unverified/legacy scores lacking official source provenance
            unverified_legacy_cvss = (
                row.cvss_score is not None
                and (not row.cvss_source or row.cvss_source in ("scanner_score", "cwe_baseline", "wapiti_cwe_baseline", "nuclei_template_vector"))
            )
            needs_cleanup = (
                unverified_legacy_cvss
                or row.risk_priority is not None
                or (row.enrichment_status or "").lower() == "pending"
            )
            if needs_cleanup:
                if row.legacy_audit_snapshot is None and (unverified_legacy_cvss or row.risk_priority is not None):
                    row.legacy_audit_snapshot = {
                        "quarantined_at": now_iso,
                        "reason": "legacy_unverified_cve_metrics_quarantine",
                        "previous_cvss_score": row.cvss_score,
                        "previous_cvss_vector": row.cvss_vector,
                        "previous_cvss_source": row.cvss_source,
                        "previous_is_cisa_kev": row.is_cisa_kev,
                        "previous_epss_score": row.epss_score,
                        "previous_risk_priority": row.risk_priority,
                        "previous_enrichment_status": row.enrichment_status,
                    }
                row.risk_priority = None
                if unverified_legacy_cvss:
                    row.cvss_score = None
                    row.cvss_vector = None
                    row.cvss_version = None
                    row.cvss_severity = None
                    row.cvss_source = None
                    row.cvss_source_type = None
                    row.cvss_status = "PENDING"
                    row.enrichment_status = "PENDING"
                elif (row.enrichment_status or "").lower() == "pending":
                    row.enrichment_status = "PENDING"
                    if row.cvss_score is None:
                        row.cvss_status = "PENDING"
                if row.kev_checked_at is None:
                    row.is_cisa_kev = None
                    row.kev_status = "PENDING"
                if row.epss_fetched_at is None and row.epss_score is None:
                    row.epss_status = "PENDING"
                stats["cve_rows_quarantined"] += 1

    # Helper: recover authentic scanner severity STRICTLY from trusted raw tool outputs on disk
    # (NEVER from previously inflated `vulnerability_findings.severity` columns).
    import json as _json
    from urllib.parse import urlparse as _urlparse

    scans_root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scans")
    _disk_cache: Dict[str, Dict[str, Any]] = {}

    def _load_disk_raw(scan_id_val: str) -> Dict[str, Any]:
        """Read-only loader: returns {'wapiti': [occurrence dicts], 'nuclei': {key: SEVERITY}}."""
        if scan_id_val in _disk_cache:
            return _disk_cache[scan_id_val]
        result: Dict[str, Any] = {"wapiti": [], "wapiti_found": False, "nuclei": {}}
        sdir = os.path.join(scans_root, str(scan_id_val or ""))
        if os.path.isdir(sdir):
            for rel in (os.path.join("raw_evidence", "wapiti_raw.json"), "wapiti_raw.json"):
                wap_path = os.path.join(sdir, rel)
                if os.path.isfile(wap_path):
                    try:
                        with open(wap_path, "r", encoding="utf-8", errors="replace") as fh:
                            wdata = _json.load(fh)
                        result["wapiti_found"] = True
                        for bucket in ("vulnerabilities", "anomalies", "additionals"):
                            bmap = wdata.get(bucket) or {}
                            if not isinstance(bmap, dict):
                                continue
                            for cat_name, occs in bmap.items():
                                if not isinstance(occs, list):
                                    continue
                                for occ in occs:
                                    if not isinstance(occ, dict):
                                        continue
                                    lvl, sev = normalize_wapiti_level(occ.get("level"))
                                    result["wapiti"].append({
                                        "category": str(cat_name).strip(),
                                        "path": str(occ.get("path") or "").strip(),
                                        "parameter": str(occ.get("parameter") or "").strip(),
                                        "level": lvl,
                                        "severity": sev,
                                        "source_file": rel,
                                    })
                        break
                    except Exception:
                        pass
            for rel in (os.path.join("raw_evidence", "nuclei_raw.jsonl"), "nuclei_raw.jsonl"):
                nuc_path = os.path.join(sdir, rel)
                if os.path.isfile(nuc_path):
                    try:
                        with open(nuc_path, "r", encoding="utf-8", errors="replace") as fh:
                            for line in fh:
                                line = line.strip()
                                if not line:
                                    continue
                                rec = _json.loads(line)
                                info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
                                sev = info.get("severity")
                                tid = str(rec.get("template-id") or "").strip().lower()
                                name = str(info.get("name") or "").strip().lower()
                                if sev:
                                    norm_s = normalize_scanner_severity(sev)
                                    if tid:
                                        result["nuclei"][tid] = norm_s
                                    if name:
                                        result["nuclei"][name] = norm_s
                        break
                    except Exception:
                        pass
        _disk_cache[scan_id_val] = result
        return result

    def _norm_path(p: Any) -> str:
        p = str(p or "").strip()
        if "://" in p:
            p = _urlparse(p).path
        return p.rstrip("/") or "/"

    def _wapiti_raw_match(f_row, raw_dict):
        """Returns (status, level, severity, source_file); status in verified/ambiguous/none."""
        li = raw_dict.get("wapiti_level")
        if isinstance(li, int) and not isinstance(li, bool):
            lvl, sev = normalize_wapiti_level(li)
            if lvl is not None:
                return "verified", lvl, sev, "raw_output.wapiti_level"
        disk = _load_disk_raw(f_row.scan_id)
        if not disk["wapiti_found"]:
            return "none", None, None, None
        category = str(raw_dict.get("wapiti_category") or raw_dict.get("source_rule") or "").strip()
        ev = raw_dict.get("source_evidence") if isinstance(raw_dict.get("source_evidence"), dict) else {}
        path = _norm_path(ev.get("path") or f_row.affected_url or raw_dict.get("url"))
        param = str(ev.get("parameter") or "").strip()
        if not category:
            return "none", None, None, None
        cands = [
            o for o in disk["wapiti"]
            if o["category"].lower() == category.lower() and _norm_path(o["path"]) == path
        ]
        if param:
            narrowed = [o for o in cands if o["parameter"] == param]
            cands = narrowed or cands
        if not cands:
            return "none", None, None, None
        levels = {o["level"] for o in cands}
        if len(levels) != 1 or None in levels:
            return "ambiguous", None, None, None
        lvl = next(iter(levels))
        return "verified", lvl, cands[0]["severity"], cands[0]["source_file"]

    # Backfill / repair scanner_severity & effective_severity & FindingCVELink on existing findings
    findings = db.query(VulnerabilityFindings).all()
    existing_links = {
        (lnk.finding_id, lnk.cve_id)
        for lnk in db.query(FindingCVELink).all()
    }
    catalog_by_id = {c.id: c for c in rows}
    for f in findings:
        raw = f.raw_output if isinstance(f.raw_output, dict) else {}
        info_obj = raw.get("info") if isinstance(raw.get("info"), dict) else {}
        is_wapiti = "wapiti" in str(f.source or "").lower()
        cat = catalog_by_id.get(f.catalog_id)

        recovered_sev = None
        if is_wapiti:
            status, w_lvl, w_sev, w_src = _wapiti_raw_match(f, raw)
            if status == "verified":
                recovered_sev = w_sev
                stats["wapiti_findings_verified_against_raw"] += 1
                prev_sev = f.scanner_severity
                if prev_sev and prev_sev != w_sev:
                    history = list(raw.get("severity_audit_history") or [])
                    history.append({
                        "repaired_at": now_iso,
                        "reason": "restore_official_wapiti_3.3.2_level_mapping",
                        "previous_scanner_severity": prev_sev,
                        "previous_effective_severity": f.effective_severity,
                        "repaired_scanner_severity": w_sev,
                        "recovered_wapiti_level": w_lvl,
                        "evidence_source": w_src,
                    })
                    raw = {**raw, "severity_audit_history": history}
                    stats["wapiti_findings_repaired_from_raw"] += 1
                if raw.get("wapiti_level") != w_lvl or raw.get("scanner_severity") != w_sev:
                    raw = {
                        **raw,
                        "wapiti_level": w_lvl,
                        "scanner_severity": w_sev,
                        "source_severity": w_sev,
                        "severity": w_sev,
                    }
                f.raw_output = raw
            elif status == "ambiguous":
                stats["wapiti_unverifiable_ambiguous"] += 1
            else:
                stats["wapiti_unverifiable_no_raw_evidence"] += 1
        else:
            raw_orig_sev = (
                raw.get("source_severity")
                or raw.get("severity")
                or info_obj.get("severity")
            )
            recovered_sev = normalize_scanner_severity(raw_orig_sev) if raw_orig_sev else None
            if not recovered_sev or recovered_sev == "UNKNOWN":
                disk_map = _load_disk_raw(f.scan_id)["nuclei"]
                for lookup_key in (
                    str(raw.get("source_rule") or "").strip().lower(),
                    str(raw.get("template_id") or raw.get("id") or "").strip().lower(),
                    str(raw.get("title") or (cat.title if cat else "") or "").strip().lower(),
                ):
                    if lookup_key and lookup_key in disk_map:
                        recovered_sev = disk_map[lookup_key]
                        break
            if not recovered_sev:
                recovered_sev = "UNKNOWN"

        if not f.scanner_severity:
            f.scanner_severity = recovered_sev or "UNKNOWN"
            stats["findings_backfilled"] += 1
        elif recovered_sev and recovered_sev != "UNKNOWN" and f.scanner_severity != recovered_sev:
            f.scanner_severity = recovered_sev
            stats["findings_severity_repaired"] += 1

        prov_cvss = (cat.source_provenance or {}).get("cvss", {}) if cat and isinstance(cat.source_provenance, dict) else {}
        eff = resolve_effective_severity(
            scanner_severity=f.scanner_severity,
            tool_source=f.source,
            cvss_status=cat.cvss_status if (cat and cat.cve_id) else None,
            cvss_severity=cat.cvss_severity if (cat and cat.cve_id) else None,
            cvss_version=cat.cvss_version if cat else None,
            cvss_source=cat.cvss_source if cat else None,
            has_internal_conflict=bool(prov_cvss.get("has_internal_conflict", False)),
        )
        f.effective_severity = eff["effective_severity"]
        compat = eff["effective_severity"].lower()
        f.severity = "info" if compat == "informational" else compat
        f.severity_source = eff["severity_source"]

        if cat and cat.cve_id and (f.id, cat.cve_id) not in existing_links:
            db.add(FindingCVELink(
                finding_id=f.id,
                catalog_id=cat.id,
                cve_id=cat.cve_id,
                is_primary=True,
            ))
            existing_links.add((f.id, cat.cve_id))
            stats["cve_links_backfilled"] += 1

    db.commit()

    # Refresh operational stats_summary (excludes QUARANTINED_TEST) on every scan having findings
    from core.vuln_normalizer import compute_scan_stats_from_db

    scan_ids = {f.scan_id for f in findings if f.scan_id}
    for sid in scan_ids:
        sess = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
        if not sess:
            continue
        op = compute_scan_stats_from_db(db, sid)
        summary = dict(sess.stats_summary or {})
        summary.update(op)
        summary["total_vulnerabilities"] = op["vulnerability_count"]
        sess.stats_summary = summary
        stats["scan_stats_refreshed"] += 1
    db.commit()
    logger.info("Legacy enrichment audit & quarantine complete: %s", stats)
    return stats


def seed_system_settings(db: Session) -> None:
    """
    Ensures core system settings are initialized in the database.
    """
    defaults = [
        ("app_name", "YemenScan Cyber Security Platform", "Name of the security platform"),
        ("version", "2.0.0", "Current system version"),
        ("max_concurrent_scans", "3", "Maximum number of parallel scan pipelines"),
        ("subdomain_concurrency", "100", "Default concurrency rate for subfinder/amass"),
        ("default_scan_mode", "full", "Default scan mode: surface, fast, full, or nuclei_only"),
    ]

    for key, val, desc in defaults:
        get_or_set_system_setting(db, key, default_value=val, description=desc)

    logger.info("System settings seeded and verified (%d entries).", len(defaults))


def init_database() -> bool:
    """
    Initializes database schema, executes non-destructive migrations, audits and
    quarantines legacy fabricated metrics, and seeds official MITRE CWE definitions.
    """
    try:
        logger.info("Connecting to database: %s", engine.url)
        logger.info("Creating base database tables if they do not exist...")

        Base.metadata.create_all(bind=engine)
        migrate_schema()

        with SessionLocal() as session:
            seed_system_settings(session)
            from core.enrichment_service import seed_cwe_definitions_to_db
            cwe_count = seed_cwe_definitions_to_db(session)
            logger.info("Seeded/verified %d official MITRE CWE v4.21 definitions in PostgreSQL.", cwe_count)

            audit_stats = audit_and_quarantine_legacy_catalog(session)
            logger.info("Legacy catalog quarantine stats: %s", audit_stats)

        logger.info("Verified all YemenScan database tables:")
        for table_name in Base.metadata.tables.keys():
            logger.info("  - Table: %s", table_name)

        logger.info("Database initialization completed successfully.")
        return True

    except Exception as exc:
        logger.error("Failed to initialize database: %s", exc, exc_info=True)
        return False


def migrate_scans_from_disk(force: bool = False) -> Dict[str, int]:
    """
    Scans the local 'scans/' directory and ingests all historical scan sessions
    into the database.
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    scans_dir = os.path.join(base_dir, "scans")

    if not os.path.exists(scans_dir):
        logger.warning("Scans directory not found: %s", scans_dir)
        return {"scans_processed": 0, "errors": 0}

    logger.info("Scanning historical scans directory: %s", scans_dir)
    scan_entries = [
        d for d in os.listdir(scans_dir)
        if os.path.isdir(os.path.join(scans_dir, d)) and d.startswith("scan_")
    ]
    scan_entries.sort()

    stats = {
        "total_scans_on_disk": len(scan_entries),
        "newly_ingested": 0,
        "already_existing": 0,
        "errors": 0,
    }

    with SessionLocal() as db:
        for idx, scan_id in enumerate(scan_entries, start=1):
            session_dir = os.path.join(scans_dir, scan_id)
            try:
                existing = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                if existing and not force:
                    stats["already_existing"] += 1
                    continue

                logger.info("[%d/%d] Ingesting scan: %s", idx, len(scan_entries), scan_id)
                ingest_scan_from_directory(db, scan_id=scan_id, session_dir=session_dir)
                stats["newly_ingested"] += 1

            except Exception as exc:
                stats["errors"] += 1
                logger.error("Error ingesting scan %s: %s", scan_id, exc)

    return stats


def main():
    parser = argparse.ArgumentParser(
        description="YemenScan PostgreSQL Database Initializer & Migration Manager"
    )
    parser.add_argument("--migrate-scans", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--all", action="store_true")

    args = parser.parse_args()
    success = init_database()
    if not success:
        sys.exit(1)

    if args.migrate_scans or args.all:
        migrate_scans_from_disk(force=args.force)


if __name__ == "__main__":
    main()
