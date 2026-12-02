# YemenScan — DB.1–DB.2 Design Alignment Summary, Storage Contract & DB.3 Migration Plan

- **Branch / Commit Baseline**: `feature/nuclei-independent-integration` (`82281cf`)
- **Scope Completed**: `DB.1` (Design Alignment & Transition Plan) + `DB.2` (Isolated 14-Entity / 130-Attribute Schema Implementation & Isolated PostgreSQL Verification)
- **Live Environment Status**: **0 edits** to live tables (`yemenscan_db`), active legacy ORM models, `Phase 7.2/7.3` catalog files, `routers/`, `core/`, `init_db.py`, `database.py`, or `docker-compose.yml`.

---

## 1. Decisions Adopted & Structural Contracts Locked in DB.1–DB.2

1. **ID & Foreign-Key Type Alignment**:
   - Preserved existing live PK types without mutation:
     - `users.id`: **`INTEGER`** -> `scan_jobs.user_id` is **`INTEGER`** (`NOT NULL`).
     - `template_repository_versions.id`: **`VARCHAR(36)`** -> `scan_jobs.repository_version_id` is **`VARCHAR(36)`** (`NULLABLE` when Nuclei is not used).
     - `nuclei_templates.id`: **`UUID`** -> `finding_sources.nuclei_template_id` is **`UUID`** (`NULLABLE` for Wapiti/non-Nuclei tools).
   - New core entities (`scan_jobs`, `scan_stages`, `scan_artifacts`, `assets`, `findings`, `finding_sources`, `security_references`, `ai_analyses`, `reports`) use native PostgreSQL **`UUID`** PKs, with composite PKs on `asset_relationships` and `finding_references`.
2. **Isolated Target `users` Model vs. Live Authentication**:
   - The isolated target model (`TargetUser` in `models/target_schema.py`) implements the exact **9 approved attributes** (no `email` column) to preserve the 14-entity / 130-attribute contract.
   - Live `models/user.py` and `routers/auth.py` remain untouched so live authentication (`User.email`, `hashed_password`, `is_active`, roles `admin/analyst/viewer`, JWT) continues working without interruption.
   - Resolving `email` retention vs. auth payload convergence and transitioning target roles (`User`, `System Administrator`) + `encryption_metadata` backfill are explicitly deferred to **DB.3**.
3. **CHECK Constraints & Unified Sequential Mode**:
   - Confirmed CHECK constraints applied: `reports.status IN ('created', 'scheduled', 'running', 'completed', 'failed')`, `reports` completion integrity (`file_path`, valid 64-hex `content_hash`, and `completed_at` mandatory at `completed`), plus catalog repository/template constraints.
   - Pending engine-driven status/mode enums remain flexible `VARCHAR` in `DB.2` without guessing legacy terms; final enum CHECKs will be locked after scan engine completion before DB.3 convergence.
   - Per team decision, **`Safe` and `Deep` sequential scan levels are removed** in favor of a **single unified Sequential Scanning mode**, alongside **Independent Scanning** (`scan_jobs.scan_mode`).
4. **Mandatory `findings.asset_id` (`NOT NULL`) + `Root Target Asset`**:
   - Every finding requires a non-null `asset_id` pointing to `assets(id, scan_id)` in the exact same `scan_id`.
   - General target-wide findings anchor to a `Root Target Asset` row (`asset_type='root_target'`) created inside `assets` for that scan.
5. **Preserved Tables & Deferred Catalog Cleanup**:
   - `template_repository_versions` (`v10.5.1`, `staging`) and `nuclei_templates` (`13,897` rows) remain completely untouched.
   - Resolving the live `ck_nuclei_templates_content_hash` regex deviation (`^[0-9a-fA-F]{64}$` in `init_db.py:196` vs length-only in `models/template_catalog.py:158`) and dropping the 3 duplicate B-tree indexes (`ix_template_repo_version_commit`, `ix_template_repo_version_hash`, `ix_nuclei_templates_repo_id`) are scheduled for **DB.3** with Phase 7.3 coordination.

---

## 2. Storage Contract Documented for Phase 7.3 & Post-DB.2 Integration

Before connecting execution workers or APIs in later phases, producers/consumers must exchange the following normalized fields without bypassing PostgreSQL ownership/isolation:
- **Scan Header (`scan_jobs`)**: `scan_id` (`UUID`), `user_id` (`INTEGER NOT NULL`), unified `scan_mode` (`sequential` / `independent`), `target`, `target_type`, `repository_version_id` (`VARCHAR(36)` pinned to active catalog version whenever Nuclei runs, `NULL` otherwise), Celery `task_id`, `configuration` (JSONB), lifecycle timestamps.
- **Stage Execution (`scan_stages`)**: `scan_id`, `stage_name`, `tool_name`, `execution_order`, `attempt_count`, `execution_summary`, `error_details`.
- **Artifact Provenance (`scan_artifacts`)**: `scan_id`, optional `stage_id`, `artifact_type`, normalized relative `file_path` (under `SCANS_DIR`), `file_format`, `file_size_bytes`, 64-hex SHA-256 `content_hash`, `attempt_number`.
- **Assets (`assets` + `asset_relationships`)**: Register `Root Target Asset` per scan (`discovered_stage_id=NULL`), record discovered subdomains/ports/web/API assets linked to `discovered_stage_id`, and emit intra-scan topology edges (`asset_relationships`).
- **Findings & Provenance (`findings`, `finding_sources`, `security_references`, `finding_references`)**: Deterministic per-scan `finding_key`, non-null `asset_id` (specific or Root Target Asset), `finding_sources` referencing `artifact_id` and/or `nuclei_templates.id` (nullable for Wapiti), and normalized CVE/CWE/OWASP entries.
- **Docker Infrastructure Note (For Separate Coordinated Action)**: Mount `./storage:/app/storage` across `web` and `worker` in `docker-compose.yml` so repository snapshot `v10.5.1` is not lost on container recreation. *(Not modified here.)*

---

## 3. DB.3 Implementation, Alembic Migration & Rollback Plan (Not Executed Here)

### A. Pre-Migration Backup & Cleanup (Requires Team Approval)
1. **PostgreSQL Backup**: Take a full logical dump of `yemenscan_db` (`pg_dump -Fc`) preserving `users`, `system_settings`, `template_repository_versions`, and `nuclei_templates`.
2. **Legacy Test Scans**: Keep old disk artifacts (`scans/`) and the 15 legacy unowned `scan_sessions` / `targets` untouched until team performs manual approval/cleanup — **do NOT auto-migrate test runs or assign synthetic default owners**.

### B. Alembic Introduction & DDL Review Sequence
1. Add `alembic` (and later `cryptography` when encryption phase begins) to `requirements.txt`; initialize `alembic/` targeting PostgreSQL explicitly and remove silent SQLite fallback in `database.py` for non-test environments.
2. Disable `Base.metadata.create_all(bind=engine)` from runtime `main.py:on_startup()` once Alembic manages DDL revisions (`init_db.py` converts to seed/verification only).
3. **Revision 1 — Catalog Hygiene & User Schema Extension (Coordinated)**:
   - Align `models/template_catalog.py` CHECK constraint `ck_nuclei_templates_content_hash` (`^[0-9a-fA-F]{64}$`) with PostgreSQL DDL (`VALIDATE CONSTRAINT` on existing 13,897 rows).
   - Drop redundant catalog B-tree indexes (`ix_template_repo_version_commit`, `ix_template_repo_version_hash`, `ix_nuclei_templates_repo_id`) + redundant `ix_*_id` indexes.
   - Extend live `users` table cleanly (`ADD COLUMN full_name`, `updated_at`, `encryption_metadata JSONB NULL`, map `status` / `password_hash`, and decide on keeping `email` for auth uniqueness).
   - Keep `system_settings`, active user accounts, and `template_repository_versions` / `nuclei_templates` data 100% intact.
4. **Revision 2 — Target Scan/Asset/Finding/Report Tables**:
   - Create `scan_jobs`, `scan_stages`, `scan_artifacts`, `asset_relationships`, `findings`, `finding_sources`, `security_references`, `finding_references`, `ai_analyses`, `reports`, and migrate/cut over `assets` -> target 9-column `assets` after verifying dual-read/service readiness (or rename legacy `assets`, `targets`, `scan_sessions`, `vulnerability_catalog`, `vulnerability_findings`, `ai_reports` with `_legacy` suffix during verified cutover before final drop so no permanent dual source of truth remains).
5. **Revision 3 — Service Cutover, Auth & Encryption**:
   - Wire `core/db_service.py`, `core/pipeline.py`, `core/tasks.py`, `routers/`, and `main.py` exclusively to the unified schema, enforce final engine `CHECK` constraints, then retire `_legacy` tables.

### C. Rollback Strategy
- Every Alembic revision implements an explicit `downgrade()` function tested end-to-end on `yemenscan_schema_align_test` prior to `yemenscan_db`.
- Catalog tables (`template_repository_versions`, `nuclei_templates`), `users`, and `system_settings` use additive/non-destructive DDL in Revision 1 (`ADD COLUMN`, index/constraint adjustments) and full logical backup (`pg_restore`) fallback in case a service cutover regression requires restoring the exact pre-DB.3 state.
