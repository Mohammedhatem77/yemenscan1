# تقرير التدقيق الهندسي الشامل لقاعدة البيانات الحالية ومطابقتها مع تصميم الفصل الرابع — مشروع YemScan

- **نوع المهمة:** تدقيق قراءة فقط (Read-Only Engineering & Database Audit) — لم يتم تعديل أي ملف مصدري أو جدول أو بيانات أو خدمات نشطة.
- **نطاق الفحص:** مقارنة ثلاثية مستقلة بين:
  1. **التصميم المرجعي المعتمد في الفصل الرابع** (14 كيانًا أساسيًا وفق Table 4.4 وFigure 4.6).
  2. **الكود المصدري الحالي** (`database.py`, `init_db.py`, `models/`, `models.py`, `models/target_schema.py`, `models/db3_revision2_migration.py`, `core/`, `routers/`, `main.py`, `docker-compose.yml`, `tests/`).
  3. **البنية الفعلية الحية في PostgreSQL** داخل حاوية Docker التشغيلية (`yemenscan_prod-db-1`، قاعدة البيانات `yemenscan_db`).
- **الفرع الحالي في Git:** `iam-phase06-final-acceptance` (آخر Commit: `3e792ea`).
- **تاريخ التدقيق:** 2026-12-22.
- **إصدار قاعدة البيانات الفعلية:** `PostgreSQL 15.19 (Debian 15.19-1.pgdg13+2)` على معمارية `x86_64`.

---

## 1. الملخص التنفيذي (Executive Summary)

كشف التدقيق الشامل لقاعدة البيانات الحية `yemenscan_db` ومقارنتها بالتصميم المعتمد في الفصل الرابع وبالكود المصدري عن حقيقة هندسية حاسمة: **توجد في المشروع حاليًا ثلاث طبقات غير متطابقة**؛ إذ يعمل النظام التشغيلي الحي فعليًا فوق **مخطط قديم موسّع يضم `15` جدولًا** (`database.Base`)، بينما جرى تصميم وبناء **مخطط الفصل الرابع المطوّر (`14` كيانًا + `4` جداول مساندة لمحرك ISAE = `18` كيانًا)** داخل وحدة معزولة تمامًا هي `models/target_schema.py` (`TargetBase`) جرى اختبارها فقط ضد قاعدة بيانات اختبارية معزولة (`yemenscan_isae_test_db`) ولم تُطبَّق على قاعدة البيانات الحية `yemenscan_db` حتى الآن.

### أبرز النتائج الرقمية المؤكدة بالأدلة الحية
- **إجمالي الجداول الفعلية في `yemenscan_db` (schema `public`):** **`15` جدولًا** (بإجمالي `209` أعمدة، `36` قيدًا، `88` فهرسًا، `10` تسلسلات `Sequences`، دالة `PL/pgSQL` واحدة، ومُشغّلَين `Triggers` على `audit_logs`).
- **مستوى تنفيذ كيانات الفصل الرابع الأربعة عشر (14 Reference Entities) في قاعدة البيانات الحية:**
  - **`2` كيانان منفّذان ومتكاملان فعليًا مع فروقات طفيفة (IMPLEMENTED & VERIFIED / شبه متطابقين):** `template_repository_versions` (`1` سجل نشط `v10.5.1`) و`nuclei_templates` (`13,897` قالبًا مفهرسًا).
  - **`2` كيانان موجودان بالاسم نفسه لكنهما غير متطابقين بنيويًا (`PARTIALLY IMPLEMENTED`):** `users` (منفّذ ومتكامل تشغيليًا مع اختلاف تسميات/أنواع بعض الحقول مثل `hashed_password`/`is_active` ووجود `email`/`auth_version`) و`assets` (لا يزال على المخطط القديم ذي `8` أعمدة وبمفتاح `INTEGER` دون `discovered_stage_id` أو `scope_status` أو `metadata`).
  - **`10` كيانات غير موجودة نهائيًا في `yemenscan_db` (`MODEL ONLY`):** `scan_jobs`, `scan_stages`, `scan_artifacts`, `asset_relationships`, `findings`, `finding_sources`, `security_references`, `finding_references`, `ai_analyses`, `reports` — جميعها مُعرَّفة فقط في `models/target_schema.py` ومطبَّقة فقط في قاعدة الاختبار المعزولة `yemenscan_isae_test_db`.
- **حالة Alembic والترحيل:** أداة **`Alembic` غير مثبّتة أصلًا** (غير موجودة في `requirements.txt`، ولا يوجد مجلد `alembic/` أو ملف `alembic.ini` أو جدول `alembic_version`). وتُدار التغييرات حاليًا عبر `Base.metadata.create_all(bind=engine)` عند بدء التشغيل في `main.py` وسكربت SQL يدوي في `init_db.py`.
- **حالة التكامل التشغيلي والتخزين الهجين:**
  - تعمل محركات الفحص المتسلسل والمستقل والإثراء الأمني والهوية والصلاحيات فعليًا على **الجداول التشغيلية القديمة** (`targets`, `scan_sessions`, `assets`, `vulnerability_catalog`, `vulnerability_findings`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata`, `system_settings`, `audit_logs`, `users`) بالإضافة إلى جدولي كتالوج Nuclei (`template_repository_versions`, `nuclei_templates`).
  - يعمل محركا **ISAE (تحليل الذكاء الاصطناعي والتقارير)** حاليًا في الإنتاج عبر `core/ai_analysis/integration/live_runtime.py`، لكن مخرجاتهما **لا تُحفظ في PostgreSQL ولا على القرص**، بل في **ذاكرة مؤقتة (In-Memory / `tmpfs` `/run/yemenscan_isae_ram` لمدة `7200s`)** لعدم وجود جدولي `ai_analyses`/`reports` في `yemenscan_db` ولعدم تنفيذ طبقة التشفير المركزية (`ADR-007`).
  - **التخزين الهجين غير مكتمل:** لا يوجد جدول `scan_artifacts`، و`status.json` على القرص لا يزال مصدر الحالة الحي أثناء تنفيذ الفحص، كما لا تُحفظ مخرجات `Subfinder` و`Naabu` في جدول `assets` أثناء الفحص المتسلسل، ولا يوجد سجل لبصمات `SHA-256` لملفات الفحوصات، مع وجود عدم تطابق بين القرص (`20` مجلدًا في `scans/`) وقاعدة البيانات (`48` صفًا في `scan_sessions`).
- **حالة الهوية والصلاحيات وعزل البيانات (IAM):** من أقوى أجزاء المنظومة الحالية؛ تم تطبيق `Argon2id`، وجلسات `Redis` المركزية (`HttpOnly` + `CSRF` + `auth_version`)، وعزل ملكية صارم عبر `owner_id NOT NULL` و`ON DELETE RESTRICT` و`uq_targets_owner_domain`، وسجل تدقيق غير قابل للتعديل `audit_logs` محمي بـ PostgreSQL Triggers، مع إثبات منع المسؤول (`admin`) من الوصول إلى بيانات فحوصات المستخدمين الآخرين.

---

## 2. البنية الحالية لقاعدة البيانات (Current Database Architecture)

### 2.1 بيئة التشغيل وإعدادات الاتصال (دون كشف بيانات الاعتماد)
- **محرك قاعدة البيانات المعتمد والوحيد:** `PostgreSQL 15` (`postgres:15` عبر حاوية `yemenscan_prod-db-1` المرتبطة بالمنفذ المحلي `127.0.0.1:5432` وبوحدة تخزين دائمة `postgres_data_v2:/var/lib/postgresql/data`).
- **الخدمات المرتبطة في `docker-compose.yml`:**
  - `yemenscan_prod-db-1` (`postgres:15` — Healthy)
  - `yemenscan_prod-redis-1` (`redis:7-alpine` مع مصادقة `--requirepass` — Healthy)
  - `yemenscan_prod-web-1` (FastAPI / Uvicorn على `127.0.0.1:8000`)
  - `yemenscan_prod-worker-1` (Celery Worker بـ `--concurrency=2`)
  - `yemenscan_prod-beat-1` (Celery Beat لمهام مزامنة CISA KEV / FIRST EPSS / NIST NVD / MITRE CWE)
  - `yemenscan_prod-flower-1` (Flower محمي بـ Basic Auth على `127.0.0.1:5555`)
- **آلية الاتصال في `database.py`:**
  - تُقرأ سلسلة الاتصال من متغير البيئة `DATABASE_URL` وتُرفض أي محاولة لاستخدام `sqlite` فورًا (`RuntimeError`).
  - يُستخدم مشغّل `postgresql+psycopg2://` مع تكييف تلقائي `localhost:5432 -> db:5432` عند التشغيل داخل Docker.
  - **إعدادات تجمع الاتصالات (Connection Pooling):** `pool_pre_ping=True`, `pool_size=10`, `max_overflow=20`, `pool_recycle=1800`, `connect_timeout=10`, `autocommit=False`, `autoflush=False`.
- **قواعد البيانات الموجودة على خادم PostgreSQL:**
  1. `yemenscan_db` — **قاعدة البيانات التشغيلية الحية (`15` جدولًا في `public`)**.
  2. `yemenscan_test_db` — قاعدة اختبار للتطبيق وIAM (تحتوي على نفس الـ `15` جدولًا).
  3. `yemenscan_isae_test_db` — قاعدة اختبار معزولة لـ DB3 Revision 2 / ISAE (تحتوي على `18` جدولًا من `models/target_schema.py`).
  4. `postgres` — قاعدة النظام الافتراضية.

### 2.2 الكائنات البرمجية داخل `yemenscan_db`
| نوع الكائن | التفاصيل الفعلية في `yemenscan_db` |
|---|---|
| **Schemas** | `public` فقط (دون schemas مخصصة إضافية). |
| **Extensions** | `plpgsql` (`1.0`) فقط. (ملاحظة: `gen_random_uuid()` مدمجة في نواة PostgreSQL 15 ولا تتطلب `pgcrypto`، لكن `uuid-ossp` و`pg_trgm` غير مثبّتتين). |
| **Base Tables** | `15` جدولًا في `public`. |
| **Views / Materialized Views** | `0` Views، `0` Materialized Views. |
| **Sequences** | `10` تسلسلات من نوع `integer`: `ai_reports_id_seq`, `assets_id_seq`, `audit_logs_id_seq`, `finding_cve_links_id_seq`, `scan_sessions_id_seq`, `system_settings_id_seq`, `targets_id_seq`, `users_id_seq`, `vulnerability_catalog_id_seq`, `vulnerability_findings_id_seq`. |
| **Functions** | دالة واحدة: `public.prevent_audit_logs_mutation()` (PL/pgSQL) تمنع تعديل أو حذف أو تفريغ `audit_logs`. |
| **Triggers** | مُشغّلان على `public.audit_logs`: `trg_audit_logs_block_update_delete` (`BEFORE UPDATE OR DELETE FOR EACH ROW`) و`trg_audit_logs_block_truncate` (`BEFORE TRUNCATE FOR EACH STATEMENT`). |
| **Row-Level Security (RLS)** | معطّل (`rowsecurity = f`) على جميع الجداول الـ `15`، مع `0` سياسات في `pg_policies`. العزل مطبّق حاليًا على مستوى التطبيق (`Application-Level Authorization`). |
| **آليات إنشاء وتهيئة الجداول** | `main.py:415` يستدعي `Base.metadata.create_all(bind=engine)` عند كل بدء تشغيل + `init_db.py:migrate_schema()` ينفذ عبارات SQL يدوية (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, ومزامنة Sequences). |

### 2.3 خريطة نماذج SQLAlchemy ORM في الكود المصدري
ينقسم الكود المصدري إلى **سجلّين منفصلين تمامًا (`MetaData`)**:
1. **السجل التشغيلي النشط (`database.Base`) — `15` نموذجًا (مطابقة للجداول الـ 15 الحية):**
   - `models/user.py`: `User` (`users`)
   - `models/audit.py`: `AuditLog` (`audit_logs`)
   - `models/scan.py`: `Targets` (`targets`), `ScanSessions` (`scan_sessions`), `Assets` (`assets`), `VulnerabilityCatalog` (`vulnerability_catalog`), `FindingCVELink` (`finding_cve_links`), `CWEDefinition` (`cwe_definitions`), `CISAKEVEntry` (`cisa_kev_entries`), `EnrichmentSyncMetadata` (`enrichment_sync_metadata`), `VulnerabilityFindings` (`vulnerability_findings`), `AIReports` (`ai_reports`), `SystemSettings` (`system_settings`)
   - `models/template_repository.py`: `TemplateRepositoryVersion` (`template_repository_versions`)
   - `models/template_catalog.py`: `NucleiTemplate` (`nuclei_templates`)
   - *(ملاحظة توافقية: ملف `models.py` في الجذر يُصدّر 10 نماذج فقط وينقصه تصدير `AuditLog`, `FindingCVELink`, `CWEDefinition`, `CISAKEVEntry`, `EnrichmentSyncMetadata` مقارنة بـ `models/__init__.py`، كما أن اختبار `tests/test_target_schema_alignment.py:260` لم يُحدَّث لإدراج `audit_logs` ضمن `expected_live`).*
2. **السجل المستهدف المعزول (`models/target_schema.py` -> `TargetBase`) — `18` نموذجًا (غير مربوطة بـ `yemenscan_db`):**
   - `TargetUser`, `TargetTemplateRepositoryVersion`, `TargetNucleiTemplate`, `TargetScanJob`, `TargetScanStage`, `TargetScanArtifact`, `TargetAsset`, `TargetAssetRelationship`, `TargetFinding`, `TargetFindingSource`, `TargetSecurityReference`, `TargetFindingReference`, `TargetAIAnalysis`, `TargetReport` (الكيانات الـ 14).
   - `TargetAIAnalysisCheckpoint`, `TargetAIAnalysisRepairBudget`, `TargetAIHumanReview`, `TargetPrivacyAttestationUse` (4 جداول مساندة لـ ISAE Phase 11).

---

## 3. الجرد الكامل لقاعدة البيانات الحالية (Complete Database Inventory)

جميع الأعداد التالية مستخرجة مباشرة عبر استعلامات `SELECT COUNT(*)` و`pg_stat_user_tables` و`information_schema` و`pg_constraint` و`pg_indexes` على `yemenscan_db`:

| # | الجدول (Schema: `public`) | نموذج ORM المقابل | عدد الصفوف الفعلي | الحجم الإجمالي | نوع PK | عدد الأعمدة | عدد FKs | عدد الفهارس | المصدر المسؤول عن الإنشاء/التعديل | أبرز الوظائف القارئة والكاتبة |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `users` | `models.user.User` | `2` | `80 kB` | `INTEGER` (SERIAL) | `10` | `0` | `4` | `Base.metadata.create_all` + `init_db.py` | `routers/auth.py`, `routers/admin_users.py`, `core/dependencies.py`, `core/account_lifecycle.py` |
| 2 | `audit_logs` | `models.audit.AuditLog` | `47` | `216 kB` | `INTEGER` (SERIAL) | `16` | `0` | `8` | `Base.metadata.create_all` + `init_db.py` (مع Triggers) | `core/audit_service.py`, `routers/admin_ops.py`, `routers/auth.py`, `main.py` |
| 3 | `targets` | `models.scan.Targets` | `7` | `128 kB` | `INTEGER` (SERIAL) | `7` | `1` (`users.id`) | `5` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py`, `main.py`, `core/tasks.py` |
| 4 | `scan_sessions` | `models.scan.ScanSessions` | `48` | `816 kB` | `INTEGER` (SERIAL) + `scan_id` UNIQUE | `11` | `2` (`targets.id`, `users.id`) | `7` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py`, `core/scan_access.py`, `core/tasks.py`, `main.py`, `core/account_lifecycle.py`, `live_runtime.py` |
| 5 | `assets` | `models.scan.Assets` | `337` | `8,648 kB` | `INTEGER` (SERIAL) | `8` | `1` (`scan_sessions.scan_id`) | `4` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py:save_discovered_assets`, `main.py`, `live_runtime.py` |
| 6 | `vulnerability_catalog` | `models.scan.VulnerabilityCatalog` | `71` | `512 kB` | `INTEGER` (SERIAL) | `51` | `0` | `10` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py`, `core/enrichment_service.py`, `main.py`, `live_runtime.py` |
| 7 | `vulnerability_findings` | `models.scan.VulnerabilityFindings` | `475` | `10 MB` | `INTEGER` (SERIAL) | `14` | `2` (`scan_sessions.scan_id`, `vulnerability_catalog.id`) | `6` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py:ingest_vulnerabilities`, `main.py`, `core/enrichment_service.py`, `live_runtime.py` |
| 8 | `finding_cve_links` | `models.scan.FindingCVELink` | `0` | `104 kB` | `INTEGER` (SERIAL) | `6` | `2` (`vulnerability_findings.id`, `vulnerability_catalog.id`) | `6` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py:ingest_vulnerabilities`, `main.py`, `core/enrichment_service.py`, `live_runtime.py` |
| 9 | `cwe_definitions` | `models.scan.CWEDefinition` | `330` | `1,376 kB` | `VARCHAR(20)` (`cwe_id`) | `20` | `0` | `3` | `Base.metadata.create_all` + `init_db.py` | `core/enrichment_service.py`, `main.py`, `live_runtime.py` |
| 10 | `cisa_kev_entries` | `models.scan.CISAKEVEntry` | `1,863` | `3,456 kB` | `VARCHAR(50)` (`cve_id`) | `17` | `0` | `4` | `Base.metadata.create_all` + `init_db.py` | `core/enrichment_service.py`, `core/tasks.py` (Beat daily), `main.py` |
| 11 | `enrichment_sync_metadata` | `models.scan.EnrichmentSyncMetadata` | `7` | `64 kB` | `VARCHAR(80)` (`source_name`) | `10` | `0` | `1` | `Base.metadata.create_all` + `init_db.py` | `core/enrichment_service.py`, `main.py` |
| 12 | `ai_reports` | `models.scan.AIReports` | `6` | `272 kB` | `INTEGER` (SERIAL) | `7` | `1` (`scan_sessions.scan_id`) | `3` | `Base.metadata.create_all` + `init_db.py` | **Read-Only Legacy** (لا يكتب إليه أي محرك نشط بعد إزالة المحرك القديم) |
| 13 | `system_settings` | `models.scan.SystemSettings` | `9` | `64 kB` | `INTEGER` (SERIAL) | `5` | `0` | `3` | `Base.metadata.create_all` + `init_db.py` | `core/db_service.py`, `core/platform_settings.py`, `routers/admin_ops.py`, `live_runtime.py` |
| 14 | `template_repository_versions` | `models.template_repository.TemplateRepositoryVersion` | `1` | `144 kB` | `VARCHAR(36)` | `10` | `0` | `8` | `Base.metadata.create_all` + `init_db.py` | `core/nuclei_repository_service.py`, `core/nuclei_execution_engine.py`, `routers/admin_ops.py`, `routers/standalone_nuclei.py` |
| 15 | `nuclei_templates` | `models.template_catalog.NucleiTemplate` | `13,897` | `55 MB` | `UUID` | `17` | `1` (`template_repository_versions.id`) | `15` | `Base.metadata.create_all` + `init_db.py` | `core/template_catalog_indexer.py`, `core/template_selection_service.py`, `core/nuclei_execution_engine.py`, `core/sequential_execution_planner.py`, `core/standalone_nuclei_service.py` |

---

## 4. مصفوفة المطابقة مع الفصل الرابع (Chapter 4 Alignment Matrix)

| Reference Entity | ORM Exists | Database Exists | Schema Match | Runtime Integration | Status | Evidence |
|---|---|---|---|---|---|---|
| `users` | Yes (`models/user.py` + `models/target_schema.py:TargetUser`) | Yes (`yemenscan_db.users`, `2` rows) | Partial (8/8 مفاهيميًا مع اختلاف أسماء/أنواع: `hashed_password`, `is_active: bool` + أعمدة إضافية `email`, `auth_version` وغياب `encryption_metadata`) | Active (Auth, RBAC, Admin Users, Ownership, Lifecycle) | **PARTIALLY IMPLEMENTED** | `models/user.py:33-79`, `routers/auth.py`, `routers/admin_users.py`, PG `information_schema.columns` (`10` cols) |
| `scan_jobs` | Isolated Only (`TargetScanJob` in `models/target_schema.py`) | No (يؤدي دوره جزئيًا جدولا `scan_sessions` + `targets`) | None in live DB (Live uses `INTEGER` PK + `VARCHAR` `scan_id`; lacks `scan_mode`, `repository_version_id`, `configuration`, `task_id`, `scheduled_at`, `error_details`) | None on `scan_jobs` (Runtime uses `scan_sessions` + `targets`) | **MODEL ONLY** | `models/target_schema.py:250-344`, PG `information_schema.tables` (absent), `core/db_service.py:45-145` |
| `scan_stages` | Isolated Only (`TargetScanStage` in `models/target_schema.py`) | No | None in live DB (حالة المراحل والأدوات محفوظة في `status.json` و`*_metadata.json` على القرص فقط) | None (Runtime writes stage state to disk JSON only) | **MODEL ONLY** | `models/target_schema.py:346-392`, PG absent, `core/session.py:64-233`, `core/pipeline.py:20-83` |
| `scan_artifacts` | Isolated Only (`TargetScanArtifact` in `models/target_schema.py`) | No | None in live DB (لا يوجد فهرس ملفات أو SHA-256 أو حجم ملفات في PG) | None (ملفات الخام والمخرجات على القرص غير مسجلة في PG) | **MODEL ONLY** | `models/target_schema.py:394-443`, PG absent, `scans/` (`20` مجلدًا غير مفهرسة بـ DB) |
| `assets` | Yes (`models/scan.py:Assets` Legacy + `TargetAsset` Isolated) | Yes (`yemenscan_db.assets`, `337` rows — Legacy schema) | Low / Incompatible (`INTEGER` PK + `VARCHAR` `scan_id`; `url`, `open_ports`, `tech_stack`, `is_api`, `asset_type`, `status_code` بدل `UUID`, `discovered_stage_id`, `value`, `scope_status`, `scope_reason`, `metadata`, `discovered_at`) | Active (HTTPX & Kiterunner فقط في المتسلسل + Standalone; دون Subfinder/Naabu في المتسلسل) | **PARTIALLY IMPLEMENTED** | `models/scan.py:131-157`, `models/target_schema.py:445-488`, `core/db_service.py:164-337`, PG `assets` (`337` rows) |
| `asset_relationships` | Isolated Only (`TargetAssetRelationship` in `models/target_schema.py`) | No | None in live DB (Composite PK موجودة فقط في `TargetAssetRelationship`) | None (لا يوجد تمثيل طوبولوجي بين الأصول في Runtime) | **MODEL ONLY** | `models/target_schema.py:490-528`, PG absent |
| `template_repository_versions` | Yes (`models/template_repository.py` + `TargetTemplateRepositoryVersion`) | Yes (`yemenscan_db.template_repository_versions`, `1` active row) | High (9/9 حقول الفصل الرابع مطابقة + حقل تشغيلي `error_message` + partial unique index `uq_template_repo_single_active`؛ مع فهرسين مكررين) | Active (Nuclei Repository Service, Admin Ops, Execution Engine) | **IMPLEMENTED & VERIFIED** | `models/template_repository.py:27-83`, `core/nuclei_repository_service.py`, PG `1` row (`v10.5.1`, `active`), مع ملاحظة عدم ربطه بـ `scan_sessions` |
| `nuclei_templates` | Yes (`models/template_catalog.py` + `TargetNucleiTemplate`) | Yes (`yemenscan_db.nuclei_templates`, `13,897` rows) | High (17/17 حقل مطابق تمامًا بالأنواع `UUID`, `VARCHAR[]`, `JSONB` والقيود وفهارس GIN/FTS/Partial؛ انحراف طفيف في Regex لـ `ck_nuclei_templates_content_hash` وفهرس مكرر) | Active (Indexer, Selection Service, Sequential Planner, Standalone & Execution Engine) | **IMPLEMENTED & VERIFIED** | `models/template_catalog.py:38-199`, PG `13,897` rows (`12,113` eligible / `1,784` ineligible), `pg_stat_user_indexes` |
| `findings` | Isolated Only (`TargetFinding` in `models/target_schema.py`) | No (يؤدي دوره جزئيًا `vulnerability_findings` + `vulnerability_catalog`) | None in live DB (Live uses `INTEGER` PK, `affected_url` text بدل FK `asset_id`, دون `finding_key` UNIQUE، ودون `remediation`/`title`/`description` مباشرة على الصف) | None on `findings` (Runtime uses `vulnerability_findings` + `vulnerability_catalog`) | **MODEL ONLY** | `models/target_schema.py:535-593`, PG absent, `core/db_service.py:840-1081`, PG `vulnerability_findings` (`475` rows) |
| `finding_sources` | Isolated Only (`TargetFindingSource` in `models/target_schema.py`) | No | None in live DB (مصدر الأداة نصي فقط `source` + `raw_output->sources` دون ربط بـ `scan_artifacts` أو `nuclei_templates.id`) | None | **MODEL ONLY** | `models/target_schema.py:595-664`, PG absent |
| `security_references` | Isolated Only (`TargetSecurityReference` in `models/target_schema.py`) | No (تؤدي وظيفته جزئيًا جداول `vulnerability_catalog` + `cwe_definitions` + `cisa_kev_entries`) | None in live DB (المراجع موزعة بين 3 جداول متخصصة بدل كتالوج مرجعي موحد بـ `UUID`) | None on `security_references` (Runtime uses `vulnerability_catalog`, `cwe_definitions`, `cisa_kev_entries`) | **MODEL ONLY** | `models/target_schema.py:666-696`, PG absent, `core/enrichment_service.py` |
| `finding_references` | Isolated Only (`TargetFindingReference` in `models/target_schema.py`) | No (يؤدي جزءًا منه `finding_cve_links` لـ CVE فقط) | None in live DB (`finding_cve_links` يربط CVE فقط بـ `INTEGER` PK وليس Composite PK لكل المراجع CVE/CWE/OWASP، وعدد صفوفه حاليًا `0`) | None on `finding_references` | **MODEL ONLY** | `models/target_schema.py:698-726`, PG absent, `finding_cve_links` (`0` rows) |
| `ai_analyses` | Isolated Only (`TargetAIAnalysis` DB3 Rev 2 في `models/target_schema.py`) | No | None in live DB (تم ترقية النموذج المعزول إلى `26` عمودًا لـ ISAE Phase 11 ومُطبّق فقط في `yemenscan_isae_test_db`) | None in live DB (ISAE الحي يحفظ التحليلات في RAM/tmpfs مؤقتًا عبر `EphemeralISAERuntimeStore`) | **MODEL ONLY** | `models/target_schema.py:728-868`, `core/ai_analysis/integration/live_runtime.py:1-17`, PG absent |
| `reports` | Isolated Only (`TargetReport` DB3 Rev 2 في `models/target_schema.py`) | No (يوجد `ai_reports` قديم للقراءة فقط بـ `6` صفوف) | None in live DB (`ai_reports` قديم يخزن النص مباشرة دون `report_type`, `file_path`, `content_hash`, `analysis_id`) | None in live DB (تقارير ISAE الحية تُولّد وتُحفظ في RAM/tmpfs مؤقتًا فقط) | **MODEL ONLY** | `models/target_schema.py:1100-1176`, `routers/ai_reports.py`, `core/ai_analysis/integration/live_runtime.py`, PG absent |

---

## 5. المقارنة التفصيلية على مستوى الجداول والأعمدة (Table-Level and Column-Level Comparison)

### 5.1 مقارنة كيانات الفصل الرابع المطبّقة كليًا أو جزئيًا في `yemenscan_db`

#### 1) `users` — الحالة: `PARTIALLY IMPLEMENTED`
| حقل الفصل الرابع | الحالة في `yemenscan_db` | النوع الفعلي | قيود / فهارس | الأثر الهندسي |
|---|---|---|---|---|
| `id (PK)` | موجود | `integer` (`nextval('users_id_seq')`) | `PRIMARY KEY`, زائد `ix_users_id` مكرر | متوافق مع قرار DB.1/DB.2 بالحفاظ على `INTEGER` PK. |
| `username` | موجود | `varchar(100) NOT NULL` | `UNIQUE` (`ix_users_username`) | مطابق. |
| `full_name` | موجود (أُضيف في IAM Phase 04) | `varchar(255) NULL` | — | مطابق (`0/2` صفوف حالية مملوءة). |
| `password_hash` | **مختلف الاسم** (`hashed_password`) | `varchar(255) NOT NULL` | — | جميع كلمات المرور الحالية (`2/2`) مشفّرة بـ `Argon2id`؛ يتطلب توحيد التسمية عند DB.3. |
| `role` | موجود | `varchar(50) NOT NULL` | `CHECK (role IN ('admin', 'user'))` | يختلف نص القيم عن `TargetUser` (`'User'`/`'System Administrator'`)؛ القيم الحية هي `'admin'` و`'user'`. |
| `status` | **مختلف الاسم والنوع** (`is_active`) | `boolean NOT NULL` | — | يدعم حالتين فقط (نشط/معطل) بدل `VARCHAR` متعدد الحالات (`active`, `disabled`, `locked`, `pending`). |
| `created_at` | موجود | `timestamptz NOT NULL` | بدون `DEFAULT` على مستوى PG (تعيين من ORM) | يُنصح بإضافة `SERVER DEFAULT now()`. |
| `updated_at` | موجود (أُضيف في IAM Phase 04) | `timestamptz NOT NULL DEFAULT now()` | — | مطابق. |
| *(إضافي)* `email` | موجود في PG وORM | `varchar(255) NOT NULL` | `UNIQUE` (`ix_users_email`) | مطلوب حاليًا لنظام المصادقة والتسجيل؛ يجب حسم قرار الإبقاء عليه رسميًا في DB.3. |
| *(إضافي)* `auth_version` | موجود في PG وORM (IAM Phase 04) | `integer NOT NULL DEFAULT 1` | — | امتداد أمني ممتاز (`VALID EXTENSION`) لإبطال الجلسات ذريًا عند تعطل Redis. |
| *(في `TargetUser` فقط)* `encryption_metadata` | **ناقص في PG وORM الحي** | غير موجود (`JSONB` في `TargetUser`) | — | غائب لحين تفعيل نظام التشفير المركزي (`ADR-007`). |

#### 2) `assets` — الحالة: `PARTIALLY IMPLEMENTED` (تعارض بنيوي كبير — جدول قديم)
| حقل الفصل الرابع | الحالة في `yemenscan_db` | النوع الفعلي / البديل | الأثر الهندسي |
|---|---|---|---|
| `id (PK)` | موجود لكن **نوع مختلف** (`integer` بدل `uuid`) | `integer NOT NULL` | يتعارض مع تصميم `UUID` وعمليات الدمج في DB3. |
| `scan_id (FK)` | موجود لكن **نوع ومرجع مختلفان** | `varchar(100) NOT NULL -> scan_sessions.scan_id` | مرتبط بـ `scan_sessions` بدل `scan_jobs(id UUID)`. |
| `discovered_stage_id (Optional FK)` | **ناقص** | غير موجود | لا يمكن تتبع المرحلة/الأداة التي اكتشفت الأصل علائقيًا. |
| `asset_type` | موجود | `varchar(50) NULL` (الافتراضي بالتطبيق `'web_service'`) | في البيانات الحية قيمتان فقط: `web_service` (`292`) و`api_endpoint` (`45`)؛ لا يُخزّن `root_target`, `subdomain`, `port`, `ip`. |
| `value` | **مختلف الاسم** (`url`) | `varchar(2048) NOT NULL` | مقيّد دلاليًا بالـ URLs؛ ولا يوجد قيد `UNIQUE (scan_id, asset_type, value)`. |
| `scope_status` | **ناقص كعمود** | مخبّأ داخل `tech_stack` JSONB (`scope_tag`, `is_third_party`) | لا يمكن الفهرسة أو فرض قيود نطاق على مستوى قاعدة البيانات. |
| `scope_reason` | **ناقص** | غير موجود | لا يُحفظ سبب قرار النطاق. |
| `metadata` | **مختلف الاسم** (`tech_stack`) | `jsonb NULL` | يجمع بيانات التقنيات والنطاق وAPI معًا دون بنية معيارية. |
| `discovered_at` | **ناقص** | غير موجود | لا يُسجّل توقيت اكتشاف الأصل. |
| *(إضافية قديمة)* `open_ports`, `is_api`, `status_code` | موجودة في PG وORM | `text`, `boolean`, `integer` | حقول نموذج Legacy يُستعاض عنها في الفصل الرابع بـ `asset_type` + `metadata` JSONB + `asset_relationships`. |

#### 3) `template_repository_versions` — الحالة: `IMPLEMENTED & VERIFIED`
| حقل الفصل الرابع | الحالة في `yemenscan_db` | النوع والقيود الفعلية | الملاحظات |
|---|---|---|---|
| `id (PK)` | موجود | `varchar(36) PRIMARY KEY` | متطابق مع قرار DB.1 (يحفظ UUID كنص 36 محرفًا). |
| `upstream_version` | موجود | `varchar(50) NOT NULL` | مطابق (`v10.5.1`). |
| `upstream_commit` | موجود | `varchar(64) NOT NULL` | مطابق (`79fb682760ab...`). |
| `repository_path` | موجود | `varchar(500) NOT NULL` | مطابق (`storage/nuclei/versions/e85c18d6-...`) ومطابق للمسار الفعلي على القرص. |
| `snapshot_hash` | موجود | `varchar(64) NOT NULL` | مطابق (بصمة SHA-256 كاملة). |
| `policy_version` | موجود | `varchar(50) NULL` | مطابق (`v1.2.0`). |
| `status` | موجود | `varchar(20) NOT NULL`, `CHECK (status IN ('staging','active','retained','failed'))`, و`UNIQUE INDEX uq_template_repo_single_active WHERE status='active'` | مطابق بالكامل ويفرض وجود إصدار نشط واحد فقط. |
| `created_at` | موجود | `timestamptz NOT NULL` | مطابق. |
| `published_at` | موجود | `timestamptz NULL` | مطابق. |
| *(إضافي تشغيلي)* `error_message` | موجود في PG وORM و`TargetTemplateRepositoryVersion` | `text NULL` | امتداد تشغيلي مفيد (`VALID EXTENSION`) لحفظ سبب فشل النسخة. |

*ملاحظة فهارس:* يوجد فهرسان مكرران في PG (`ix_template_repo_version_commit` مكرر مع `ix_template_repository_versions_upstream_commit`، و`ix_template_repo_version_hash` مكرر مع `ix_template_repository_versions_snapshot_hash`).

#### 4) `nuclei_templates` — الحالة: `IMPLEMENTED & VERIFIED`
- **المطابقة الحقلية:** **17 من 17 حقلًا متطابقة تمامًا** مع الفصل الرابع (`id UUID PK`, `repository_version_id VARCHAR(36) FK ON DELETE RESTRICT`, `template_id`, `name`, `description`, `severity`, `tags VARCHAR[]`, `protocols VARCHAR[]`, `cve_ids VARCHAR[]`, `cwe_ids VARCHAR[]`, `relative_path`, `content_hash VARCHAR(64)`, `security_status`, `sequential_eligible`, `independent_eligible`, `metadata JSONB`, `policy_details JSONB`).
- **القيود والفهارس:**
  - `UNIQUE (repository_version_id, template_id)` و`UNIQUE (repository_version_id, relative_path)`.
  - `CHECK` على `severity`, `security_status`, `relative_path` (حماية Path Traversal)، وعلى اتساق الأهلية (`(security_status = 'eligible') OR (sequential_eligible = FALSE AND independent_eligible = FALSE)`).
  - فهارس `GIN` على `tags`, `protocols`, `cve_ids`، وفهرس Full-Text Search `GIN` على `to_tsvector('english', COALESCE(name, ''))`، وفهرسان جزئيان `Partial Indexes` لـ `sequential_eligible = TRUE` و`independent_eligible = TRUE`.
- **انحرافان طفيفان موثّقان (Schema Drift):**
  1. قيد `ck_nuclei_templates_content_hash` في PG الحي هو `CHECK (length(content_hash) = 64)` فقط (بسبب إنشائه عبر `models/template_catalog.py:158` قبل `init_db.py:449`) ويفتقر إلى التحقق من الصيغة السداسية `content_hash ~ '^[0-9a-fA-F]{64}$'` الموجودة في `TargetNucleiTemplate`.
  2. فهرس مكرر على `repository_version_id` (`ix_nuclei_templates_repo_id` و`ix_nuclei_templates_repository_version_id`).

### 5.2 مقارنة الكيانات الـ 10 الغائبة في `yemenscan_db` مقابل بدائلها التشغيلية الحالية
| كيان الفصل الرابع الغائب | البديل التشغيلي الحالي في `yemenscan_db` | الفجوات الحقلية والبنيوية الرئيسية |
|---|---|---|
| `scan_jobs` (15 حقلًا) | `targets` (7 حقول) + `scan_sessions` (11 حقلًا) | مفتاح `INTEGER` + `scan_id VARCHAR(100)` بدل `UUID`؛ غياب `repository_version_id`, `target_type`, `scan_mode` (مخفي داخل بادئة `scan_id` أو `stats_summary`), `configuration`, `task_id`, `error_details`, `created_at`, `scheduled_at`, `updated_at` (يوجد `started_at` و`completed_at` بدل `finished_at`). |
| `scan_stages` (13 حقلًا) | لا يوجد جدول (ملفات `status.json` + `*_metadata.json` على القرص) | غياب كامل لتتبع المراحل والأدوات وترتيب التنفيذ (`execution_order`) وعدد المحاولات (`attempt_count`) وملخصات وأخطاء كل مرحلة داخل PostgreSQL. |
| `scan_artifacts` (10 حقول) | لا يوجد جدول (مجلدات `scans/<scan_id>/` مباشرة) | غياب كامل لفهرسة الملفات وحجمها وبصماتها `SHA-256` وربطها بالمسح والمرحلة والمحاولة. |
| `asset_relationships` (4 حقول، Composite PK) | لا يوجد جدول | غياب كامل لتمثيل العلاقات بين الأصول (`subdomain -> ip -> port -> web_service -> api_endpoint`)، والمفتاح الأساسي المركب موجود فقط في `TargetAssetRelationship`. |
| `findings` (11 حقلًا) | `vulnerability_findings` (14 حقلًا) + حقول وصفية في `vulnerability_catalog` | لا يوجد ربط `asset_id FK -> assets(id)` (يُستخدم نص `affected_url` فقط)؛ لا يوجد `finding_key` مع `UNIQUE (scan_id, finding_key)` مما أدى إلى **24 مجموعة تكرار فعلية**؛ غياب `title`, `description`, `remediation` على سجل النتيجة (مرتبطة بـ `catalog_id` قابل لـ NULL). |
| `finding_sources` (6 حقول) | نص مفرد `vulnerability_findings.source` + `raw_output` JSONB | غياب جدول المصادر المتعددة، وغياب الربط بـ `scan_artifacts(id)` و`nuclei_templates(id)` و`source_locator`. |
| `security_references` (5 حقول) | `vulnerability_catalog` (51 حقلًا) + `cwe_definitions` (20 حقلًا) + `cisa_kev_entries` (17 حقلًا) | الجداول الحالية أغنى معلوماتيًا (تحفظ CVSS متعدد التقييمات وEPSS وCISA KEV وOWASP 2025/2021/API 2023 مع Provenance)، لكنها غير موحدة ضمن نموذج `security_references`، كما تحتوي `vulnerability_catalog` على **19 مجموعة عناوين غير-CVE مكررة** وعمودين مهملين في `cwe_definitions` (`default_cvss_score`, `default_cvss_vector`). |
| `finding_references` (3 حقول، Composite PK) | `finding_cve_links` (6 حقول، `INTEGER` PK) | يغطي ربط CVE فقط (لا يربط CWE أو OWASP بجدول ربط N:M)، ويستخدم `INTEGER` PK بدل Composite PK `(finding_id, reference_id)`، وعدد صفوفه الحالية `0` لعدم وجود نتائج مرتبطة بـ CVE في `vulnerability_findings` الحالية. |
| `ai_analyses` (8 حقول بالفصل 4 / 26 حقلًا بـ DB3 Rev 2) | لا يوجد جدول حي (`EphemeralISAERuntimeStore` في RAM/tmpfs) | جميع تحليلات ISAE الحية تُفقد بعد `7200s` أو إعادة تشغيل الحاوية؛ `TargetAIAnalysis` و4 جداول مساندة موجودة فقط في `target_schema.py` و`yemenscan_isae_test_db`. |
| `reports` (7 حقول بالفصل 4 / 12 حقلًا بـ DB3 Rev 2) | `ai_reports` (7 حقول — Legacy Read-Only، 6 صفوف قديمة) + RAM/tmpfs لـ ISAE | `ai_reports` قديم يخزن النص مباشرة في DB دون `analysis_id`, `report_type`, `file_path`, `content_hash`, `report_origin`, `status`؛ وتقارير ISAE الحية لا تُحفظ في DB أو القرص الدائم. |

### 5.3 توافق أنواع المعرفات (`ID`) بين الجداول
- **في `yemenscan_db` الحالي:** جميع المفاتيح الأجنبية الـ `10` متوافقة نوعيًا مع الجداول المرجعية (`int4 -> int4` في 6 علاقات، `varchar -> varchar` في 4 علاقات). لكن هناك تباينًا معماريًا عامًا: الجداول القديمة تستخدم `INTEGER` و`VARCHAR(100)` (`scan_id`)، بينما يستخدم `template_repository_versions` نوع `VARCHAR(36)` ويستخدم `nuclei_templates` نوع `UUID` الأصلي.
- **في `models/target_schema.py`:** تم حل هذا التباين هندسيًا بوضوح (Decision 1 في `DB3_MIGRATION_PLAN.md`):
  - `users.id`: `INTEGER` -> `scan_jobs.user_id`: `INTEGER NOT NULL`
  - `template_repository_versions.id`: `VARCHAR(36)` -> `scan_jobs.repository_version_id`: `VARCHAR(36) NULL`
  - `nuclei_templates.id`: `UUID` -> `finding_sources.nuclei_template_id`: `UUID NULL`
  - جميع الكيانات الجديدة: `UUID` أصلي (`gen_random_uuid()`).

---

## 6. مراجعة العلاقات وسلامة البيانات (Relationships and Constraints Review)

### 6.1 حالة علاقات ERD المعتمدة في الفصل الرابع
| العلاقة المرجعية في الفصل الرابع | الحالة في `yemenscan_db` | الحالة في `models/target_schema.py` |
|---|---|---|
| `users -> scan_jobs` | بديلة: `users.id -> scan_sessions.owner_id` (`ON DELETE RESTRICT`, `NOT NULL`) و`users.id -> targets.owner_id` (`ON DELETE RESTRICT`, `NOT NULL`) | مطبقة: `users.id -> scan_jobs.user_id` (`ON DELETE RESTRICT`, `NOT NULL`) |
| `scan_jobs -> scan_stages` | غير موجودة | مطبقة: `ON DELETE CASCADE` + `UNIQUE (id, scan_id)` |
| `scan_jobs -> scan_artifacts` | غير موجودة | مطبقة: `ON DELETE CASCADE` + Composite FK `(stage_id, scan_id) -> scan_stages(id, scan_id)` |
| `scan_jobs -> assets` | بديلة: `scan_sessions.scan_id -> assets.scan_id` (`ON DELETE CASCADE`) | مطبقة: `ON DELETE CASCADE` + Composite FK `(discovered_stage_id, scan_id) -> scan_stages(id, scan_id)` |
| `assets -> asset_relationships` | غير موجودة | مطبقة: Composite PK `(scan_id, source_asset_id, target_asset_id, relationship_type)` + Composite FKs لمنع Cross-Scan + `CHECK (source_asset_id <> target_asset_id)` |
| `assets -> findings` | **غير موجودة** (`vulnerability_findings` يربط `scan_id` فقط ويخزن `affected_url` نصيًا!) | مطبقة: `asset_id NOT NULL` + Composite FK `(asset_id, scan_id) -> assets(id, scan_id)` + نمط `Root Target Asset` |
| `findings -> finding_sources` | غير موجودة | مطبقة: Composite FK `(finding_id, scan_id) -> findings(id, scan_id)` (`ON DELETE CASCADE`) |
| `scan_artifacts -> finding_sources` | غير موجودة | مطبقة: Composite FK `(artifact_id, scan_id) -> scan_artifacts(id, scan_id)` |
| `findings -> finding_references` | بديلة جزئية: `vulnerability_findings.id -> finding_cve_links.finding_id` (`ON DELETE CASCADE`) | مطبقة: Composite PK `(finding_id, reference_id)` (`ON DELETE CASCADE`) |
| `security_references -> finding_references` | بديلة جزئية: `vulnerability_catalog.id -> finding_cve_links.catalog_id` (`ON DELETE CASCADE`) | مطبقة: `ON DELETE RESTRICT` |
| `template_repository_versions -> nuclei_templates` | **مطبقة فعليًا:** `ON DELETE RESTRICT` | مطبقة: `ON DELETE RESTRICT` |
| `template_repository_versions -> scan_jobs` | **غير موجودة** (`scan_sessions` لا يربط بإصدار مستودع القوالب) | مطبقة: `repository_version_id VARCHAR(36) NULL` (`ON DELETE RESTRICT`) |
| `nuclei_templates -> finding_sources` | **غير موجودة** (`vulnerability_findings` لا يربط بـ `nuclei_templates.id`) | مطبقة: `nuclei_template_id UUID NULL` (`ON DELETE RESTRICT`) |
| `scan_jobs -> ai_analyses` | غير موجودة | مطبقة: `ON DELETE CASCADE` + `UNIQUE (id, scan_id)` |
| `scan_jobs -> reports` | بديلة قديمة: `scan_sessions.scan_id -> ai_reports.scan_id` (`ON DELETE CASCADE`) | مطبقة: `ON DELETE CASCADE` |
| `ai_analyses -> reports` | غير موجودة | مطبقة: Composite FK `(analysis_id, scan_id) -> ai_analyses(id, scan_id)` + `CHECK ck_reports_origin_analysis_binding` |

### 6.2 نتائج فحص سلامة البيانات الحية في `yemenscan_db`
أظهرت استعلامات القراءة المباشرة على البيانات التشغيلية النتائج التالية:
- **السجلات اليتيمة (Orphan Records) والمفاتيح الأجنبية غير الصالحة:** **`0`** عبر جميع الجداول (`assets`, `vulnerability_findings`, `ai_reports`, `finding_cve_links`, `nuclei_templates`, `scan_sessions`, `targets`).
- **فجوات الملكية (Unowned / Inconsistent Ownership):** **`0`** أهداف غير مملوكة، **`0`** فحوصات غير مملوكة، **`0`** حالات اختلاف بين `scan_sessions.owner_id` و`targets.owner_id`.
- **اتساق التوقيتات (Timestamps):** **`0`** فحوصات فيها `completed_at < started_at`، و**`0`** فحوصات منتهية دون `completed_at`.
- **قيم الحالات (State Values):** جميع قيم `scan_sessions.status` منطقية (`completed=42`, `partial=2`, `stopped=2`, `blocked_no_targets=1`, `failed=1`)، ولكن **لا يوجد `CHECK CONSTRAINT` على مستوى PostgreSQL** لفرض قيم الحالة في `scan_sessions.status` أو `vulnerability_findings.status` أو `vulnerability_findings.severity`.
- **مخالفات التكرار (Duplicate Records) المكتشفة فعليًا في `yemenscan_db`:**
  1. **`24` مجموعة تكرار في `vulnerability_findings`** على `(scan_id, catalog_id, affected_url, source)` — مثل `6` صفوف متطابقة على `standalone_wapiti_20261222_182549_ae23a90cc875` و`4` صفوف متطابقة على `scan_20261218_171050_0cb693_alixye.com`، بسبب غياب قيد تفرد (`UNIQUE (scan_id, finding_key)`).
  2. **`19` مجموعة عناوين مكررة في `vulnerability_catalog`** لصفوف `cve_id IS NULL` (مثل `"Content Security Policy (CSP) Misconfiguration"` مكرر `4` مرات بالمعرفات `{21, 55, 67, 71}` و`"Git Configuration - Detect"` مكرر `3` مرات `{30, 53, 66}` نتيجة فصل الهويات القديمة عن الهويات الجديدة حسب القاعدة والأدلة دون دمج القديم أو فهرسة `catalog_identity_key`).
- **فرض السلامة عبر الفحص (Cross-Scan Integrity):**
  - في `yemenscan_db` الحالي: **غير مفروض على مستوى قاعدة البيانات** (لا توجد Composite FKs لأن الجداول الوسيطة والربط بين `findings` و`assets` غير موجودة أصلًا)، بل يعتمد كليًا على منطق التطبيق.
  - في `models/target_schema.py`: **مفروض بصرامة على مستوى PostgreSQL** عبر Composite FKs `(..., scan_id)` ومُختبر في `tests/test_target_schema_alignment.py:test_05`.

---

## 7. مراجعة الهوية والصلاحيات وملكية البيانات (Data Ownership and Security Review)

تم تدقيق طبقة IAM والأمن عبر الكود (`core/security.py`, `core/session_store.py`, `core/dependencies.py`, `core/scan_access.py`, `core/account_lifecycle.py`, `core/audit_service.py`, `routers/auth.py`, `routers/admin_users.py`, `routers/admin_ops.py`, `main.py`) والبيانات الحية وتقارير القبول (`IAM_Final_Acceptance_AR.md`):

| الضابط الأمني | حالة التنفيذ الفعلية | الأدلة المباشرة |
|---|---|---|
| **ارتباط كل فحص بصاحبه (`owner_id`)** | **مطبّق ومفروض في PG** | `scan_sessions.owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT` و`targets.owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT` + `uq_targets_owner_domain (owner_id, domain_name)`؛ `0` صفوف غير مملوكة. |
| **انتقال الملكية إلى الكيانات التابعة عبر `scan_id`** | **مطبّق تشغيليًا** | جميع الاستعلامات على `assets`, `vulnerability_findings`, `ai_reports`, وISAE/Reports تمر أولًا عبر `resolve_owned_scan_session` / `assert_scan_owner_id` بالتحقق من `scan_sessions.owner_id == current_user.id`. |
| **تطبيق RBAC والفصل بين `admin` و`user`** | **مطبّق (Default Deny)** | قيد PG `ck_users_role_valid CHECK (role IN ('admin', 'user'))`، تبعيات موحدة `require_authenticated_user` و`require_admin`؛ `42` مسار `/api/*` منها `3` عامة فقط و`39` محمية. |
| **منع المسؤول (`admin`) من الاطلاع على فحوصات المستخدمين** | **مطبّق بصرامة** | `core/dependencies.py:verify_ownership`, `core/scan_access.py:resolve_owned_scan_session`, `routers/ai_analysis.py`, `routers/ai_reports.py`: لا يوجد أي استثناء لـ `admin`، وتُرجع المحاولات العابرة للمستخدمين `404 Not Found` لمنع التعداد (Enumeration). |
| **حماية كلمات المرور بـ `Argon2id`** | **مطبّق (Fail-Closed)** | `core/security.py` (`memory_cost=65536, time_cost=3, parallelism=4`)؛ التحقق المباشر من `yemenscan_db.users`: `2/2` حسابات نشطة تستخدم `$argon2id$...` و`0` حسابات نصية أو غير مدعومة. |
| **إدارة الجلسات في Redis وحماية CSRF** | **مطبّق (Fail-Closed)** | `core/session_store.py` (جلسات خادمية في Redis مع `HttpOnly` + `SameSite=Lax` + `Idle TTL = 1800s` + `Absolute TTL = 28800s` + Rate Limiting)، وإلغاء JWT بالكامل، ووسيط `csrf_and_origin_protection_middleware` في `main.py`، وحاجز `users.auth_version` في PG لإبطال الجلسات ذريًا عند تغيير الدور/كلمة المرور/التعطيل. |
| **سجل التدقيق غير القابل للتعديل (`audit_logs`)** | **مطبّق ومحمي في PG وORM** | `47` سجلًا فعليًا في `audit_logs`؛ محمي بـ Triggers (`BEFORE UPDATE OR DELETE` و`BEFORE TRUNCATE`) وORM listeners + تنقية تلقائية في `core/audit_service.py` تمنع تسرب كلمات المرور أو الأهداف أو الثغرات. |
| **أثر تعطيل الحساب مقابل انتهاء الجلسة على المهام الخلفية** | **مطبّق بشكل سليم** | `core/tasks.py:_load_scan_execution_context` يفحص `users.is_active` في PostgreSQL فقط (فلا يوقف انتهاء جلسة Redis أو تسجيل الخروج الفحوصات الجارية)، بينما `core/account_lifecycle.py:cancel_active_workloads_for_disabled_user` يوقف المهام المنتظرة والجارية وتحليلات ISAE عند تعطيل الحساب مع حفظ النتائج الجزئية. |
| **آلية العزل (RLS مقابل Application-Level)** | **Application-Level فقط (RLS = Off)** | لا توجد سياسات PostgreSQL RLS (`0` سياسات). العزل متسق عبر مسارات FastAPI وCelery، ولكن أي اتصال مباشر بقاعدة البيانات أو خطأ برمجي مستقبلي في استعلام بدون `owner_id` لا يحظى بطبقة حماية ثانية داخل PG. |
| **التشفير أثناء السكون (Encryption at Rest / ADR-007)** | **غير مطبّق بعد** | مكتبة `cryptography` غير موجودة في `requirements.txt`، ولا يوجد تنفيذ فعلي لـ `AES-256-GCM` أو `DEK/KEK` أو `users.encryption_metadata` أو `CentralizedDataProtectionBoundary`. |

---

## 8. مصفوفة التكامل الفعلي مع محركات المشروع (Runtime Integration Matrix)

### 8.1 تكامل المكونات الاثني عشر مع PostgreSQL
| # | المكون / المحرك | يقرأ من PG؟ | يكتب في PG؟ | الجداول المستخدمة فعليًا | مصدر الحقيقة الرئيسي (Source of Truth) | الملاحظات والأدلة |
|---|---|---|---|---|---|---|
| 1 | **Sequential Scanning Engine** (`core/pipeline.py`, `core/tasks.py`, `core/execution_engine.py`) | نعم | نعم (في نهاية الفحص/المرحلة فقط) | `targets`, `scan_sessions`, `assets`, `vulnerability_catalog`, `vulnerability_findings`, `finding_cve_links` | **مزدوج:** `scans/<scan_id>/status.json` أثناء التشغيل؛ ثم `scan_sessions` بعد `ingest_scan_from_directory()` | لا يكتب إلى `scan_jobs` أو `scan_stages` أو `scan_artifacts`؛ ولا يرفع `subdomains.txt` أو `ports.txt` إلى `assets`. |
| 2 | **Independent Scanning Engine** (`routers/standalone/*`, `routers/standalone_nuclei.py`, `core/tasks.py`) | نعم | نعم | `targets`, `scan_sessions`, `assets`, `vulnerability_catalog`, `vulnerability_findings`, `finding_cve_links`, `nuclei_templates`, `template_repository_versions` | **مزدوج:** `scans/<scan_id>/results.json` + `status.json` + `scan_sessions` (`persist_standalone_results_to_db`) | يسجل `scan_sessions` قبل التنفيذ (IAM.2.3) ويحفظ مخرجات الأدوات الـ 6 عبر `persist_standalone_results_to_db` (ما عدا `origin` لا يحفظ أصولًا). |
| 3 | **Scope Enforcement** (`core/scope_classifier.py`, `core/target_validator.py`) | لا | جزئيًا (داخل JSONB) | `assets.tech_stack` (حقول `scope_tag`, `is_third_party`, `scope_badge`) | ملفات القرص (`active_urls.json`) + `assets.tech_stack` | غياب أعمدة `scope_status` و`scope_reason` المخصصة في `assets`. |
| 4 | **Asset Discovery** (`stage1_discovery.py`, `stage2_web_probing.py`) | لا | جزئيًا عبر `db_service.py` | `assets` (فقط `web_service` و`api_endpoint`) | **القرص** للـ Subdomains وPorts؛ **PG + القرص** للـ Active URLs وAPI Endpoints | Subdomains وPorts مفقودة كأصول مستقلة في `assets` خلال الفحص المتسلسل، ولا توجد `asset_relationships`. |
| 5 | **Tool Execution Engine** (`core/runner.py`, `core/nuclei_execution_engine.py`, `core/platform_settings.py`) | نعم (إعدادات + قوالب) | لا (لا يسجل مراحل) | `system_settings`, `nuclei_templates`, `template_repository_versions` | القرص (`*_metadata.json`, `raw_evidence/*`) + Redis (إشارة الإلغاء/التزامن) | يطبّق `pg_advisory_xact_lock` للتحكم بالتزامن وسقوف Nuclei، لكنه لا يكتب إلى `scan_stages` أو `scan_artifacts`. |
| 6 | **Result Normalization** (`core/vuln_normalizer.py`) | نعم | عبر `db_service.py` | `cwe_definitions`, `cisa_kev_entries`, `vulnerability_catalog`, `vulnerability_findings` | **PostgreSQL** (`vulnerability_findings` + `vulnerability_catalog`) | فصل كامل بين `scanner_severity` و`effective_severity` والبيانات المرجعية. |
| 7 | **Deduplication** (`core/stage3_vulnerabilities.py:unify_and_save_vulnerabilities`, `core/vuln_normalizer.py`) | لا | عبر `db_service.py` | `vulnerability_findings.raw_output->fingerprint`, `raw_output->sources` | **منطق التطبيق على القرص** (`unified_vulnerabilities.json`) | يتم الدمج في الذاكرة قبل الكتابة للقرص؛ لكن DB لا تفرض تفردًا مما تسبب في **24 مجموعة تكرار**؛ وغياب `finding_sources` يمنع حفظ المصادر علائقيًا. |
| 8 | **Nuclei Template Management** (`core/nuclei_repository_service.py`, `core/template_catalog_indexer.py`, `core/template_selection_service.py`) | نعم | نعم | `template_repository_versions`, `nuclei_templates` | **PostgreSQL + `storage/nuclei/versions/`** | **متكامل وفعّال بالكامل** (`13,897` قالبًا)، لكن الفحوصات (`scan_sessions`) والنتائج (`vulnerability_findings`) غير مرتبطة بهما بـ FK. |
| 9 | **Security Enrichment Engine** (`core/enrichment_service.py`, `core/threat_intel_client.py`) | نعم | نعم (بما فيه Celery Beat) | `vulnerability_catalog`, `finding_cve_links`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata` | **PostgreSQL** (مع Cache في Redis) | متكامل وفعّال ومجدول تلقائيًا عبر Beat (`cisa_kev=1,863`, `cwe=330`, `sync_meta=7`). يلتزم حرفيًا بسياسة "المصادر الرسمية فقط" دون اختلاق CVSS. |
| 10 | **ISAE — AI Analysis Engine** (`routers/ai_analysis.py`, `core/ai_analysis/integration/live_runtime.py`) | نعم (يقرأ بيانات الفحص والإعدادات) | **لا** (إلا إعدادات في `system_settings`) | قراءة: `scan_sessions`, `targets`, `assets`, `vulnerability_findings`, `vulnerability_catalog`, `finding_cve_links`, `cwe_definitions`؛ كتابة إعدادات: `system_settings` | **In-Memory / `tmpfs` RAM** (`EphemeralISAERuntimeStore`, TTL `7200s`) | طبقة DB3 (`db3_repositories.py`) جاهزة لكنها تعمل فقط في اختبارات معزولة على `yemenscan_isae_test_db`. |
| 11 | **Reporting Engine** (`routers/ai_reports.py`, `core/ai_analysis/reporting/`) | نعم (عبر ISAE) | **لا** | قراءة بيانات الفحص من الجداول القديمة؛ `ai_reports` قديم للقراءة فقط | **In-Memory / `tmpfs` RAM** (`EphemeralISAERuntimeStore`) | طبقة `DB3ReportRepository` جاهزة للاختبارات المعزولة فقط؛ التقارير الحية غير محفوظة في PostgreSQL أو القرص الدائم. |
| 12 | **IAM and Audit System** (`routers/auth.py`, `routers/admin_users.py`, `routers/admin_ops.py`, `core/audit_service.py`) | نعم | نعم | `users`, `audit_logs`, `system_settings` (+ جلسات في Redis) | **PostgreSQL** (للحسابات والتدقيق والإعدادات) + **Redis** (للجلسات والـ Rate Limits) | **متكامل ومُتحقق منه بالكامل**. |

### 8.2 خريطة تخزين مخرجات الأدوات الست (Tool-by-Tool Storage Mapping)
| الأداة | المسار التسلسلي (Sequential Mode) | المسار المستقل (Independent Mode) | هل تُسجّل في `scan_artifacts`؟ |
|---|---|---|---|
| **Subfinder** | **File System فقط:** `subdomains.txt`, `subfinder_metadata.json`, `raw_evidence/subfinder_raw.jsonl` (+ عدّاد فقط في `status.json` و`scan_sessions.stats_summary`). **لا يُحفظ في `assets`!** | **File System + PostgreSQL:** `results.json`, `status.json` + `assets` عبر `persist_standalone_results_to_db` (`save_discovered_assets`). | لا (`scan_artifacts` غير موجود). |
| **Naabu** | **File System فقط:** `ports.txt`, `naabu_targets.txt`, `naabu_metadata.json`, `raw_evidence/naabu_raw.jsonl` (+ عدّاد في `stats_summary`). **لا يُحفظ في `assets`!** | **File System + PostgreSQL:** `results.json`, `status.json` + `assets` عبر `persist_standalone_results_to_db`. | لا. |
| **httpx** | **File System + PostgreSQL:** `active_urls.json`, `active_urls.txt`, `httpx_metadata.json`, `raw_evidence/httpx_raw.jsonl` -> تُستورد إلى `assets` (`asset_type='web_service'`) في نهاية الفحص. | **File System + PostgreSQL:** `results.json`, `status.json` + `assets`. | لا. |
| **Kiterunner** | **File System + PostgreSQL:** `api_endpoints.json`, `api_endpoints.txt`, `kiterunner_metadata.json`, `raw_evidence/kiterunner_raw.jsonl` -> تُستورد إلى `assets` (`asset_type='api_endpoint'`, `is_api=True`). | **File System + PostgreSQL:** `results.json`, `status.json` + `assets`. | لا. |
| **Wapiti** | **File System + PostgreSQL:** `wapiti_findings.json`, `wapiti_metadata.json`, `wapiti_scan_plan.json`, `raw_evidence/wapiti_raw.json` -> تُدمج في `unified_vulnerabilities.json` -> تُستورد إلى `vulnerability_findings` + `vulnerability_catalog`. | **File System + PostgreSQL:** `wapiti_raw.json`, `wapiti_findings.json`, `results.json` + `vulnerability_findings` + `vulnerability_catalog`. | لا. |
| **Nuclei** | **File System + PostgreSQL:** `nuclei_findings.json`, `nuclei_metadata.json`, `nuclei_scan_plan.json`, `nuclei_template_manifest.json`, `raw_evidence/nuclei_raw.jsonl` -> تُدمج في `unified_vulnerabilities.json` -> `vulnerability_findings` + `vulnerability_catalog` (+ قراءة القوالب من `nuclei_templates`). | **File System + PostgreSQL:** `results.json`, `status.json` + `vulnerability_findings` + `vulnerability_catalog` (+ قراءة القوالب من `nuclei_templates`). | لا. |

### 8.3 العمليات الخلفية ومعالجة الفشل والإلغاء والاستئناف
- **الفشل والإلغاء:** يعتمد الإلغاء على ملف علامة على القرص (`scans/<scan_id>/.cancelled`) + تحديث `status.json` + `complete_scan_session(status="stopped"/"failed")`. كما يتضمن `main.py:_reconcile_orphaned_scans_on_startup()` آلية تصالح عند إعادة تشغيل الحاوية لإغلاق الفحوصات اليتيمة في PG والقرص.
- **الاستئناف (`resume=True`):** يعتمد بالكامل على فحص ملفات القرص (`waf_bypass.json`, `subfinder_metadata.json`, إلخ) في `core/pipeline.py` بدل قراءة حالات `scan_stages` من PostgreSQL؛ وعند إعادة الاستيراد يحذف `ingest_scan_from_directory` صفوف `vulnerability_findings` السابقة لنفس `scan_id` ويعيد إدخالها (بدل Idempotent Upsert على `finding_key`).
- **التزامن (`Concurrent Workers`):** بوابة التزامن في `core/platform_settings.py:try_acquire_worker_execution_slot` تستخدم قفلًا استشاريًا ذريًا `pg_advisory_xact_lock` على PostgreSQL لمنع تجاوز `worker_queue_concurrency` مع إعادة جدولة المهام عبر `self.retry`. كما يستخدم `get_or_create_catalog_entry` تعليمة `ON CONFLICT (cve_id) DO NOTHING` لصفوف CVE، بينما تفتقر صفوف غير-CVE في `vulnerability_catalog` وصفوف `vulnerability_findings` و`assets` إلى قيود `UNIQUE` ذرية تحميها من السباق.

---

## 9. تقييم التخزين الهجين (Hybrid Storage Assessment)

| المعيار المرجعي في الفصل الرابع | الحالة الفعلية في YemScan | التقييم والأدلة |
|---|---|---|
| **تسجيل الملفات في `scan_artifacts`** | **غير مطبّق** | جدول `scan_artifacts` غير موجود؛ جميع ملفات `scans/` (`~25–35` ملفًا لكل فحص تسلسلي مكتمل) غير مسجلة في PostgreSQL. |
| **الربط بين الملفات والفحوصات والمراحل** | **ضمني عبر المسار فقط** | يعتمد الربط على اسم المجلد `scans/<scan_id>/` دون أي مفاتيح أجنبية لـ `scan_id` أو `stage_id` في DB. |
| **التطابق بين ملفات القرص وقاعدة البيانات** | **انحراف واضح (Drift)** | توجد **`48` جلسة في `scan_sessions`** مقابل **`20` مجلدًا فقط في `scans/`**: (`29` صفًا في PG بلا مجلد على القرص — أغلبها فحوصات قديمة `2026-12-03`–`2026-12-09`؛ و**`1` مجلد يتيم على القرص بلا صف في PG** هو `standalone_subfinder_20261221_232430_3e0400_secret-target.example.com`). أما `storage/nuclei/versions/e85c18d6-...` فمطابق تمامًا لـ `template_repository_versions.repository_path`. |
| **تسجيل حجم الملف وبصمة `SHA-256`** | **جزئي جدًا** | يُحسب `SHA-256` لقوالب Nuclei (`nuclei_templates.content_hash`, `template_repository_versions.snapshot_hash`), لقائمة كلمات Kiterunner, ولملفات تقارير ISAE في الذاكرة؛ **لكن لا يُحسب أو يُحفظ أي `SHA-256` أو حجم لملفات مخرجات الفحوصات الخام في `scans/`**. |
| **استخدام `status.json` بديلًا عن DB** | **نعم — استبدال تشغيلي حقيقي** | يُستخدم `status.json` فعليًا كمخزن حالة حيّ ومصدر للتقدم والمراحل والسجلات أثناء التنفيذ (وليس مجرد سجل أرشيفي)، ولا تُحدّث DB تفصيليًا إلا بعد انتهاء الفحص/المرحلة. |
| **حماية الملفات من الوصول غير المصرح به** | **جيد على مستوى API** | `core/session.py:get_session_dir` و`validate_scan_id` يمنعان Path Traversal وSymlinks، وكل نقاط التنزيل تمر بـ `resolve_owned_scan_session`، وأسماء الفحوصات الحديثة (`2026-12-22`) تستخدم معرفات مبهمة (`scan_YYYYMMDD_HHMMSS_<12-hex>`) لا تسرب اسم النطاق. |
| **التشفير أثناء السكون (Encryption at Rest)** | **غير مطبّق** | جميع ملفات `scans/` وجداول `yemenscan_db` مخزنة بصيغة نصية/JSON واضحة دون تشفير؛ ومخرجات ISAE محجوبة عن التخزين الدائم وتعيش في `tmpfs` فقط حتى تنفيذ `ADR-007`. |

---

## 10. مراجعة النتائج والإثراء الأمني (Findings & Security Enrichment Assessment)

- **القدرة الحالية على الحفظ:**
  - تحفظ قاعدة البيانات الحالية بكفاءة عالية: `CVE` (بما فيه تعدد CVEs عبر `finding_cve_links` وإن كان فارغًا حاليًا لخلو النتائج الحية من CVEs)، و`CWE` (`cwe_definitions`: `330` سجلًا متزامنًا مع MITRE CWE `4.21`)، و`OWASP Top 10:2025` و`2021` و`OWASP API 2023` (مع قصر الأخير على سياق API)، و`CVSS Score / Vector / Version / Severity / Source / Source Type / Multi-Assessments` (`cvss_assessments` JSONB)، و`CISA KEV` (`1,863` سجلًا متزامنًا)، و`FIRST EPSS` (حالة `STALE` لسجلّين منذ `2026-12-19`).
  - **سياسة عدم الاختلاق (Zero Fabrication):** مُثبتة في الكود (`core/vuln_normalizer.py`, `core/enrichment_service.py`) والبيانات الحية: `cwe_definitions` فيه `0/330` صفًا يحمل `default_cvss_score`، و`42/71` صفًا في `vulnerability_catalog` جرى عزل قيمها القديمة في `legacy_audit_snapshot`، و`2` CVE اختباريين مصطنعين معزولان بحالة `QUARANTINED_TEST`.
  - **الفصل بين الإثراء المرجعي والذكاء الاصطناعي:** مفصول بصرامة معماريًا (`core/enrichment_service.py` و`vulnerability_catalog` كمصادر مرجعية رسمية غير قابلة للتعديل من ISAE، و`reference_snapshot` ثابت يُمرر إلى ISAE والتحقق منه في `ValidationGateway`).
- **الفجوات المتبقية في النتائج والإثراء:**
  1. عدم ربط النتيجة بأصل محدد (`assets.id` FK) أو بقالب Nuclei (`nuclei_templates.id` FK) أو بملف الدليل (`scan_artifacts.id` FK).
  2. عدم حفظ مصادر الاكتشاف المتعددة في جدول علائقي (`finding_sources`)؛ بل تُخزن فقط كقائمة نصية داخل `raw_output->sources` (ولوحظ وجود `474/475` نتيجة تحتوي على مفتاح `sources` لكن `0` نتائج متعددة المصادر حاليًا، مع وجود `24` مجموعة تكرار غير مدمجة في PG).
  3. بقاء العمودين المهملين `default_cvss_score` و`default_cvss_vector` فعليًا في جدول `cwe_definitions` في PostgreSQL رغم حذفهما من نموذج ORM `CWEDefinition` (**Schema Drift**)، وبقاء العمود المهمل `risk_priority` في `vulnerability_catalog`.

---

## 11. حالة الترحيل وAlembic (Migration Status)

| الجانب | الحالة الفعلية المؤكدة | الأدلة |
|---|---|---|
| **Alembic Installation** | **غير مثبّت / غير مهيأ** | لا يوجد `alembic` في `requirements.txt`، لا يوجد مجلد `alembic/` أو `migrations/` أو ملف `alembic.ini`. |
| **Alembic Current Revision / Heads / History** | **غير موجود (`N/A`)** | لا يوجد جدول `alembic_version` في `yemenscan_db`. |
| **آلية إنشاء وتعديل المخطط الحالية** | **يدوية خارج Alembic** | `main.py:415` (`Base.metadata.create_all(bind=engine)`) + `init_db.py:migrate_schema()` (قائمة عبارات SQL يدوية تُنفَّذ مع ابتلاع الاستثناءات عبر `logger.warning`). |
| **ملفات الترحيل المعزولة الموجودة** | **للاختبار فقط (محظورة على الإنتاج)** | `models/db3_revision2_migration.py` ينفذ ترقية `Rev1 -> Rev2` ولكن دالة `assert_isolated_test_database()` ترفض بصرامة التنفيذ على `yemenscan_db` أو أي قاعدة تحتوي على `scan_sessions`/`targets`. |
| **الانحراف بين ORM وPostgreSQL الحي (Schema Drift)** | **تم رصد 5 انحرافات فعلية:** | 1. `cwe_definitions` في PG يحتوي على عمودين محذوفين من ORM (`default_cvss_score`, `default_cvss_vector`).<br>2. `system_settings.description` نوعه في PG `varchar(255)` بينما في ORM `Text`.<br>3. `vulnerability_catalog.enrichment_status` الافتراضي في PG `'pending'` (أحرف صغيرة) بينما في ORM و`init_db.py` `'PENDING'`.<br>4. `nuclei_templates.ck_nuclei_templates_content_hash` في PG يفحص الطول فقط دون Regex السداسي.<br>5. `15` فهرسًا مكررًا في PG لم تُنظّف (10 فهارس `ix_*_id` على PKs + 5 فهارس مكررة على أعمدة عادية) واختلاف ترتيب `ix_audit_logs_created_at` (ASC فعليًا بدل DESC في `init_db.py`). |
| **إمكانية الترحيل الآمن دون فقدان البيانات** | **نعم — ممكنة بدرجة عالية من الأمان** | حجم البيانات الحية صغير ومنضبط (`2` مستخدمين، `7` أهداف، `48` فحصًا، `337` أصلًا، `475` نتيجة، `47` سجل تدقيق، `13,897` قالب Nuclei، `1,863` KEV، `330` CWE)، وخالٍ من السجلات اليتيمة (`0` orphans) أو الفحوصات غير المملوكة (`0` unowned). |

---

## 12. مراجعة الفهارس والأداء والمعاملات (Indexes, Performance & Concurrency)

### 12.1 جرد الفهارس في `yemenscan_db` (`88` فهرسًا إجماليًا)
- **B-Tree Indexes:** `82` فهرسًا (تشمل مفاتيح PK وUNIQUE وفهارس FKs وفهارس الاستعلام).
- **GIN Indexes:** `6` فهارس:
  - `nuclei_templates`: `ix_nuclei_templates_tags_gin`, `ix_nuclei_templates_protocols_gin`, `ix_nuclei_templates_cve_ids_gin`, و**Full-Text Search GIN** `ix_nuclei_templates_name_fts`.
  - `vulnerability_catalog`: `ix_vulnerability_catalog_cwe_ids_gin`, `ix_vulnerability_catalog_refs_gin`.
  - `vulnerability_findings`: `ix_vulnerability_findings_raw_gin` (`3,584 kB` — لم يُستخدم أبدًا: `idx_scan = 0`).
- **Partial Indexes:** `3` فهارس: `uq_template_repo_single_active`, `ix_nuclei_templates_seq_eligible`, `ix_nuclei_templates_ind_eligible`.
- **Composite Indexes:** `5` فهارس رئيسية (`uq_targets_owner_domain`, `ix_scan_sessions_owner_started`, `uq_finding_cve_links_finding_cve`, `ix_nuclei_templates_repo_sev`, `ix_nuclei_templates_repo_status`, إضافة إلى `uq_nuclei_templates_repo_tid` و`uq_nuclei_templates_repo_path`).

### 12.2 الفهارس المكررة والمفقودة وغير المستخدمة
- **15 فهرسًا مكررًا بالكامل (Redundant Indexes):**
  - **10 فهارس `ix_<table>_id`** مكررة مع `<table>_pkey` على الجداول ذات المفتاح التسلسلي (`ai_reports`, `assets`, `audit_logs`, `finding_cve_links`, `scan_sessions`, `system_settings`, `targets`, `users`, `vulnerability_catalog`, `vulnerability_findings`) بسبب كتابة `primary_key=True, index=True` في نماذج SQLAlchemy.
  - **5 فهارس مكررة نتيجة تداخل ORM و`init_db.py`:**
    1. `cisa_kev_entries`: `ix_cisa_kev_entries_ransomware` = `ix_cisa_kev_entries_known_ransomware_campaign_use`
    2. `cwe_definitions`: `ix_cwe_definitions_owasp2021` = `ix_cwe_definitions_owasp_2021`
    3. `nuclei_templates`: `ix_nuclei_templates_repo_id` = `ix_nuclei_templates_repository_version_id`
    4. `template_repository_versions`: `ix_template_repo_version_commit` = `ix_template_repository_versions_upstream_commit`
    5. `template_repository_versions`: `ix_template_repo_version_hash` = `ix_template_repository_versions_snapshot_hash`
- **فهارس ثقيلة غير مستخدمة (`idx_scan = 0`):** `ix_vulnerability_findings_raw_gin` (`3.58 MB`, `0` scans)؛ وفهارس `nuclei_templates` على الجداول الضخمة (`tags_gin`, `protocols_gin`, `cve_ids_gin`, `name_fts`) صالحة للبحث المستقبلي لكن يجب مراقبة استخدامها مع استعلامات محرك الاختيار.
- **فهارس مفقودة مهمة في المخطط الحالي:**
  - فهرس فريد لـ `(scan_id, url)` على `assets` لمنع التكرار الذري.
  - فهرس فريد لمفتاح منع التكرار على `vulnerability_findings` (سيُحلّ عبر `uq_findings_scan_key` في `findings`).
  - فهرس على `vulnerability_catalog.title` أو `source_provenance->>'catalog_identity_key'`؛ حاليًا يعاني `vulnerability_catalog` من **`2,915` عملية `seq_scan`** بسبب جلب جميع صفوف `cve_id IS NULL` وفحصها في Python (`core/db_service.py:686-695`)!
- **مراجعة المعاملات والتزامن:**
  - يتم التعامل مع `rollback()` بوضوح في `core/db_service.py`، وتُستخدم جلسات قصيرة العمر مستقلة في `core/audit_service.py` حتى لا يضيع سجل التدقيق عند فشل الطلب.
  - يتم حماية آخر مسؤول نشط بـ `SELECT ... FOR UPDATE` (`routers/admin_users.py`) وحماية تزامن العمال بـ `pg_advisory_xact_lock` (`core/platform_settings.py`).
  - **نقطة ضعف تزامنية:** `save_discovered_assets` و`ingest_vulnerabilities` و`get_or_create_catalog_entry` لغير-CVE تعتمد على نمط `Check-Then-Insert` في Python دون قيد `UNIQUE` أو `ON CONFLICT` في PostgreSQL.

---

## 13. الجداول الإضافية والقديمة (Legacy and Additional Tables)

توجد **`11` جدولًا** في `yemenscan_db` خارج أسماء الكيانات الـ 14 (إضافةً إلى `assets` القديم)، و**`4` جداول إضافية** في `models/target_schema.py` لـ ISAE Phase 11. فيما يلي التصنيف المدعوم بالأدلة (دون اقتراح حذف أي جدول لمجرد عدم وروده في الفصل الرابع):

| الجدول | الموقع | عدد الصفوف في PG | التصنيف المعتمد | الدليل التشغيلي والتوصية |
|---|---|---|---|---|
| `audit_logs` | `yemenscan_db` + `models/audit.py` | `47` | **Required Operational Table** (`VALID EXTENSION`) | مطلوب إلزاميًا لتدقيق الأمان والعمليات الإدارية (IAM Phase 05)، محمي بـ Triggers، ويُكتب ويُقرأ منه فعليًا في `core/audit_service.py` و`routers/admin_ops.py`. **يُحفظ ويُدمج رسميًا ضمن المخطط المستهدف.** |
| `system_settings` | `yemenscan_db` + `models/scan.py` | `9` | **Required Operational Table** (`VALID EXTENSION`) | يخزن إعدادات التشغيل المركزية (`platform_iam_execution_settings`, `isae_runtime_settings`, `isae_user_prefs_1`, وغيرها) ويُقرأ منه فعليًا في `core/platform_settings.py` و`live_runtime.py` و`admin_ops.py`. **يُحفظ.** |
| `cwe_definitions` | `yemenscan_db` + `models/scan.py` | `330` | **Valid Design Extension** | مرآة مرجعية رسمية محلية لـ MITRE CWE 4.21 وربطها الرسمي بـ OWASP 2025/2021/API 2023؛ تُستخدم فعليًا في `core/enrichment_service.py` و`main.py` و`live_runtime.py`. **يُحفظ مع إزالة العمودين المهملين `default_cvss_*` فقط.** |
| `cisa_kev_entries` | `yemenscan_db` + `models/scan.py` | `1,863` | **Valid Design Extension** | مرآة ذرية رسمية لكتالوج CISA KEV تُزامَن يوميًا عبر Celery Beat (`sync-cisa-kev-daily`) وتُستخدم فعليًا في الإثراء. **يُحفظ.** |
| `enrichment_sync_metadata` | `yemenscan_db` + `models/scan.py` | `7` | **Required Operational Table** (`VALID EXTENSION`) | يتتبع حالة وإصدارات ومواعيد مزامنة مصادر الإثراء السبعة (`cisa_kev`, `first_epss`, `mitre_cwe`, `nist_nvd`, `owasp_*`). **يُحفظ.** |
| `targets` | `yemenscan_db` + `models/scan.py` | `7` | **Legacy but Still Used** | جدول قديم يُستخدم فعليًا مع `scan_sessions`؛ دوره مغطى ضمن `scan_jobs` (`target`, `target_type`, `user_id`). يُرحّل تدريجيًا إلى `scan_jobs` ثم يُؤرشف/يُزال بعد القطع الكامل. |
| `scan_sessions` | `yemenscan_db` + `models/scan.py` | `48` | **Legacy but Still Used** | العمود الفقري التشغيلي الحالي لجميع الفحوصات وعزل الملكية؛ يُستبدل بـ `scan_jobs` + `scan_stages` في DB.3 مع ترحيل كامل للسجلات الـ 48 دون فقدان. |
| `vulnerability_findings` | `yemenscan_db` + `models/scan.py` | `475` | **Legacy but Still Used** | مخزن النتائج الأمنية التشغيلي الحالي؛ يُستبدل بـ `findings` + `finding_sources` بعد ربط كل نتيجة بـ `asset_id` (أو `Root Target Asset`). |
| `vulnerability_catalog` | `yemenscan_db` + `models/scan.py` | `71` | **Duplicate Responsibility** (واستخدام نشط) | يؤدي وظيفة مزدوجة: (أ) كتالوج ثغرات غير-CVE قديم + (ب) مخزن إثراء مرجعي لـ CVE (CVSS/EPSS/KEV/OWASP). يتداخل مسؤوليةً مع `security_references` و`findings`؛ يجب فصل بيانات إثراء CVE المرجعية (أو دمجها في `security_references` + حقل JSONB للمقاييس الرسمية) عن تفاصيل النتيجة. |
| `finding_cve_links` | `yemenscan_db` + `models/scan.py` | `0` | **Duplicate Responsibility** (Legacy but Wired) | مربوط برمجيًا في `core/db_service.py` و`main.py` و`enrichment_service.py`، لكن صفوفه `0` ودوره جزء فرعي من `finding_references` المعتمد في الفصل الرابع. يُستبدل بـ `finding_references` عند الانتقال إلى DB.3. |
| `ai_reports` | `yemenscan_db` + `models/scan.py` | `6` | **Legacy and Unused** (Read-Only Historical) | لم يعد يكتب إليه أي محرك بعد إزالة محرك الذكاء الاصطناعي القديم (`test_legacy_ai_removal.py` و`core/db_service.py:1414`). يحتوي على `6` سجلات تاريخية للقراءة فقط؛ يُؤرشف أو يُحتفظ به كجدول أرشيفي منفصل (`ai_reports_legacy`) ولا يُنسب إلى ISAE. |
| `ai_analysis_checkpoints`, `ai_analysis_repair_budgets`, `ai_human_reviews`, `ai_privacy_attestation_uses` | `models/target_schema.py` + `yemenscan_isae_test_db` فقط | غير موجودة في `yemenscan_db` | **Valid Design Extension** (`MODEL ONLY`) | امتدادات معمارية معتمدة في Phase 11 (DB3 Rev 2) لضمان استئناف الدفعات وحدود الإصلاح والمراجعة البشرية ومنع إعادة استخدام شهادات الخصوصية عبر العمال. |

---

## 14. مخطط ERD لقاعدة البيانات الفعلية الحالية (Current Live ERD)

يعكس المخطط التالي **البنية الفعلية الحية في `yemenscan_db` فقط** (15 جدولًا و10 مفاتيح أجنبية فعلية)، وليس مخطط الفصل الرابع المستهدف:

```mermaid
erDiagram
    users {
        int id PK
        varchar username UK
        varchar email UK
        varchar full_name
        varchar hashed_password
        varchar role
        boolean is_active
        int auth_version
        timestamptz created_at
        timestamptz updated_at
    }

    targets {
        int id PK
        int owner_id FK
        varchar domain_name
        varchar organization
        text description
        timestamptz last_scanned_at
        timestamptz created_at
    }

    scan_sessions {
        int id PK
        varchar scan_id UK
        int target_id FK
        int owner_id FK
        varchar status
        varchar current_stage
        int progress
        jsonb stats_summary
        jsonb execution_logs
        timestamptz started_at
        timestamptz completed_at
    }

    assets {
        int id PK
        varchar scan_id FK
        varchar url
        text open_ports
        jsonb tech_stack
        boolean is_api
        varchar asset_type
        int status_code
    }

    vulnerability_catalog {
        int id PK
        varchar cve_id UK
        varchar cwe_id
        float cvss_score
        varchar cvss_vector
        varchar cvss_status
        varchar owasp_category
        varchar owasp_status
        boolean is_cisa_kev
        float epss_score
        varchar enrichment_status
        varchar title
        jsonb source_provenance
    }

    vulnerability_findings {
        int id PK
        varchar scan_id FK
        int catalog_id FK
        varchar affected_url
        varchar severity
        varchar scanner_severity
        varchar effective_severity
        varchar severity_source
        boolean is_api_context
        varchar source
        varchar status
        text evidence
        jsonb raw_output
        timestamptz discovered_at
    }

    finding_cve_links {
        int id PK
        int finding_id FK
        int catalog_id FK
        varchar cve_id
        boolean is_primary
        timestamptz created_at
    }

    ai_reports {
        int id PK
        varchar scan_id FK
        text executive_report
        text technical_report
        varchar model_used
        jsonb report_metadata
        timestamptz created_at
    }

    template_repository_versions {
        varchar id PK
        varchar upstream_version
        varchar upstream_commit
        varchar repository_path
        varchar snapshot_hash
        varchar policy_version
        varchar status
        text error_message
        timestamptz created_at
        timestamptz published_at
    }

    nuclei_templates {
        uuid id PK
        varchar repository_version_id FK
        varchar template_id
        varchar name
        varchar severity
        varchar_array tags
        varchar_array protocols
        varchar_array cve_ids
        varchar_array cwe_ids
        varchar relative_path
        varchar content_hash
        varchar security_status
        boolean sequential_eligible
        boolean independent_eligible
        jsonb metadata
        jsonb policy_details
    }

    audit_logs {
        int id PK
        varchar event_id UK
        timestamptz created_at
        varchar category
        varchar event_type
        varchar severity
        int actor_user_id
        varchar actor_username
        varchar outcome
        varchar summary
        jsonb details
    }

    system_settings {
        int id PK
        varchar key UK
        text value
        varchar description
        timestamptz updated_at
    }

    cwe_definitions {
        varchar cwe_id PK
        varchar name
        varchar cwe_version
        jsonb owasp_2025
        varchar owasp_2021
        varchar owasp_api_2023
        timestamptz updated_at
    }

    cisa_kev_entries {
        varchar cve_id PK
        varchar vendor_project
        varchar product
        varchar date_added
        boolean is_active
        timestamptz synced_at
    }

    enrichment_sync_metadata {
        varchar source_name PK
        varchar source_version
        int record_count
        varchar status
        timestamptz last_successful_sync
    }

    users ||--o{ targets : "owns (RESTRICT)"
    users ||--o{ scan_sessions : "owns (RESTRICT)"
    targets ||--o{ scan_sessions : "has scans (CASCADE)"
    scan_sessions ||--o{ assets : "discovers (CASCADE via scan_id)"
    scan_sessions ||--o{ vulnerability_findings : "detects (CASCADE via scan_id)"
    scan_sessions ||--o{ ai_reports : "legacy reports (CASCADE via scan_id)"
    vulnerability_catalog ||--o{ vulnerability_findings : "classifies (SET NULL)"
    vulnerability_findings ||--o{ finding_cve_links : "links CVEs (CASCADE)"
    vulnerability_catalog ||--o{ finding_cve_links : "referenced by (CASCADE)"
    template_repository_versions ||--o{ nuclei_templates : "contains (RESTRICT)"
```

*(ملاحظة بصرية: الجداول `audit_logs`, `system_settings`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata` وكتالوج `template_repository_versions`/`nuclei_templates` معزولة علائقيًا عن `scan_sessions` في المخطط الحي حاليًا ولا توجد مفاتيح أجنبية تربطها بالفحوصات أو النتائج.)*

---

## 15. الفجوات والمخاطر المحددة (Identified Gaps and Risks)

| Gap ID | Component | Current State | Expected State | Impact | Priority | Recommended Action |
|---|---|---|---|---|---|---|
| `GAP-01` | **Core Schema Convergence (10 Missing Entities)** | `10` كيانات من الفصل الرابع (`scan_jobs`, `scan_stages`, `scan_artifacts`, `asset_relationships`, `findings`, `finding_sources`, `security_references`, `finding_references`, `ai_analyses`, `reports`) موجودة فقط في `models/target_schema.py` وغائبة عن `yemenscan_db`. | تطبيق المخطط المستهدف الموحد في `yemenscan_db` عبر Alembic وربط المحركات التشغيلية به. | ازدواجية معمارية مستمرة، استحالة تحقيق متطلبات التتبع والمصدر والتقارير الدائمة الموثقة في الفصل الرابع. | **P0 — Critical** | تنفيذ خطة DB.3 عبر Alembic على مراحل مع ترحيل بيانات غير تدميري (انظر القسم 17). |
| `GAP-02` | **Alembic & Schema Lifecycle Management** | لا يوجد `alembic` ولا `alembic_version`؛ يعتمد التشغيل على `Base.metadata.create_all` في `main.py` وسكربت SQL يدوي في `init_db.py` مع 5 انحرافات Schema Drift. | إدارة كاملة لـ DDL عبر Alembic Revisions مع `upgrade()`/`downgrade()` وإيقاف `create_all()` في الإنتاج. | مخاطر تعطل الترقيات المستقبلية وصعوبة التراجع الآمن واستمرار Schema Drift. | **P0 — Critical** | تثبيت Alembic، إنشاء Baseline Revision، ثم ترحيلات منظمة ومختبرة قبل الإنتاج. |
| `GAP-03` | **ISAE Analyses & Reports Durability + ADR-007 Encryption** | مخرجات ISAE والتقارير الحية محفوظة في RAM/`tmpfs` فقط (`TTL=7200s`)؛ لا يوجد تشفير أثناء السكون (`cryptography` غير مثبّتة، `ADR-007` مجرد Protocol). | حفظ دائم ومشفّر (AES-256-GCM / Envelope Encryption) لتحليلات ISAE وتقاريرها في `ai_analyses` و`reports` والقرص. | فقدان جميع تحليلات وتقارير المستخدمين بعد ساعتين أو عند إعادة تشغيل الحاوية؛ وتخزين ملفات `scans/` الحالية بلا تشفير. | **P0 — Critical** | إكمال طبقة `CentralizedDataProtectionBoundary` (ADR-007) وربط `DB3AnalysisRecordRepository` و`DB3ReportRepository` بـ `yemenscan_db`. |
| `GAP-04` | **Hybrid Storage & Artifact Registry (`scan_artifacts`)** | لا يوجد سجل للملفات أو `SHA-256`؛ `status.json` بديل حي لـ DB؛ `29` صفًا في DB بلا مجلد على القرص ومجلد يتيم على القرص بلا صف في DB. | تسجيل كل مخرج/دليل/تقرير في `scan_artifacts` مع الحجم و`SHA-256`، واعتماد PG مصدر حقيقة لحالة الفحص والمراحل. | تعذر التحقق من سلامة الأدلة، انحراف القرص عن قاعدة البيانات، وهشاشة الاستئناف عند فقدان ملف محلي. | **P1 — High** | تفعيل `scan_stages` و`scan_artifacts` وتحديث `core/pipeline.py` و`core/execution_engine.py` لتسجيل كل ملف وحساب SHA-256 تلقائيًا. |
| `GAP-05` | **Findings Deduplication & Asset/Template Provenance** | لا يوجد `asset_id FK` أو `nuclei_template_id FK` أو `finding_key UNIQUE` في `vulnerability_findings`؛ رُصدت **`24` مجموعة تكرار** في النتائج و**`19` مجموعة تكرار** في عناوين `vulnerability_catalog`. | ربط كل نتيجة بـ `asset_id NOT NULL` (أو `Root Target Asset`)، وفرض `UNIQUE (scan_id, finding_key)`، وحفظ كل مصادر الاكتشاف في `finding_sources` وربط `scan_jobs.repository_version_id`. | تضخم أعداد الثغرات المكررة، فقدان التتبع الدقيق للأصل والقالب والملف الداعم، وغياب Cross-Scan Integrity في PG. | **P1 — High** | الانتقال إلى `findings` + `finding_sources` + `assets` الجديد وتنظيف التكرارات أثناء الترحيل. |
| `GAP-06` | **Subfinder & Naabu Asset Persistence + Topology** | مخرجات `Subfinder` (`subdomains.txt`) و`Naabu` (`ports.txt`) لا تُحفظ في جدول `assets` خلال الفحص المتسلسل، ولا يوجد جدول `asset_relationships`. | حفظ جميع أنواع الأصول (`root_target`, `subdomain`, `ip`, `port`, `web_service`, `api_endpoint`) وعلاقاتها الطوبولوجية في `assets` و`asset_relationships`. | نقص تمثيل سطح الهجوم داخل PostgreSQL واعتماد جزئي على ملفات نصية مسطحة. | **P1 — High** | تحديث `save_discovered_assets` / محرك الترحيل لاستيعاب مخرجات Stage 1 وStage 2 وبناء حواف `asset_relationships`. |
| `GAP-07` | **Users Schema Alignment (`password_hash`, `status`, `email`, `role`)** | اختلاف أسماء/أنواع الأعمدة بين `users` الحي (`hashed_password`, `is_active: bool`, `email`, `role: admin/user`) و`TargetUser` (`password_hash`, `status: varchar`, بدون `email`, `role: User/System Administrator`). | عقد موحد واضح لجدول `users` يحافظ على `email` و`auth_version` (أو يوثق القرار النهائي) ويوحّد `status` و`role` وقيم `CHECK`. | تعارض محتمل في المصادقة عند دمج DB3 إذا طُبّق `TargetUser` حرفيًا دون مواءمة IAM Phase 06. | **P1 — High** | اعتماد جدول `users` الموحد في القسم 16 (الإبقاء على `email` و`auth_version` وتوحيد `role IN ('admin','user')` و`status`). |
| `GAP-08` | **Redundant Indexes & Unindexed Catalog Lookups** | `15` فهرسًا مكررًا (`ix_*_id` + 5 فهارس مكررة)، فهرس GIN ثقيل غير مستخدم (`3.58 MB`)، و`2,915` مسحًا تسلسليًا (`seq_scan`) على `vulnerability_catalog`. | إزالة الفهارس الـ 15 المكررة، وفهرسة مفاتيح البحث الفعلية، وضبط قيد `ck_nuclei_templates_content_hash` بالصيغة السداسية. | هدر مساحة وتكلفة كتابة إضافية وتباطؤ استعلامات الكتالوج مع نمو البيانات. | **P2 — Medium** | تنفيذ Alembic Revision 1 لتنظيف الفهارس المكررة ومواءمة قيد Regex لـ `nuclei_templates`. |
| `GAP-09` | **ORM / PostgreSQL Schema Drift & Compatibility Exports** | بقاء `default_cvss_score`/`default_cvss_vector` في PG `cwe_definitions`، و`description VARCHAR(255)` بدل `TEXT`، وافتراضي `'pending'` بدل `'PENDING'`، ونقص تصديرات `models.py` و`test_target_schema_alignment.py`. | تطابق 100% بين Alembic DDL وSQLAlchemy Models والاختبارات. | أخطاء صامتة عند إنشاء بيئات جديدة من الصفر مقارنة بـ `yemenscan_db` الحالي. | **P2 — Medium** | تصحيح الانحرافات في Revision 1 وتوحيد `models.py` و`models/__init__.py` وتحديث الاختبارات. |
| `GAP-10` | **Defense-in-Depth DB Controls (Check Constraints & Optional RLS)** | لا توجد قيود `CHECK` على حالات/شدة الجداول التشغيلية القديمة، وRLS غير مفعّل (اعتماد كامل على Application-Level Authorization). | إضافة قيود `CHECK` صارمة في المخطط المستهدف، ودراسة تفعيل RLS لاحقًا كطبقة دفاع ثانية اختيارية عبر `SET LOCAL app.current_user_id`. | اعتماد كلي على خلو التطبيق من أخطاء برمجية في تصفية `user_id` ومنع القيم الشاذة. | **P3 — Low** | فرض `CHECK` Constraints ضمن ترحيلات DB3 وتوثيق سياسة العزل الطبقي. |

---

## 16. المخطط المستهدف الموصى به لقاعدة البيانات (Recommended Target Database Schema)

بدل الاختيار الحدي بين "إلغاء كل ما بُني" أو "الإبقاء على الوضع القديم"، يوصي التدقيق بـ **استكمال وتوحيد المخطط المستهدف (`DB3 Revision 2`) مع دمج الإضافات التشغيلية المعتمدة** ليصبح المخطط الإنتاجي النهائي مكونًا من **`23` جدولًا متكاملًا بلا ازدواجية مسؤوليات**:

1. **الكيانات الـ 14 المعتمدة في الفصل الرابع (مُحدَّثة وموائَمة):**
   - `users`: توحيد `models/user.py` مع `TargetUser` -> الإبقاء على `id (INTEGER)`, `username`, `email (UNIQUE — لحين قرار منتجي بخلافه)`, `full_name`, `password_hash`, `role CHECK IN ('admin','user')`, `status CHECK IN ('active','disabled','locked')`, `auth_version (INTEGER NOT NULL DEFAULT 1)`, `encryption_metadata (JSONB NULL)`, `created_at`, `updated_at`.
   - `template_repository_versions` (محفوظ كما هو مع إزالة الفهرسين المكررين).
   - `nuclei_templates` (محفوظ كما هو مع ترقية Regex لـ `ck_nuclei_templates_content_hash` وإزالة الفهرس المكرر).
   - `scan_jobs`, `scan_stages`, `scan_artifacts`, `assets` (نسخة UUID ذات 9 أعمدة + `Root Target Asset`), `asset_relationships` (Composite PK), `findings`, `finding_sources`, `security_references` (موسَّع أو مرتبط بسجل الإثراء المرجعي لـ CVE لحفظ CVSS/EPSS/KEV/Provenance دون فقدان دقة محرك الإثراء الحالي)، `finding_references` (Composite PK), `ai_analyses` (DB3 Rev 2), `reports` (DB3 Rev 2).
2. **امتدادات ISAE Phase 11 المعتمدة (4 جداول):**
   - `ai_analysis_checkpoints`, `ai_analysis_repair_budgets`, `ai_human_reviews`, `ai_privacy_attestation_uses`.
3. **الجداول التشغيلية والمرجعية الأساسية المعتمدة (5 جداول — تُحفظ وتُدار عبر Alembic):**
   - `audit_logs` (مع إبقاء PostgreSQL Triggers لمنع `UPDATE`/`DELETE`/`TRUNCATE`).
   - `system_settings`.
   - `cwe_definitions` (بعد حذف العمودين المهملين `default_cvss_score` و`default_cvss_vector`).
   - `cisa_kev_entries`.
   - `enrichment_sync_metadata`.
4. **الجداول القديمة المؤرشفة ثم المُزالة بعد القطع المُتحقق منه:**
   - `targets`, `scan_sessions`, القديم `assets`, `vulnerability_findings`, `vulnerability_catalog`, `finding_cve_links`, و`ai_reports` (يُحتفظ بها مؤقتًا بلاحقة `_legacy` خلال فترة التحقق بعد الترحيل، ثم تُؤرشف كنسخة `pg_dump` قبل أي إسقاط مستقبلي).

---

## 17. خارطة طريق التنفيذ والترحيل الآمن (Proposed Implementation & Migration Roadmap)

> **تنبيه:** هذه الخطة مقترحة للمراجعة والاعتماد فقط، ولم يتم تنفيذ أي خطوة منها خلال هذه المهمة.

### المرحلة 0 — التحضير والنسخ الاحتياطي وتهيئة Alembic (Zero Downtime / Zero Data Risk)
1. أخذ نسخة احتياطية منطقية كاملة من `yemenscan_db` (`pg_dump -Fc`) ونسخة من مجلدي `scans/` و`storage/`.
2. إضافة `alembic` إلى `requirements.txt` وتهيئة `alembic/` موجهة حصريًا إلى PostgreSQL، وإنشاء **Baseline Revision (`rev_0001`)** تصف الحالة الفعلية الحالية لـ `yemenscan_db` والوسم عليها عبر `alembic stamp` في بيئة الاختبار أولًا.
3. إزالة استدعاء `Base.metadata.create_all(bind=engine)` من `main.py:on_startup()` بمجرد تسليم إدارة المخطط إلى Alembic، وتحويل `init_db.py` إلى أداة Seed وتحقق فقط.

### المرحلة 1 — تنظيف Schema Drift ومواءمة الجداول المحفوظة (`rev_0002`, Additive / Non-Destructive)
1. حذف الـ `15` فهرسًا المكررًا في `yemenscan_db` (منها 10 فهارس `ix_*_id` و5 فهارس مكررة) وفحص جدوى إزالة `ix_vulnerability_findings_raw_gin`.
2. ترقية `ck_nuclei_templates_content_hash` ليفرض `^[0-9a-fA-F]{64}$` عبر `NOT VALID` ثم `VALIDATE CONSTRAINT` على الـ `13,897` صفًا دون قفل طويل.
3. تنظيف الانحرافات: إسقاط العمودين الفارغين `default_cvss_score` و`default_cvss_vector` من `cwe_definitions`، توحيد `system_settings.description` إلى `TEXT`، وتوحيد افتراضي `vulnerability_catalog.enrichment_status` إلى `'PENDING'`.
4. توسيع `users` إضافيًا (`ADD COLUMN status`, `encryption_metadata JSONB NULL`) مع مزامنة `status` من `is_active` وإبقاء `email` و`auth_version` متوافقين مع IAM.

### المرحلة 2 — إنشاء الجداول العشر الجديدة وجداول ISAE الأربعة بالتوازي (`rev_0003`)
1. إنشاء `scan_jobs`, `scan_stages`, `scan_artifacts`, `asset_relationships`, `findings`, `finding_sources`, `security_references`, `finding_references`, `ai_analyses`, `reports`، وجداول ISAE الأربعة (`ai_analysis_checkpoints`, `ai_analysis_repair_budgets`, `ai_human_reviews`, `ai_privacy_attestation_uses`).
2. حل تعارض الاسم مع `assets` القديم بأمان: تسمية الجدول القديم `assets_legacy` (أو إنشاء `scan_assets` مؤقتًا ثم التبديل الذري داخل معاملة واحدة أثناء نافذة الترحيل) بعد ترحيل الصفوف.
3. تصميم جدول ربط/امتداد لبيانات الإثراء الرسمية لـ CVE (`CVSS assessments`, `EPSS`, `KEV`, `provenance`) إما ضمن `security_references.metadata JSONB` أو جدول مرجعي مخصص `cve_enrichment_records` مرتبط `1:1` بـ `security_references` حتى لا تفقد المنظومة أي تفصيل من قدرات الإثراء المرجعي الحالية.

### المرحلة 3 — ترحيل البيانات التاريخية (Data Backfill & Verification — دون فقدان)
1. ترحيل `48` صفًا من `scan_sessions` + `targets` إلى `scan_jobs` مع حفظ خريطة `legacy_scan_id -> new_scan_uuid` في `configuration->>'legacy_scan_id'` أو عمود `external_scan_id` (للحفاظ على استمرارية مسارات مجلدات `scans/` والروابط).
2. إنشاء `Root Target Asset` لكل فحص، وترحيل `337` صفًا من `assets` القديم (مع استخراج `scope_status` من `tech_stack`)، واستيعاب `subdomains.txt`/`ports.txt` للفحوصات الـ 19 الموجودة على القرص.
3. ترحيل `475` صفًا من `vulnerability_findings` إلى `findings` + `finding_sources` مع إزالة التكرارات الـ 24 وحفظ مصادرها في `finding_sources` وربط كل نتيجة بأصلها أو بـ `Root Target Asset`.
4. ترحيل مراجع CVE/CWE/OWASP من `vulnerability_catalog` إلى `security_references` + `finding_references`، وفهرسة ملفات `scans/` الموجودة فعليًا (مع حجمها وبصمتها `SHA-256`) داخل `scan_artifacts`.
5. الإبقاء على `ai_reports` (`6` صفوف) كجدول أرشيفي للقراءة فقط (`ai_reports_legacy`) دون خلطه مع تقارير ISAE.
6. التحقق الكمي الآلي (Row-count, Hash, Ownership, Orphan checks) على نسخة مستنسخة من `yemenscan_db` قبل الإنتاج.

### المرحلة 4 — تحويل المحركات وتفعيل ADR-007 والقطع النظيف (`rev_0004`)
1. تحديث `core/db_service.py`, `core/scan_access.py`, `core/pipeline.py`, `core/execution_engine.py`, `core/tasks.py`, `core/enrichment_service.py`, `main.py`, و`routers/standalone/*` للقراءة والكتابة مباشرة على المخطط المستهدف (`scan_jobs`, `scan_stages`, `scan_artifacts`, `assets`, `asset_relationships`, `findings`, `finding_sources`, `security_references`, `finding_references`).
2. تنفيذ طبقة التشفير المركزية `CentralizedDataProtectionBoundary` (ADR-007) وربط `routers/ai_analysis.py` و`routers/ai_reports.py` بـ `DB3AnalysisRecordRepository` و`DB3ReportRepository` بدل `EphemeralISAERuntimeStore` المؤقت.
3. تشغيل كامل حزم الاختبارات (IAM + Sequential + Standalone + Enrichment + ISAE DB3 + Reporting) على قاعدة بيانات اختبارية موحدة.
4. بعد فترة استقرار مؤكدة، أرشفة وإيقاف الجداول `_legacy` مع الحفاظ على `audit_logs`, `system_settings`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata`.

---

## 18. الخلاصة النهائية للتدقيق (Final Audit Conclusion)

قاعدة البيانات الحالية `yemenscan_db` **مستقرة تشغيليًا وسليمة من ناحية عزل الملكية والهوية والصلاحيات وسجل التدقيق وكتالوج قوالب Nuclei ومرايا الإثراء المرجعي الرسمية**، وخالية تمامًا من السجلات اليتيمة أو الفحوصات غير المملوكة. ومع ذلك، فإن **مستوى تنفيذ تصميم الفصل الرابع في قاعدة البيانات الفعلية لا يزال منخفضًا (2 كيانان منفّذان ومتكاملان + 2 كيانان منفّذان جزئيًا + 10 كيانات غائبة ومحصورة في نماذج معزولة للاختبار فقط)**.

لذلك، **لا نحتاج إلى هدم قاعدة البيانات الحالية أو إعادة بنائها من الصفر**، بل نحتاج إلى **استكمال مخطط `yemenscan_db` وإعادة هيكلة الطبقة الانتقالية للكيانات القديمة (`targets`, `scan_sessions`, `assets`, `vulnerability_findings`, `vulnerability_catalog`, `finding_cve_links`, `ai_reports`) عبر Alembic وخطة DB.3 المرحلية**، مع الحفاظ الكامل على الجداول القوية المنفّذة حاليًا (`users`, `template_repository_versions`, `nuclei_templates`, `audit_logs`, `system_settings`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata`) ودمج طبقة التشفير المركزية `ADR-007` لتفعيل الديمومة الآمنة لمحركي ISAE والتقارير.
