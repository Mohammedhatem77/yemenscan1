# IAM Phase 00 — Baseline Verification Report (`YemScan`)

- **التاريخ:** 2026-12-21
- **المرجع:** `YemScan_IAM_Current_State_Assessment_AR.md`
- **النطاق:** تحقق خط الأساس فقط (Baseline Verification) — لم يُعدَّل أي ملف كود مصدري أو مخطط قاعدة بيانات أو إعداد تشغيل، وتم الحفاظ على كافة التعديلات المحلية الحالية، مع إخفاء جميع قيم الأسرار وبيانات الاعتماد.

---

## IAM.0.1 — حالة Git والتعديلات المحلية غير الملتزم بها

- **الفرع الحالي:** `main` (متتبّع لـ `origin/main`).
- **آخر Commit (`HEAD`):** `3e792ea102ec2af404644f20f2fd07cfbdb71752` (`2026-12-19 16:37:32 +0300` — `feat(isae,ui): complete ISAE AI analysis & reporting engine, remove legacy UI, and harden modern React frontend`).
- **ملخص `git diff --stat`:** `39 files changed, 396 insertions(+), 308 deletions(-)` + **3 ملفات غير متتبّعة (`untracked`)**.
- **تصنيف التعديلات المحلية القائمة (محفوظة كما هي):**
  1. **تعديلات IAM الأخيرة (حصر الدورين `admin`/`user` وربط إدارة المستخدمين):**
     - معدّلة: `models/user.py`, `core/dependencies.py`, `create_user.py`, `init_db.py`, `main.py`, `routers/auth.py`, `routers/ai_analysis.py`, `routers/ai_reports.py`, `routers/standalone_nuclei.py`, `frontend/src/App.tsx`, `frontend/src/pages/AdminPages.tsx`, `frontend/src/pages/AiAnalysisPage.tsx`, `frontend/src/pages/ReportsPage.tsx`, `frontend/src/services/yemscanApi.ts`, `frontend/dist/index.html`, وحذف حزمة قديمة `frontend/dist/assets/index-DCtxJiMn.js` + 14 ملف اختبار في `tests/`.
     - جديدة (`??`): `routers/admin_users.py`, `frontend/dist/assets/index-B99hI4AU.js`, `YemScan_IAM_Current_State_Assessment_AR.md`.
  2. **تعديلات محلية سابقة في `core/ai_analysis/` (9 ملفات):**
     - `context/context_builder.py`, `integration/live_runtime.py`, `prompts/registry.py`, `providers/gemini/schema_mapper.py`, `validation/gates/relational_and_knowledge.py`, `validation/gates/semantic_and_safety.py`, `validation/gateway.py`, `validation/repair.py`, `validation/semantic_checks.py`.
- **ملاحظة خط أساس:** يُنصح قبل بدء Phase 01 بإنشاء Commit أو فرع مستقل لتثبيت حالة Baseline الحالية وعدم خلط تعديلات IAM القادمة بتعديلات `core/ai_analysis/` المحلية.

---

## IAM.0.2 — فحص مخطط PostgreSQL الفعلي داخل Docker ومقارنته بالنماذج الحالية وDB3

### نتيجة الفحص الفعلي لحاوية PostgreSQL
- **الحالة الفعلية للحاويات (`docker ps -a`):** جميع حاويات `yemenscan_prod-*` (بما فيها `yemenscan_prod-db-1` من صورة `postgres:15`، والحاوية الاختبارية `ys_test` على `5433`) في حالة **`Exited (0)`** منذ `2026-12-21 19:17:45 UTC`.
- **سجل التشغيل الأخير لـ `yemenscan_prod-db-1` (`docker logs`):** أكّد تشغيل `PostgreSQL 15.19` على `0.0.0.0:5432` و`[::]:5432` مع قاعدة بيانات مُهيّأة مسبقاً ثم إغلاق سريع (`fast shutdown`) في `19:17:45 UTC`.
- **العائق المكتشف (`BLOCKER`):** عند محاولة تشغيل `yemenscan_prod-db-1` للفحص القرائي فقط (`docker start yemenscan_prod-db-1`) تعلّق الأمر لأكثر من 30 ثانية دون انتقال الحاوية إلى `Running`، بينما تحتفظ عملية `com.docker.backend.exe` (PID `6452`) بمستمعات TCP عالقة على `0.0.0.0:5432` و`0.0.0.0:6379` تعيد `OperationalError: server closed the connection unexpectedly` عند محاولة اتصال `psycopg2`.
- **الحالة:** الفحص القرائي المباشر عبر `psql` داخل `yemenscan_prod-db-1` **`BLOCKED (يتطلب إعادة تشغيل Docker Desktop)`** ولم يتم تنفيذ أي استعلام `psql` على الجداول الحية.

### مقارنة الفروقات الهيكلية بين النماذج الحالية (`database.Base` + `init_db.py`) ومخطط DB3 (`models/target_schema.py`)

| البند | النماذج الحية (`models/user.py`, `models/scan.py`, `init_db.py`) | مخطط DB3 المعزول (`models/target_schema.py`) | الفارق المؤثر على IAM |
|---|---|---|---|
| **جدول المستخدمين (`users`)** | `id`, `username` (UNIQUE), `email` (UNIQUE), `hashed_password`, `role` (`VARCHAR(50)`, default `'user'`, بلا `CHECK`), `is_active` (`BOOLEAN`), `created_at` | `id`, `username` (UNIQUE), `full_name`, `password_hash`, `role` (default `'User'`), `status` (default `'active'`), `created_at`, `updated_at`, `encryption_metadata` (`JSONB`) — **بدون `email`** | غياب `full_name`, `updated_at`, `status` (أو توافقه مع `is_active`), `CHECK` للدور، وحقول إبطال الجلسات في الحي؛ وتعارض `email` وحالة حروف `role` (`'user'` vs `'User'`) في DB3 |
| **ملكية الفحص** | `targets.owner_id` (`NULLABLE`) + `targets.domain_name` (`UNIQUE` عالمي!) + `scan_sessions.owner_id` (`NULLABLE`) | `scan_jobs.user_id` (`INTEGER NOT NULL`, `FK users.id RESTRICT`) بدون جدول `targets` مشترك | المخطط الحي يسمح بتصادم `targets` بين مستخدمين مختلفين وبجلسات `owner_id NULL` |
| **علاقات الحذف (`CASCADE`)** | `User.targets` و `Targets.scan_sessions` بـ `cascade="all, delete-orphan"` رغم `ondelete="SET NULL"` في FK | `scan_jobs.user_id` بـ `ON DELETE RESTRICT` | خطر حذف فحوصات مستخدم آخر عند حذف مالك سجل `targets` المشترك |
| **التدقيق والجلسات وRLS** | لا يوجد `audit_logs` ولا `sessions` ولا Alembic ولا RLS في `init_db.py` | لا يوجد `audit_logs` ولا `sessions` حتى في `target_schema.py` | يتطلب تصميم جدول `audit_logs` وإدارة جلسات Redis بوضوح قبل Phase 02+ |

---

## IAM.0.3 — إعدادات التشغيل الفعلية والتعرض الشبكي (Flower / Redis / PostgreSQL)

تم التحقق مباشرة من `docker inspect` و`docker logs` و`docker-compose.yml` و`netstat -ano` و`Dockerfile` و`.dockerignore` (دون كشف أي قيم أسرار):

| الخدمة | الحاوية / الأمر الفعلي (`docker inspect`) | التعرض الشبكي (`PortBindings` / `netstat`) | المصادقة والإعدادات الفعلية | النتيجة |
|---|---|---|---|---|
| **Flower** | `yemenscan_prod-flower-1`<br>`celery -A core.celery_app flower --port=5555` | مربوطة على **`0.0.0.0:5555 -> 5555/tcp`** (مغلقة حالياً لأن الحاوية متوقفة) | **`FLOWER_UNAUTHENTICATED_API=true`**، بدون `--basic-auth`، متصلة بـ Redis وترى جميع المهام الـ 14 المسجلة (`full_scan_pipeline`, `standalone_tool`, ...) | **مكشوفة بالكامل عند التشغيل** |
| **Redis** | `yemenscan_prod-redis-1`<br>`redis-server` (بدون ملف إعدادات) | مربوطة على **`0.0.0.0:6379 -> 6379/tcp`** (`netstat`: `0.0.0.0:6379` و`[::]:6379` محجوزة بـ `com.docker.backend.exe`) | سجل التشغيل يؤكد: `Warning: no config file specified, using the default config` — **بدون `requirepass` أو ACL** | **مكشوفة بدون مصادقة** |
| **PostgreSQL** | `yemenscan_prod-db-1`<br>`postgres` (`15.19`) | مربوطة على **`0.0.0.0:5432 -> 5432/tcp`** (`netstat`: `0.0.0.0:5432` و`[::]:5432` محجوزة بـ `com.docker.backend.exe`) | بيانات الاعتماد مكتوبة نصياً في `docker-compose.yml:9-11` (مخفاة هنا)؛ `ys_test` مربوطة أيضاً على `0.0.0.0:5433` | **مكشوفة على جميع الواجهات ببيانات اعتماد ثابتة** |
| **Web / Worker** | `web-1`: `uvicorn main:app --host 0.0.0.0 --port 8000 --reload`<br>`worker-1`: `celery ... worker -E --concurrency=2` | `web-1` على **`0.0.0.0:8000 -> 8000/tcp`** | يربطان `/var/run/docker.sock` بصلاحية `RW=true`؛ **لا يُمرّر `JWT_SECRET_KEY`** ضمن `Config.Env` لأي منهما؛ كما أن `.dockerignore` **لا يستبعد `.env`** بينما `Dockerfile:57` ينفّذ `COPY . .` (تضمين `.env` داخل صورة Docker!) | **مخاطر تعرض وتشغيل مؤكدة** |

---

## IAM.0.4 — التحقق الفعلي من صحة المشكلات الأمنية المصنفة `P0`

| المعرف | المشكلة في التقرير السابق | حالة التحقق | الدليل الفعلي المُتحقَّق منه في Phase 00 |
|---|---|---|---|
| **P0-01** | كشف Flower بلا مصادقة + تمرير أهداف الفحص نصياً في Celery | **مؤكدة (`CONFIRMED`)** | `docker inspect yemenscan_prod-flower-1`: `Cmd=...flower --port=5555`، `FLOWER_UNAUTHENTICATED_API=true`، منفذ `0.0.0.0:5555`؛ و`core/tasks.py:423-424,628-629` يمرّر `domain` و`clean_target` في `args`. |
| **P0-02** | مفتاح `JWT_SECRET_KEY` ثابت في الكود وغير ممرر في Docker | **مؤكدة وبخطورة أعلى (`CONFIRMED+`)** | 1) `docker inspect yemenscan_prod-web-1`: متغير `JWT_SECRET_KEY` غير موجود في `Config.Env`.<br>2) فحص برمجي آمن (بدون طباعة القيمة) أثبت: **`DOTENV_JWT_EQUALS_HARDCODED_FALLBACK=True`** (أي حتى ملف `.env` المحلي يستخدم نفس المفتاح الافتراضي المضمّن في `core/security.py:21-24`!).<br>3) `.dockerignore` لا يستبعد `.env` مما يعرّض أسرار `.env` للتضمين في الصورة عبر `COPY . .`. |
| **P0-03** | مقارنة نصية صريحة احتياطية لكلمات المرور في `verify_password` | **مؤكدة (`CONFIRMED`)** | اختبار محلي مباشر: `verify_password('secret_plain_test', 'secret_plain_test')` أعاد **`True`** عبر `core/security.py:50-52`. |
| **P0-04** | غياب التشفير الفعلي (`AES-256-GCM`) + ملفات نصية + نص UI مضلل | **مؤكدة (`CONFIRMED`)** | وجود **16 مجلد فحص** في `./scans/` تحتوي ملفات نصية صريحة (`active_urls.json`, `unified_vulnerabilities.json`, `nuclei_findings.json`, `wapiti_findings.json`, `ai_report_*.md`, `status.json`)، مقابل `ADR-007` غير المنفّذ في `core/ai_analysis/integration/data_protection.py:5-17` وادعاء الواجهة `AES-256-GCM` في `AdminPages.tsx:457`. |
| **P0-05** | غياب تنقية `scan_id` ضد Path Traversal في `get_session_dir` | **مؤكدة (`CONFIRMED`)** | اختبار محلي مباشر: `get_session_dir('..')` خرج خارج `SCANS_DIR` (`P0-05_path_traversal_escapes_scans_dir=True`)؛ ويُستدعى داخل `core/scan_access.py:36` عبر `get_status(scan_id)`. |
| **P0-06** | كشف Redis وPostgreSQL بدون تقوية (`requirepass` / بيانات ثابتة) | **مؤكدة (`CONFIRMED`)** | سجل `yemenscan_prod-redis-1` يؤكد التشغيل بالإعدادات الافتراضية دون `redis.conf`/`requirepass` على `0.0.0.0:6379`؛ و`yemenscan_prod-db-1` على `0.0.0.0:5432` ببيانات اعتماد ثابتة في `docker-compose.yml:9-11`. |

---

## IAM.0.5 — أسباب تعذر تشغيل الاختبارات السابقة ونتائج التشغيل المعزول

### أسباب تعذر تشغيل الاختبارات السابقة (Root Causes)
1. **حظر الشبكة في بيئة Sandbox + اتصال PostgreSQL الإلزامي وقت الاستيراد (`Import-Time Coupling`):** ملف `database.py:100` ينفّذ `engine = _resolve_database_engine()` ويجري `eng.connect()` فور الاستيراد. داخل الـ Sandbox يُحظر اتصال TCP إلى `localhost:5432` (`Permission denied 0x0000271D/10013`)، مما يُسقط حتى الاختبارات التي لا تستخدم DB (مثل `tests/test_standalone_routers_modular.py`).
2. **توقف حاويات PostgreSQL وتعليق Docker Desktop:** حتى خارج الـ Sandbox، حاويتا `yemenscan_prod-db-1` و`ys_test` متوقفتان و`docker start` يتوقف/يعلق مع وجود مستمع عالق على `5432`/`6379` من `com.docker.backend.exe`.
3. **غياب `pytest` في بيئة المضيف وتداخل بعض الاختبارات مع `yemenscan_db`:**
   - `C:\Python314\python.exe` لا يحتوي `pytest` (`No module named pytest`)، ويجب التشغيل عبر `python -m unittest`.
   - `tests/test_auth_rbac.py:13,42` و`tests/test_standalone_nuclei_api.py:30,122` يستخدمان `SessionLocal()` المرتبط مباشرة بـ `DATABASE_URL` (`yemenscan_db`) بدلاً من `tests/pg_test_utils.py` (`yemenscan_test_db`) — **خطر تعديل بيانات الإنتاج عند تشغيلها دون تبديل `DATABASE_URL`**.
   - `tests/ai_analysis/test_phase11_*` و`test_phase12_*` تتطلبان `PHASE11_TEST_DATABASE_URL` / `PHASE12_TEST_DATABASE_URL` و`ISAE_ALLOW_ISOLATED_DB3_MIGRATION=true`.

### نتائج إعادة تشغيل الاختبارات الأمنية في بيئة معزولة (Phase 00 Baseline)

| مجموعة الاختبار | بيئة التنفيذ | النتيجة | الملاحظات |
|---|---|---|---|
| `tests/ai_analysis/test_phase13_frontend_security_and_scope.py` | محلي معزول (بدون DB) | **PASSED (8/8)** | routes parity, `RoleChecker`, `get_current_user`, iframe sandbox, zero URL tokens |
| `tests/ai_analysis/test_phase4_security_privacy.py` | محلي معزول (بدون DB) | **PASSED (21/21)** | classification, redaction, pseudonymization, privacy gate, attestation, ADR-007 guard |
| اختبارات IAM المعزولة (سيناريوهات البند 15 ضد الدوال الحقيقية) | SQLite في الذاكرة (معزول كلياً عن `yemenscan_db`) | **PASS: 11 سيناريو / GAP مؤكدة: 3 سيناريوهات** | نجحت سيناريوهات العزل (1–6, 8, 9, 13, 14)؛ وتأكدت الفجوات في (10: بقاء JWT بعد تغيير الدور، 11: غياب تغيير كلمة المرور، 12: غياب فحص `is_active` في Celery) |
| اختبارات PostgreSQL التكاملية (`test_auth_rbac.py`, `test_standalone_nuclei_api.py`, `test_security_enrichment.py`, `test_phase11_*`, `test_phase12_*`) | تتطلب PostgreSQL معزول (`yemenscan_test_db` / `ys_test`) | **BLOCKED (غير منفذة)** | محجوبة بسبب تعليق `docker start` في Docker Desktop |

---

## IAM.0.6 — الملفات والمكونات المتأثرة بتنفيذ المراحل القادمة

| المرحلة المقترحة | الملفات والمكونات التي ستتأثر |
|---|---|
| **Phase 01 — إغلاق ثغرات P0 وتأمين البنية التحتية** | `docker-compose.yml`, `.dockerignore`, `.env` (تدوير المفتاح وعدم تضمينه بالصورة), `core/security.py`, `core/session.py`, `core/scan_access.py`, `core/tasks.py` (إزالة الأهداف من وسائط Celery), `core/standalone_nuclei_service.py`, `frontend/src/pages/AdminPages.tsx` & `App.tsx` (إزالة نص `AES-256-GCM` المضلل لحين اكتمال ADR-007) |
| **Phase 02 — الانتقال إلى Redis Server-Side Sessions + Cookies + CSRF + Rate Limiting** | `core/security.py`, `core/dependencies.py`, `routers/auth.py` (إضافة `/logout`, Rate Limiting, CSRF, تدوير Session ID), `main.py` (CORS/Middleware), `frontend/src/services/yemscanApi.ts` (إزالة `localStorage` tokens والانتقال لـ `credentials: 'include'` + CSRF header), `frontend/src/services/isaeApi.ts`, `frontend/src/App.tsx`, `frontend/src/pages/LoginPage.tsx` |
| **Phase 03 — استكمال دورة حياة الحساب والمخطط وإدارة الحساب الشخصي** | `models/user.py`, `models/scan.py` (معالجة تفرد `targets`), `core/db_service.py`, `init_db.py` + إدخال `alembic/`, `routers/auth.py` (تعديل الملف + تغيير كلمة المرور وإبطال الجلسات), `routers/admin_users.py` (إبطال جلسات + إلغاء مهام عند التعطيل/تغيير الدور), `core/tasks.py` (فحص `User.is_active`), `frontend/src/pages/AccountSettingsPage.tsx`, `frontend/src/App.tsx` |
| **Phase 04 — سجلات التدقيق (Audit Logging) وربط الواجهات الإدارية واتساق 404** | نموذج جديد `models/audit.py` (جدول `audit_logs`), خدمة تسجيل تدقيق مركزية, `routers/admin_users.py`, `routers/auth.py`, `routers/admin_ops.py` (أو مسارات `settings`/`logs`/`overview` في `routers/`), `main.py` (تقييد النقاط العامة وتوحيد 404 لغير المالك وحذف مجلد القرص عند `DELETE`), `frontend/src/pages/AdminPages.tsx`, `frontend/src/services/yemscanApi.ts` |
| **Phase 05 — الاختبارات الآلية المعزولة (PostgreSQL/Redis/Celery)** | `database.py` (فصل اتصال الاستيراد لتسهيل الاختبارات), `tests/test_auth_rbac.py` (استخدام `pg_test_utils`), `tests/test_admin_users.py` (جديد), `tests/test_standalone_nuclei_api.py`, `tests/ai_analysis/test_phase11_*`, `test_phase12_*` |

---

## العوائق الواجب حلها قبل بدء Phase 01 (Pre-Phase-01 Blockers)

1. **[BLOCKER-1] إعادة تشغيل Docker Desktop وفحص `yemenscan_prod-db-1`:** تعليق `docker start` والمستمعات العالقة على `5432`/`6379` من `com.docker.backend.exe` منعت تنفيذ الفحص المباشر لمخطط `yemenscan_db` (`IAM.0.2`) وتشغيل اختبارات PostgreSQL المعزولة (`IAM.0.5`). يجب إعادة تشغيل Docker Desktop وتأكيد إمكانية تشغيل `yemenscan_prod-db-1` وقاعدة اختبار معزولة (`yemenscan_test_db` أو `ys_test`) قبل بدء Phase 01.
2. **[BLOCKER-2] تثبيت حالة Git الحالية:** يوجد 39 ملفاً معدّلاً محلياً (تشمل تعديلات `core/ai_analysis/` غير الملتزم بها + تعديلات IAM السابقة). يجب حفظها بـ Commit واضح أو عزلها في فرع مستقل قبل إدخال تعديلات Phase 01.
3. **[BLOCKER-3] قرار حسم تعارض `ADR-007` (تشفير الملفات):** تحديد ما إذا كان سيتم تصحيح النص المضلل في الواجهة مؤقتاً ضمن Phase 01 مع إرجاء تنفيذ التشفير الفعلي (`AES-256-GCM`) لمسار مستقل، أم تضمينه ضمن خطة التنفيذ.
4. **[BLOCKER-4] أداة تشغيل الاختبارات:** تثبيت `pytest` في بيئة Python المحلية أو اعتماد التشغيل داخل حاوية Docker (`yemenscan1-web:latest`) + تعديل اختبارات `test_auth_rbac.py` لاحقاً لعدم الاتصال المباشر بـ `yemenscan_db`.
