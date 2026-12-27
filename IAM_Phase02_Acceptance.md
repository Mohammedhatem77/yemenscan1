# تقرير قبول المرحلة الثانية — IAM Phase 02: Authoritative Ownership, Isolation & Safe Legacy Cleanup

**المشروع:** YemScan  
**الفرع المستقل (Git Branch):** `iam-phase02-ownership` (مع الحفاظ الكامل على جميع تعديلات Phase 01 والتعديلات المحلية السابقة، ودون أي نشر إلى المستودع البعيد `git push`)  
**المرجع الأساسي:** `IAM_Phase01_Acceptance.md`  
**النطاق:** استكمال المتبقيات التشغيلية من Phase 01 + تنفيذ مهام **Phase 02 (`IAM.2.1` حتى `IAM.2.8`)** لضمان اعتماد PostgreSQL مصدرًا رسميًا وحيدًا للملكية، ومنع خلط بيانات المستخدمين، وتنظيف الفحوصات القديمة غير المملوكة بصورة آمنة وموثّقة، وتقليص البيانات الحساسة في وسائط Celery، وتنفيذ الترحيلات الضرورية المتوافقة مع DB3 دون الانتقال الكامل إليه.

---

## 1. الملخص التنفيذي (Executive Summary)

| البند / المهمة | الوصف | الحالة | نتيجة التحقق |
|---|---|---|---|
| **Phase 01 Carryover #1** | إعادة بناء صورة `yemenscan1-web:latest` وتطهير طبقة `/app/.env` القديمة + إعادة إنشاء الحاويات | **COMPLETED** | PASS (`IMAGE_BAKED_DOTENV_ABSENT` + جميع الحاويات الست `Up/healthy`) |
| **Phase 01 Carryover #2** | إنشاء قواعد اختبار PostgreSQL معزولة (`yemenscan_test_db` و`yemenscan_isae_test_db`) وتشغيل اختبارات التكامل | **COMPLETED** | PASS (`test_auth_rbac` 100% + `test_iam_phase02_ownership` 8/8 + `test_standalone_routers_modular` 3/3) |
| **IAM.2.1** | اعتماد PostgreSQL مصدرًا رسميًا وحيدًا لملكية الفحوصات وإلغاء الاعتماد على نظام الملفات | **COMPLETED** | PASS (وحدة + تكامل معزول) |
| **IAM.2.2** | إصلاح تعارض `targets.domain_name` واستبداله بـ `UNIQUE (owner_id, domain_name)` + إصلاح 3 تعارضات حية | **COMPLETED** | PASS (`0` تعارضات ملكية في قاعدة البيانات الحية + اختبار مستخدمَين لنفس النطاق) |
| **IAM.2.3** | تسجيل جميع الفحوصات (التسلسلية والمستقلة) وملكيتها في PostgreSQL قبل جدولة Celery (Fail-Closed) | **COMPLETED** | PASS (فحص وجود السجل في DB أثناء `apply_async` ورفض `owner_id=None`) |
| **IAM.2.4** | الحذف الآمن للفحوصات القديمة غير المملوكة (`owner_id IS NULL`) وتوابعها وأهدافها غير المرتبطة بعد Dry Run | **COMPLETED** | PASS (حذف `217` جلسة + `22,379` سجل تابع + `23` هدفًا غير مملوك؛ صفر أيتام؛ صفر مساس بالمملوك والمرجعي) |
| **IAM.2.5** | توحيد التحقق من الملكية عبر الفحص التسلسلي والمستقل وISAE والتقارير عبر `core/scan_access.py` | **COMPLETED** | PASS (عزل تام للمستخدم والمسؤول معًا across all 4 engines) |
| **IAM.2.6** | حماية سلامة حفظ نتائج الفحص المستقل (`/api/tools/save-to-db` و`persist_standalone_results_to_db`) | **COMPLETED** | PASS (رفض JSON المزوّر من العميل، وقراءة نتائج الخادم الموثقة فقط، ورفض `409`/`403`/`404`) |
| **IAM.2.7** | تمرير `scan_id` المبهَم فقط عبر Celery وإزالة النطاقات والأهداف الخام من وسائط المهام ومعرفات الجلسات | **COMPLETED** | PASS (تحقق آلي من خلو `args`/`kwargs`/`scan_id` من النطاقات الخام) |
| **IAM.2.8** | تنفيذ الترحيلات الضرورية المتوافقة مع DB3 (`NOT NULL`، `ON DELETE RESTRICT`، فهارس وقيد `ck_users_role_valid`) | **COMPLETED** | PASS (تم تطبيقها والتحقق من `pg_constraint` و`pg_indexes` و`information_schema`) |

---

## 2. استكمال المتبقيات التشغيلية من Phase 01

1. **إعادة بناء صورة `yemenscan1-web:latest` وتطهير `/app/.env`:**
   - تم سحب الصورتين الأساسيتين الناقصتين (`docker:cli` و`golang:1.19-alpine`) وإعادة بناء `yemenscan1-web:latest` باستخدام `docker compose build web` مع `.dockerignore` المقوّى.
   - التحقق المباشر من طبقة الصورة بدون bind-mount:
     - `docker run --rm --entrypoint sh yemenscan1-web:latest -c "test -f /app/.env && echo IMAGE_BAKED_DOTENV_EXISTS || echo IMAGE_BAKED_DOTENV_ABSENT"` → **`IMAGE_BAKED_DOTENV_ABSENT`**.
   - أُعيد إنشاء الحاويات (`docker compose up -d --force-recreate web worker beat flower`)، وأكد `verify_phase01_live.py` نجاح جميع ضوابط Phase 01 الحية (`Flower 401/200`, `Redis NOAUTH/PONG`, `JWT Rotation 401`, `Path Traversal 400/404`).
2. **تجهيز قواعد الاختبار المعزولة في PostgreSQL:**
   - تم إنشاء `yemenscan_test_db` و`yemenscan_isae_test_db` داخل `yemenscan_prod-db-1` (قائمة القواعد الفعلية: `postgres`, `template0`, `template1`, `yemenscan_db`, `yemenscan_isae_test_db`, `yemenscan_test_db`) دون أي مساس ببيانات `yemenscan_db`.

---

## 3. تفاصيل تنفيذ المهام (IAM.2.1 — IAM.2.8)

### IAM.2.1 — اعتماد PostgreSQL مصدرًا رسميًا لملكية الفحوصات
- **الملفات المعدّلة:** `core/scan_access.py`، `main.py`، `core/standalone_nuclei_service.py`.
- **التغييرات:**
  - أُزيل تمامًا أي fallback إلى `scans/<scan_id>/status.json` في `resolve_scan_owner()`؛ أي مجلد على القرص بلا سجل مطابق في جدول `scan_sessions` يعيد `(False, None)` ويُرفض بـ `404`.
  - أُزيلت دالة `_owned_disk_scans()` من `main.py`، وأصبحت نقاط `/api/scans` و`/stop` و`/resume` و`/status` و`/results` و`/vulnerabilities` و`list_user_nuclei_scans()` تعتمد حصريًا على PostgreSQL (مع إثراء حالة التقدم من `status.json` فقط للصفوف المصرح بها في PostgreSQL).
  - حُدّثت `DELETE /api/scans/{scan_id}` لحذف السجل من PostgreSQL وإزالة المجلد المحصور على القرص حتى لا تبقى آثار يتيمة.

### IAM.2.2 — إصلاح تعارض `targets.domain_name` ومنع خلط بيانات المستخدمين
- **الملفات المعدّلة:** `models/scan.py`، `core/db_service.py`، `init_db.py`، `core/legacy_scan_cleanup.py`.
- **التغييرات:**
  - أُزيل الفهرس الفريد العالمي `ix_targets_domain_name UNIQUE (domain_name)` واستُبدل بقيد فريد مركّب **`uq_targets_owner_domain UNIQUE (owner_id, domain_name)`** مع فهرس بحث غير فريد `ix_targets_domain_name_lookup`.
  - أصبحت `create_target_and_session()` تفرض وجود `owner_id` صحيح موجب، وتبحث/تنشئ الهدف حصريًا ضمن `(Targets.owner_id == owner_id, Targets.domain_name == clean_domain)`، وترفض أي محاولة لتعديل جلسة موجودة مملوكة لمستخدم آخر (`PermissionError`).
  - **إصلاح تعارضات حية مكتشفة:** كشف الفحص الأولي وجود **3 جلسات مملوكة** كانت مرتبطة بصف `targets` مملوك لمستخدم آخر بسبب القيد العالمي القديم؛ تم إصلاحها جميعًا بإنشاء صف هدف مملوك لكل مستخدم وإعادة ربط `scan_sessions.target_id` (انخفضت حالات `cross_owner_target_mismatches` من **`3` إلى `0`**):
    1. `scan_20261212_201347_e82159_skyway-trave.onrender.com` (`owner_id=2`: `target_id` `20` → `30`).
    2. `isae_rt_scan_02` (`owner_id=65`: `target_id` `29` → `31`).
    3. `isae_rt_scan_03real` (`owner_id=68`: `target_id` `29` → `32`).

### IAM.2.3 — تسجيل جميع الفحوصات وملكيتها قبل جدولة التنفيذ
- **الملفات المعدّلة:** `main.py`، `core/tasks.py`، `core/standalone_nuclei_service.py`، وجميع موجهات الفحص المستقل (`routers/standalone/hub_router.py`, `subfinder_router.py`, `naabu_router.py`, `httpx_router.py`, `kiterunner_router.py`, `wapiti_router.py`, `origin_router.py`).
- **التغييرات:**
  - في الفحص التسلسلي (`main.py:start_scan`): يُسجَّل `(Targets, ScanSessions)` بحالة `queued` و`_exec_spec` في PostgreSQL قبل `dispatch_scan_pipeline()`؛ وفي حال فشل التسجيل يُحذف المجلد المُنشأ ويُعاد `HTTP 500` دون جدولة أي مهمة (Fail-Closed).
  - في الفحص المستقل (`core/tasks.py:dispatch_standalone_tool` + جميع الموجهات المستقلة + `start_independent_nuclei_scan`): يُفرض وجود `owner_id` موجب ويُسجَّل `(Targets, ScanSessions)` مع `_exec_spec` في PostgreSQL **قبل** استدعاء `apply_async()`، وتُحدَّث الحالة إلى `scheduling_failed` في القرص وPostgreSQL معًا عند فشل الوسيط.
  - تم تسجيل الجلسات المستقلة المملوكة الثلاث التي كانت موجودة على القرص فقط قبل Phase 02 (`owner_id=1`, `completed`) في PostgreSQL (`backfill_owned_disk_standalone_scans`) للحفاظ على استمرارية بيانات المستخدم `1`.

### IAM.2.4 — الحذف الآمن للفحوصات القديمة غير المملوكة (`owner_id IS NULL`)
- **الملف المُنشأ:** `core/legacy_scan_cleanup.py`.
- **تطبيق ضوابط الحذف الستة:**
  1. **Dry Run قبل الحذف:** حصر `217` جلسة `scan_sessions` بـ `owner_id IS NULL` وتوابعها (`20,213` أصل، `2,136` ثغرة، `8` روابط CVE، `22` تقرير AI قديم، `23` هدفًا غير مملوك).
  2. **فحص عدم التعارض والمهام النشطة:** تأكيد `active_unowned = 0` في قاعدة البيانات، وخلو طوابير Celery (`active`/`reserved`/`scheduled` = `- empty -`)، وتأكيد `conflicting_disk_owners = 0`.
  3. **حذف السجلات والملفات المؤكدة فقط ضمن معاملة واحدة:** حُذفت التوابع والجلسات الـ `217` والأهداف غير المملوكة غير المرتبطة بأي فحص متبقٍ فقط.
  4. **حماية الفحوصات المملوكة والجداول المرجعية المشتركة:** بقيت جميع السجلات المملوكة وجميع الجداول المرجعية الـ 8 دون أي تغيير (`shared_reference_tables_unchanged = true`).
  5. **حماية الأهداف المرتبطة:** أُضيف شرط `NOT EXISTS (SELECT 1 FROM scan_sessions s WHERE s.target_id = t.id)` لحذف الأهداف غير المملوكة فقط.
  6. **التحقق بعد الحذف:** تأكيد `0` جلسات غير مملوكة، `0` أهداف غير مملوكة، `0` صفوف يتيمة، `0` تعارضات ملكية، و`0` فحوصات محذوفة عادت للظهور عبر `resolve_scan_owner`.

#### جدول جرد السجلات والملفات (Dry Run مقابل الحذف الفعلي مقابل ما بعد الحذف)

| الفئة / الجدول | ما قبل الحذف (غير مملوك — Dry Run) | المحذوف فعليًا | المتبقي المملوك / المحمي بعد التنظيف والربط |
|---|---:|---:|---:|
| `scan_sessions` (`owner_id IS NULL`) | 217 | **217** | **0** غير مملوك (**47** مملوك: 44 أصلية + 3 مستقلة مملوكة لـ `owner_id=1`) |
| `assets` (تابعة لغير المملوك) | 20,213 | **20,213** | **324** (أصول الجلسات المملوكة — محفوظة 100%) |
| `vulnerability_findings` (تابعة لغير المملوك) | 2,136 | **2,136** | **438** (ثغرات الجلسات المملوكة — محفوظة 100%) |
| `finding_cve_links` (تابعة لغير المملوك) | 8 | **8** | روابط الجلسات المملوكة محفوظة 100% |
| `ai_reports` (تابعة لغير المملوك) | 22 | **22** | **6** (تقارير الجلسات المملوكة — محفوظة 100%) |
| `targets` (`owner_id IS NULL` غير مرتبطة) | 23 | **23** | **0** غير مملوك (**9** أهداف مملوكة بعد إصلاح 3 تعارضات) |
| مجلدات `scans/` غير المملوكة على القرص | 0 | **0** | 15 مجلدًا مملوكًا محفوظًا + `_standalone` |
| ملفات `scans/` غير المملوكة على القرص | 0 | **0** | جميع ملفات الفحوصات المملوكة محفوظة 100% |

**الجداول المرجعية المشتركة (التحقق قبل وبعد — تطابق تام 100%):**
`users`: `13` | `vulnerability_catalog`: `71` | `cwe_definitions`: `330` | `cisa_kev_entries`: `1,863` | `enrichment_sync_metadata`: `7` | `template_repository_versions`: `1` | `nuclei_templates`: `13,897` | `system_settings`: `8`.

### IAM.2.5 — توحيد التحقق من الملكية عبر جميع المحركات
- **الملفات المعدّلة:** `core/scan_access.py`، `main.py`، `core/standalone_nuclei_service.py`، `core/ai_analysis/integration/live_runtime.py`.
- **التغييرات:**
  - توفير دوال موحّدة في `core/scan_access.py` (`resolve_scan_owner`, `assert_scan_owner_id`, `resolve_owned_scan_session`, `authorize_scan_access`, `get_latest_owned_scan_session`).
  - ربط الفحص التسلسلي (بما فيه `/api/scans/{scan_id}/enrich`)، والفحص المستقل (بما فيه `_resolve_owned_nuclei_session` و`hub_router.py`)، ومحلل ISAE (`LiveScanAnalysisInputBuilder`, `LiveRuntimeAnalysisService`)، ومحرك التقارير (`LiveRuntimeReportService`: `resolve_latest_eligible_analysis`, `generate_ai_validated_report`, `list_scan_reports`, `get_report_metadata`, `download_report`) بنفس التحقق المركزي المعتمد على PostgreSQL.

### IAM.2.6 — حماية سلامة حفظ نتائج الفحص المستقل
- **الملفات المعدّلة:** `core/db_service.py`، `core/tasks.py`، `routers/standalone/schemas.py`، `routers/standalone/hub_router.py`.
- **التغييرات:**
  - إضافة `persist_standalone_results_to_db()` للتحقق من ملكية الجلسة في PostgreSQL عبر `assert_scan_owner_id()` وحفظ النتائج بشكل idempotent داخل الجلسة القائمة دون السماح بإنشاء جلسات مزورة أو تعديل `owner_id`/`target_id`.
  - تقوية `POST /api/tools/save-to-db` ليطلب `scan_id` فعليًا مملوكًا ومكتملًا (`409 Conflict` إذا لم يكتمل، `403` لمستخدم آخر، `404` لغير موجود)، ويتجاهل أي `req.results` مُرسلة من العميل لصالح ملف النتائج الموثق على الخادم (`results.json` / `status.json`) فقط.
  - توحيد الحفظ الخلفي داخل `celery_run_standalone_tool` لجميع الأدوات المستقلة باستخدام `owner_id` الموثق من PostgreSQL بدل `status.json`.

### IAM.2.7 — تمرير معرفات الفحوصات عبر Celery وتقليص البيانات الحساسة
- **الملفات المعدّلة:** `core/tasks.py`، `core/standalone_nuclei_service.py`، `core/session.py`.
- **التغييرات:**
  - توليد معرفات فحص مبهمة (`scan_YYYYMMDD_HHMMSS_<12-hex>` و`standalone_<tool>_YYYYMMDD_HHMMSS_<12-hex>`) بدون تضمين النطاق الخام في `scan_id` أو `task_id`.
  - تقليص وسائط Celery في `dispatch_scan_pipeline` (`kwargs={"scan_id", "scan_profile", "resume"}`)، و`dispatch_stage1` (`args=[scan_id]`)، و`dispatch_standalone_tool` (`args=[scan_id]`)، و`enqueue_independent_nuclei_task` (`args=[scan_id]`).
  - تحميل النطاق والخيارات و`owner_id` من PostgreSQL داخل العامل (`_load_scan_execution_context`) مع إرجاع بيانات حالة مختصرة فقط إلى Celery Result Backend دون إعادة النتائج الخام أو النطاقات.

### IAM.2.8 — الترحيلات الضرورية المتوافقة مع DB3 (دون الانتقال الكامل إليه)
- **الملفات المعدّلة:** `init_db.py`، `models/scan.py`.
- **القيود والفهارس المؤكدة فعليًا في `yemenscan_db`:**
  - `users`: القيد `ck_users_role_valid CHECK (role IN ('admin', 'user'))`.
  - `targets`: `owner_id` مضبوط `NOT NULL` مع `FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE RESTRICT`، والقيد `uq_targets_owner_domain UNIQUE (owner_id, domain_name)`، والفهارس `ix_targets_domain_name_lookup` و`ix_targets_owner_id` (وإزالة `ix_targets_domain_name` العالمي).
  - `scan_sessions`: `owner_id` مضبوط `NOT NULL` مع `FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE RESTRICT`، والفهارس المتوافقة مع DB3: `ix_scan_sessions_owner_id` و`ix_scan_sessions_owner_started (owner_id, started_at DESC)` و`ix_scan_sessions_status (status)`.

---

## 4. نتائج اختبارات القبول والانحدار (Acceptance & Regression Results)

| حزمة الاختبار | البيئة | النتيجة | التفاصيل |
|---|---|---|---|
| `tests/test_iam_phase02_ownership.py` | معزول (`yemenscan_test_db`) | **8/8 PASS** | تغطي `IAM.2.1` حتى `IAM.2.8` بالكامل |
| `tests/test_auth_rbac.py` | معزول (`yemenscan_test_db`) | **100% PASS** | المصادقة وRBAC وعزل الملكية |
| `tests/test_standalone_routers_modular.py` | معزول (`yemenscan_test_db`) | **3/3 PASS** | عقود ومخططات جميع المسارات المستقلة الـ 11 |
| `tests/test_iam_phase01_hardening.py` | محلي | **8/8 PASS** | انحدار Phase 01 (صفر تراجع) |
| `tests/ai_analysis/test_phase13_frontend_security_and_scope.py` | محلي | **8/8 PASS** | أمن واجهة ISAE ونطاقها |
| `tests/ai_analysis/test_phase4_security_privacy.py` | محلي | **21/21 PASS** | بوابة الخصوصية وعدم التسرب في ISAE |
| `tests/test_legacy_ai_removal.py` | محلي | **10/10 PASS** | خلو النظام من AI القديم وبقاء ISAE (1 skipped بالتصميم) |
| `tests/test_resume_scan.py` | محلي | **3/3 PASS** | استئناف الفحص التسلسلي |
| `verify_phase01_live.py` + `docker ps` | حي (Docker Stack) | **4/4 PASS** | Flower, Redis, JWT Rotation, Path Traversal, `127.0.0.1` |
| فحص صورة `yemenscan1-web:latest` | حي (Docker Image) | **PASS** | `IMAGE_BAKED_DOTENV_ABSENT` |
| `tests/ai_analysis/test_phase12_reporting_engine.py` | معزول (`yemenscan_isae_test_db`) | **8/10 PASS (2 فشل سابق غير مرتبط)** | فشلا `test_01` و`test_10` ناتجان عن تفعيل `ISAE_REPORT_API_PRODUCTION_ENABLED=True` وتحديث صياغة HTML في Commit سابق (`3e792ea`) وليسا مرتبطين بتعديلات Phase 02 |

---

## 5. الحالة الختامية وما يتبقى للمراحل القادمة

- **المكتمل في Phase 02:** استكمال جميع المتبقيات التشغيلية من Phase 01 + تنفيذ والتحقق الكامل من `IAM.2.1` حتى `IAM.2.8` دون أي `git push` ودون تعديل منطق محركات الفحص أو ISAE أو التقارير.
- **نطاق المراحل القادمة (خارج Phase 02 عمدًا):**
  - بناء منظومة الجلسات المركزية عبر Redis (Server-Side Sessions) وإبطال الجلسات عند تعطيل الحساب أو تغيير الدور أو كلمة المرور، وحماية Cookies/CSRF.
  - التحقق من `User.is_active` داخل Celery Workers قبل بدء المهام المجدولة.
  - الانتقال الكامل لمخطط DB3 وتطبيق التشفير المركزي ADR-007 في مراحلهما المخصصة.
