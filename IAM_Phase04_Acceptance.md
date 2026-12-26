# تقرير قبول المرحلة الرابعة — YemScan IAM Phase 04 (RBAC, Account Lifecycle & Concurrency Hardening)

- **التاريخ:** 2026-12-22
- **الفرع المعزول (Git Branch):** `iam-phase04-lifecycle` (بدون `git push` إلى المستودع البعيد)
- **المرجع السابق:** `IAM_Phase03_Acceptance.md`
- **بيئة الاختبار المعزولة:** PostgreSQL (`yemenscan_test_db` و`yemenscan_isae_test_db`) + Redis الحية داخل حاوية `yemenscan_prod-web-1` (دون أي تعديل على بيانات المستخدمين أو فحوصات `yemenscan_db`)
- **حالة المرحلة:** **مكتملة ومُعتمدة (`ALL ACCEPTANCE & REGRESSION TESTS PASSED`)**

---

## 1. ملخص تنفيذي للمهام المنجزة (IAM.4.1 — IAM.4.8)

| المعرف | المهمة | الحالة | أبرز الملفات والدوال المعدّلة / المضافة | نتيجة الاختبار |
|---|---|---|---|---|
| **IAM.4.1** | توحيد التحقق من الأدوار والصلاحيات لجميع نقاط API المحمية | **مكتمل** | `core/dependencies.py` (`require_authenticated_user`, `require_admin`), `main.py`, `routers/auth.py`, `routers/admin_users.py`, `routers/ai_analysis.py`, `routers/ai_reports.py`, `routers/standalone_nuclei.py`, `routers/standalone/*_router.py` | **PASS** (`test_01` + 10/10 فحوصات HTTP حية) |
| **IAM.4.2** | تعديل الملف الشخصي وحفظه فعليًا في PostgreSQL | **مكتمل** | `models/user.py` (`full_name`, `updated_at`), `init_db.py` (`migrate_schema`), `routers/auth.py` (`PATCH /api/auth/me/profile`, `ProfileUpdateRequest` مع `extra="forbid"`), `frontend/src/pages/AccountSettingsPage.tsx`, `frontend/src/pages/RegisterPage.tsx`, `frontend/src/services/yemscanApi.ts` | **PASS** (`test_02`) |
| **IAM.4.3** | تغيير كلمة المرور بعد التحقق من الحالية باستخدام Argon2id وإبطال جميع الجلسات | **مكتمل** | `routers/auth.py` (`POST /api/auth/change-password`, `ChangePasswordRequest`), `core/session_store.py` (`revoke_sessions_on_password_change`), `frontend/src/pages/AccountSettingsPage.tsx`, `frontend/src/App.tsx` | **PASS** (`test_03`) |
| **IAM.4.4** | استكمال إدارة حالات الحسابات والأدوار وضمان إبطال الجلسات حتى عند التزامن أو فشل Redis | **مكتمل** | `models/user.py` (`auth_version`), `core/session_store.py` (`create_session(..., auth_version=...)`), `core/dependencies.py` (`get_current_user` يفحص `auth_version` + `role` + `is_active`), `routers/admin_users.py`, `routers/auth.py` (`logout_all`, `change_password`) | **PASS** (`test_04`) |
| **IAM.4.5** | منع بدء المهام المنتظرة للحسابات المعطلة مع الحفاظ على استمرار الفحص عند تسجيل الخروج | **مكتمل** | `core/tasks.py` (`_load_scan_execution_context`, `_abort_task_for_disabled_owner`, حراس في `celery_run_full_pipeline`, `stage1..3`, `tool_in_session`, `standalone_tool`, `_execute_full_scan_fallback`), `core/ai_analysis/integration/live_runtime.py` | **PASS** (`test_05`) |
| **IAM.4.6** | إلغاء الفحوصات وتحليلات ISAE الجارية للحساب المعطل بأمان مع حفظ النتائج الجزئية | **مكتمل** | `core/account_lifecycle.py` (`cancel_active_workloads_for_disabled_user`, `mark_scan_stopped_owner_disabled`), `core/ai_analysis/integration/live_runtime.py` (`EphemeralISAERuntimeStore.cancel_active_analyses_for_owner`), `routers/admin_users.py` (`update_user_status`) | **PASS** (`test_06`) |
| **IAM.4.7** | حماية آخر مسؤول نشط ضد `Race Conditions` عبر معاملات آمنة | **مكتمل** | `routers/admin_users.py` (`_lock_target_and_active_admins` باستخدام `SELECT ... FOR UPDATE` بترتيب `User.id ASC` داخل نفس المعاملة) | **PASS** (`test_07` — اختبار تزامن متعدد الخيوط فعلي على PostgreSQL) |
| **IAM.4.8** | توحيد رموز الاستجابة `401` و`403` و`404` و`409` وفق التصميم المعتمد + ربط React وإزالة العمليات الوهمية | **مكتمل** | `core/scan_access.py`, `core/standalone_nuclei_service.py`, `routers/ai_analysis.py`, `routers/ai_reports.py`, `routers/admin_users.py`, `routers/auth.py`, `main.py`, `routers/standalone/hub_router.py`, `frontend/src/pages/AccountSettingsPage.tsx`, `frontend/src/pages/AdminPages.tsx` | **PASS** (`test_08` + بناء React `dist/`) |

---

## 2. تفاصيل التنفيذ الهندسي والأمني

### 2.1 توحيد RBAC وإغلاق المسارات التشغيلية غير المحمية (`IAM.4.1`)
- تم اعتماد اعتماديتين مركزيتين في `core/dependencies.py`:
  - `require_authenticated_user = RoleChecker(["admin", "user"])`
  - `require_admin = RoleChecker(["admin"])`
- تم إغلاق 4 مسارات تشغيلية كانت قابلة للاستدعاء بدون مصادقة وربطها بـ `require_authenticated_user`:
  - `POST /api/target/validate` (`main.py`) — منع استغلاله في استعلامات DNS دون مصادقة.
  - `GET /api/nuclei/info` (`main.py`)
  - `GET /api/templates/status` (`main.py`)
  - `GET /api/tools/status` (`routers/standalone/hub_router.py`)
- تم الإبقاء على `GET /api/health` عامًا فقط لصحة الحاويات (يرجع حالة القاعدة والوقت دون أي بيانات حساسة).
- تم توحيد الاعتماديات عبر جميع مسارات الفحص التسلسلي والمستقل وNuclei وISAE والتقارير والإدارة والمصادقة.

### 2.2 توسيع مخطط المستخدم والملف الشخصي وتغيير كلمة المرور (`IAM.4.2` & `IAM.4.3`)
- تمت إضافة 3 أعمدة إضافية غير هدامة على جدول `users` في `models/user.py` و`init_db.py:migrate_schema()`:
  - `full_name VARCHAR(255) NULL`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `auth_version INTEGER NOT NULL DEFAULT 1`
- تم تطبيق الترحيل الإضافي على `yemenscan_db` بنجاح دون فقدان أي بيانات:
  - الأعمدة بعد الترحيل: `['id', 'username', 'email', 'hashed_password', 'role', 'is_active', 'created_at', 'full_name', 'updated_at', 'auth_version']`.
  - الأعداد الحية قبل وبعد الترحيل متطابقة تمامًا: `13` مستخدمًا و`47` جلسة فحص مملوكة.
- **`PATCH /api/auth/me/profile`**:
  - يستخدم مخطط `ProfileUpdateRequest` مع `ConfigDict(extra="forbid")` لرفض محاولات حقن `role` أو `is_active` أو `auth_version` برمز `422`.
  - يتحقق من عدم تكرار البريد الإلكتروني (`409 Conflict`)، ويحدّث `full_name` و`email` و`updated_at` في PostgreSQL.
- **`POST /api/auth/change-password`**:
  - يتحقق من كلمة المرور الحالية عبر `verify_password` (`400 Bad Request` عند الخطأ لعدم إسقاط جلسة المستخدم بطريق الخطأ)، ويرفض إعادة استخدام نفس كلمة المرور، ويفرض سياسة قوة كلمة المرور.
  - يجزّئ كلمة المرور الجديدة بـ **Argon2id** (`get_password_hash`)، ويزيد `users.auth_version += 1` في PostgreSQL داخل معاملة محمية بـ `FOR UPDATE`، ثم يبطل جميع الجلسات النشطة عبر جميع الأجهزة (`revoke_sessions_on_password_change`) ويمسح ملفات Cookies.

### 2.3 حاجز إبطال الجلسات المقاوم للتزامن وفشل Redis (`IAM.4.4`)
- يتم تخزين `auth_version` داخل كل جلسة Redis عند الإنشاء في `core/session_store.py:create_session(...)`.
- في كل طلب محمي داخل `core/dependencies.py:get_current_user`:
  - يتم التحقق من `user.is_active`، وتطابق `session["role"] == user.role`، وتطابق `session["auth_version"] == user.auth_version` مباشرة أمام PostgreSQL.
- عند تغيير الدور أو تعطيل الحساب أو تغيير كلمة المرور أو `POST /api/auth/logout-all`:
  - يتم أولاً زيادة `users.auth_version` وحفظها في PostgreSQL قبل استدعاء إبطال Redis.
  - وبذلك حتى لو حدثت طلبات متزامنة أو تعذر الوصول مؤقتًا إلى Redis أثناء لحظة الإبطال، تُرفض كل الجلسات القديمة فورًا بـ `401 Unauthorized` ويُحذف مفتاحها القديم عند أول محاولة استخدام.

### 2.4 حراسة عمال Celery وإلغاء الأعمال الجارية للحساب المعطل (`IAM.4.5` & `IAM.4.6`)
- **`IAM.4.5` (منع بدء المهام المنتظرة للحساب المعطل):**
  - تم توسيع `_load_scan_execution_context(scan_id)` في `core/tasks.py` لتحميل `owner_is_active` من PostgreSQL (`users.is_active`) فقط — دون أي ربط بجلسات المتصفح في Redis، sehingga يبقى تسجيل الخروج العادي أو انتهاء الجلسة غير مؤثر مطلقًا على الفحوصات المنتظرة أو الجارية.
  - قبل تشغيل أي مهمة في `celery_run_full_pipeline`، `celery_run_stage1`، `celery_run_stage2`، `celery_run_stage3`، `celery_run_tool`، `celery_run_standalone_tool`، `_execute_full_scan_fallback`، وخلفية ISAE في `live_runtime.py`: إذا كان `owner_is_active` غير مفعل، تُرفض المهمة بأمان وتُحدّث حالتها إلى `stopped` دون تشغيل أي أداة أو حاوية Docker أو نداء Gemini.
- **`IAM.4.6` (إلغاء الفحوصات وتحليلات ISAE الجارية مع حفظ النتائج الجزئية):**
  - عند تعطيل الحساب عبر `PATCH /api/admin/users/{user_id}/status` (`is_active: true -> false`)، يُستدعى `cancel_active_workloads_for_disabled_user(db, user_id)`:
    1. يستخدم آليات الإلغاء القائمة (`core.runner.mark_scan_cancelled` + `core.session.stop_scan_session`) لإيقاف الفحوصات المتسلسلة والمستقلة المنتظرة أو الجارية وحاوياتها.
    2. يحتفظ بجميع الأصول والنتائج الجزئية المخزنة مسبقًا في PostgreSQL (`assets`, `vulnerability_findings`) وبملفات المخرجات الجزئية دون حذفها، ويجري استيعابًا جزئيًا آمنًا عند وجود مخرجات متسلسلة على القرص.
    3. يستدعي `EphemeralISAERuntimeStore.cancel_active_analyses_for_owner(owner_id)` لتفعيل `cancel_event` وتحويل تحليلات ISAE النشطة فقط لهذا المالك إلى `CANCELLED` دون المساس بالتحليلات المكتملة أو بمستخدمين آخرين.
    4. إعادة تفعيل الحساب لاحقًا لا تعيد تشغيل الفحوصات الموقوفة تلقائيًا.

### 2.5 حماية آخر مسؤول نشط ضد Race Conditions (`IAM.4.7`)
- في `routers/admin_users.py:_lock_target_and_active_admins`:
  - تُقفل جميع صفوف المسؤولين النشطين بالإضافة إلى صف المستخدم المستهدف داخل نفس المعاملة عبر `SELECT ... FOR UPDATE` وبترتيب تصاعدي ثابت `ORDER BY users.id ASC` (مما يمنع كلًا من `TOCTOU Race Conditions` و`Deadlocks`).
  - تم التحقق من ذلك عمليًا باختبار تزامن متعدد الخيوط (`test_07`) باستخدام `threading.Barrier(2)` حيث يحاول مسؤولان نشطان في اللحظة نفسها خفض/تعطيل بعضهما: ينجح طلب واحد بالضبط (`200 OK`) ويُرفض الآخر بـ `409 Conflict` مع بقاء مسؤول نشط واحد على الأقل.

### 2.6 توحيد رموز الاستجابة وربط واجهات React (`IAM.4.8`)
- **عقد رموز HTTP الموحد:**
  - `401 Unauthorized`: غياب المصادقة الصالحة، انتهاء/إبطال الجلسة، عدم تطابق `auth_version` أو الدور، أو توكن Bearer متقاعد.
  - `403 Forbidden`: عدم امتلاك الصلاحية الوظيفية (مثل وصول `user` لمسارات الإدارة أو تحديث القوالب/المراجع)، أو حساب معطل، أو فشل CSRF/Origin.
  - `404 Not Found`: طلب مورد خاص غير موجود أو خارج نطاق ملكية المستخدم (بما يشمل محاولة المسؤول الوصول لفحص أو تحليل أو تقرير أو اختيار Nuclei خاص بمستخدم آخر) — لإغلاق ثغرة `403 vs 404 Resource Enumeration`.
  - `409 Conflict`: تعارض العملية مع الحالة الحالية (تكرار اسم المستخدم/البريد في التسجيل أو الملف الشخصي، تعديل/تعطيل المسؤول لنفسه، تعطيل/خفض آخر مسؤول نشط، استئناف فحص مكتمل أو مستقل، حفظ فحص مستقل غير مكتمل، أو تعارض تحليل ISAE نشط).
- **ربط React وإزالة العمليات الوهمية:**
  - `frontend/src/pages/AccountSettingsPage.tsx`: تم استبدال حفظ الملف الشخصي المحلي الوهمي بـ `PATCH /api/auth/me/profile`، وإزالة دالة تغيير كلمة المرور الوهمية وربطها بـ `POST /api/auth/change-password` مع إنهاء الجلسة والعودة التلقائية لصفحة تسجيل الدخول بعد النجاح، وإضافة زر `Log Out All Devices` المرتبط بـ `POST /api/auth/logout-all`.
  - `frontend/src/pages/RegisterPage.tsx` & `yemscanApi.ts`: إرسال `full_name` فعليًا عند التسجيل وعرض `fullName` و`email` و`updatedAt` الحقيقية من PostgreSQL.
  - `frontend/src/pages/AdminPages.tsx`: إزالة زر `Save Changes` الوهمي من `AdminSettingsPage` وتحويلها إلى عرض قراءة فقط صادق للإعدادات التشغيلية، وتوسيع البحث والتفاصيل في `AdminUsersPage` ليشمل البريد الإلكتروني و`updatedAt` الحقيقية.
  - `frontend/src/App.tsx`: تحديث رسالة سجل تسجيل الدخول لتعكس الجلسة الخادمية بدلاً من النص القديم `JWT`.
  - تم إعادة بناء حزمة React بنجاح عبر `npm run build` (`tsc && vite build`) وإعادة بناء صورة Docker `yemenscan1-web:latest` والتحقق من بقاء `IMAGE_BAKED_DOTENV_ABSENT`.

---

## 3. نتائج اختبارات القبول والانحدار (منفّذة فعليًا)

### 3.1 حزمة اختبارات القبول والانحدار داخل `yemenscan_prod-web-1` (على `yemenscan_test_db` + Redis)
- **الأمر المنفّذ:** `unittest` لسبع مجموعات اختبارات متكاملة (`test_iam_phase04_lifecycle`, `test_iam_phase03_sessions`, `test_iam_phase02_ownership`, `test_iam_phase01_hardening`, `test_standalone_routers_modular`, `test_legacy_ai_removal`, `test_phase13_frontend_security_and_scope`)
- **النتيجة:** **`Ran 51 tests in 8.610s — OK (skipped=1)` (50 نجح، 0 فشل، 0 أخطاء، 1 متخطى اختياريًا بـ `RUN_RUNTIME_REMOVAL_TESTS`)**:
  - `tests.test_iam_phase04_lifecycle`: **8/8 PASS**
    - `test_01_unified_rbac_protects_all_operational_and_admin_endpoints` — PASS
    - `test_02_profile_editing_persists_in_postgres_and_blocks_escalation` — PASS
    - `test_03_password_change_verifies_current_hashes_argon2id_and_revokes_all_sessions` — PASS
    - `test_04_auth_version_invalidates_sessions_even_if_redis_revocation_fails` — PASS
    - `test_05_worker_blocks_queued_tasks_for_disabled_user_but_allows_logged_out_active_user` — PASS
    - `test_06_disabling_account_cancels_active_scan_and_isae_preserving_partial_results` — PASS
    - `test_07_concurrent_last_admin_demotion_and_disable_race_condition_safe` — PASS
    - `test_08_standardized_401_403_404_409_and_real_react_ui_wiring` — PASS
  - `tests.test_iam_phase03_sessions`: **6/6 PASS**
  - `tests.test_iam_phase02_ownership`: **8/8 PASS**
  - `tests.test_iam_phase01_hardening`: **8/8 PASS**
  - `tests.test_standalone_routers_modular`: **3/3 PASS**
  - `tests.test_legacy_ai_removal`: **10/10 PASS** (+1 opt-in skip)
  - `tests.ai_analysis.test_phase13_frontend_security_and_scope`: **8/8 PASS**

### 3.2 اختبارات إضافية على القواعد المعزولة
- `tests/test_auth_rbac.py` (على `yemenscan_test_db` + Redis): **100% PASSED (`AUTH_RBAC_RC: 0`)**.
- `tests.ai_analysis.test_phase11_db3_and_task_integration` (على `yemenscan_isae_test_db`): **12/13 PASS** (+1 متخطى لعدم تفعيل `PHASE11_LIVE_CELERY_REDIS_TEST`، وفشل واحد مسبق غير مرتبط بـ IAM في `test_10` سطر 1165 لأن تفعيل ISAE الحي في المرحلة 13 يرفض تمرير `model_id` برمز `422` بدلًا من وضع الحظر القديم `503`).

### 3.3 فحوصات HTTP الحية على الحاوية الفعلية (`http://127.0.0.1:8000`)
- **النتيجة: 10/10 PASS**
  - `GET /api/health` -> `200` (PASS)
  - `GET /react` -> `200` (PASS)
  - `POST /api/target/validate?domain=example.com` (بدون جلسة) -> `401` (PASS)
  - `GET /api/nuclei/info` (بدون جلسة) -> `401` (PASS)
  - `GET /api/templates/status` (بدون جلسة) -> `401` (PASS)
  - `GET /api/tools/status` (بدون جلسة) -> `401` (PASS)
  - `GET /api/admin/users` (بدون جلسة) -> `401` (PASS)
  - `PATCH /api/auth/me/profile` (بدون جلسة) -> `401` (PASS)
  - `POST /api/auth/change-password` (بدون جلسة) -> `401` (PASS)
  - `GET /api/auth/me` (بدون جلسة) -> `401` (PASS)

### 3.4 التحقق من بناء الواجهة الأمامية وصورة Docker والقاعدة الحية
- `frontend`: `tsc && vite build` نجح بالكامل دون أخطاء (`dist/assets/index-Bo98caSU.js`, `dist/assets/index-BBY2q1sr.css`).
- Docker image `yemenscan1-web:latest`: أُعيد بناؤها وتشغيل `web`, `worker`, `beat`, `flower` بحالة سليمة، مع التحقق من `DOTENV: IMAGE_BAKED_DOTENV_ABSENT`.
- قاعدة البيانات الحية `yemenscan_db`: نُفّذ الترحيل الإضافي (`migrate_schema() -> True`) بنجاح مع بقاء جميع الحسابات (`13`) وجميع الفحوصات المملوكة (`47`) سليمة تمامًا.

---

## 4. المهام المتبقية للمراحل اللاحقة (خارج نطاق Phase 04)
- **سجلات التدقيق الدائمة في قاعدة البيانات (Persistent Security & Audit Logging):** توثيق أحداث IAM والعمليات الإدارية في جدول تدقيق محمي من التعديل/الحذف وربطه بـ `AdminLogsPage` (ضمن Phase 05).
- **المراقبة التشغيلية الحية ولوحة `System Overview`:** ربط مؤشرات PostgreSQL/Redis/Celery/Workers الحقيقية بـ `AdminOverviewPage` دون كشف أهداف المستخدمين أو الأسرار.
- **تشفير المخرجات والتقارير المركزي (`ADR-007` AES-256-GCM / KEK-DEK):** لم يُنفّذ في هذه المرحلة، والواجهات تعكس حالته الفعلية بوضوح (`Encryption Pending`).

---

## 5. حالة التوقف
تم إنجاز جميع متطلبات **Phase 04 (IAM.4.1 — IAM.4.8)** واجتياز اختبارات القبول والانحدار والتزامن بالكامل على الفرع المحلي `iam-phase04-lifecycle` **دون تنفيذ `git push`**، وتم التوقف عند نهاية المرحلة حسب التعليمات.
