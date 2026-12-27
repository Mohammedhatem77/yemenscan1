# التقرير الشامل للمراجعة الهندسية والأمنية لمنظومة إدارة الهوية والأدوار والصلاحيات في YemScan
**YemScan IAM Current-State Assessment & Gap Analysis Report**

- **تاريخ المراجعة:** 2026-12-21
- **نطاق المراجعة:** مراجعة وتقييم فقط (Assessment & Gap Analysis — Read-Only) دون تعديل الكود المصدري أو قاعدة البيانات أو إعدادات التشغيل.
- **حالة مستودع Git وقت المراجعة:**
  - **الفرع الحالي (Branch):** `main`
  - **آخر Commit مسجّل:** `3e792ea` (`feat(isae,ui): complete ISAE AI analysis & reporting engine, remove legacy UI, and harden modern React frontend`)
  - **ملاحظة حالة شجرة العمل (Working Tree):** تحتوي شجرة العمل المحلية على تعديلات غير مُلتزم بها (`uncommitted`) تشمل حصر الأدوار في `admin` و `user` وربط إدارة المستخدمين عبر `routers/admin_users.py` وتعديلات في `core/ai_analysis/*` وبناء `frontend/dist/`. يعكس هذا التقرير **الحالة الفعلية للكود الموجود حالياً على القرص**.

---

## 1. Executive Summary (الملخص التنفيذي)

أظهرت المراجعة الميدانية للكود المصدري الفعلي لمنصة **YemScan** أن المنصة تمتلك أساساً قوياً نسبياً في **عزل ملكية الفحوصات على مستوى التطبيق (Application-Level Ownership Isolation)**، بما في ذلك مبدأ **Deny-by-Default** وعدم استثناء مسؤول النظام (`admin`) من قيود الملكية، كما تم توحيد الأدوار مؤخراً إلى دورين فقط (`admin` و `user`) وربط واجهة إدارة المستخدمين بمسارات خلفية حقيقية (`GET /api/admin/users` و `PATCH /api/admin/users/{user_id}/role` و `PATCH /api/admin/users/{user_id}/status`).

في المقابل، كشفت المراجعة عن **فجوات معمارية وأمنية حرجة (P0/P1)** تحول دون اعتماد المنظومة إنتاجياً بصورتها الحالية وفق التصميم المستهدف (الفصل الرابع)، أبرزها:
1. **تعارض جوهري في معمارية المصادقة والجلسات:** النظام يعتمد حالياً على **Stateless JWT (HS256)** مخزن في `window.localStorage` دون أي **Server-Side Session Management عبر Redis**، ودون `HttpOnly/Secure/SameSite Cookies`، ودون نقطة `POST /api/auth/logout` أو إبطال جلسات على الخادم عند تسجيل الخروج أو تغيير الدور أو تغيير كلمة المرور.
2. **ثغرات أمنية تشغيلية وتشفيرية حرجة (P0):**
   - كشف لوحة **Flower** على المنفذ `5555` بدون مصادقة مع تفعيل `FLOWER_UNAUTHENTICATED_API=true`، بينما تُمرّر أهداف الفحص (`domain`/`target`) نصياً في وسائط مهام Celery، مما يسمح لأي طرف على الشبكة بكشف أهداف جميع المستخدمين.
   - وجود **مفتاح توقيع JWT افتراضي مضمّن في الكود (`JWT_SECRET_KEY`)** مع عدم تمرير `JWT_SECRET_KEY` داخل `docker-compose.yml`.
   - وجود **آلية مقارنة نصية صريحة احتياطية لكلمات المرور** (`plain_password == hashed_password`) في `core/security.py:50-52`.
   - غياب **التشفير الفعلي للملفات والمخرجات (AES-256-GCM / ADR-007)** رغم أن الواجهة الأمامية تدّعي تفعيله (`AES-256-GCM`)؛ إذ تُحفظ ملفات الفحص الخام في `./scans/` كنص صريح على القرص، بينما تُحفظ مخرجات ISAE في الذاكرة/tmpfs بوسم سلامة HMAC-SHA-256 فقط دون تشفير.
   - غياب التحقق من سلامة المسار (`Path Sanitization`) لـ `scan_id` داخل `core/session.py:get_session_dir`.
   - تصادم ملكية جدول `targets` عند فحص أكثر من مستخدم لنفس النطاق (`domain_name UNIQUE`) مع وجود `cascade="all, delete-orphan"` على علاقة `User.targets`.
3. **واجهات إدارية ووظائف حساب غير مربوطة بالـ Backend (`UI_ONLY`):**
   - تعديل الاسم الكامل وتغيير كلمة المرور في `AccountSettingsPage.tsx` (`UI_ONLY` بالكامل — وهمية على المتصفح فقط).
   - صفحة `AdminSettingsPage` وصفحة `AdminLogsPage` (`UI_ONLY` في الذاكرة المحلية دون جداول أو مسارات Backend).
   - غياب **Rate Limiting** على الخادم لنقاط المصادقة (التقييد الموجود في `LoginPage.tsx` على المتصفح فقط).
   - غياب التحقق من `User.is_active` قبل بدء تنفيذ مهام Celery المنتظرة، وعدم إلغاء الفحوصات الجارية عند تعطيل الحساب.
   - استخدام `403 Forbidden` بدلاً من `404 Not Found` للموارد الخاصة خارج ملكية المستخدم (يكشف وجود المعرفات — Resource Enumeration).

### ملخص تصنيف المتطلبات المُقيّمة (من جدول تحليل الفجوات — القسم 16)
تم تقييم **34 متطلباً رئيسياً** في مصفوفة الفجوات (القسم 16) وفق الأدلة المباشرة من الكود المصدري:
- **`IMPLEMENTED`**: **8** متطلبات (بنسبة 23.5% من المتطلبات المُقيّمة).
- **`PARTIALLY_IMPLEMENTED`**: **8** متطلبات (بنسبة 23.5%).
- **`INSECURE_IMPLEMENTATION`**: **4** متطلبات (بنسبة 11.8%).
- **`UI_ONLY`**: **4** متطلبات (بنسبة 11.8%).
- **`NOT_IMPLEMENTED`**: **10** متطلبات (بنسبة 29.4%).
- *طريقة الحساب:* النسب المذكورة محسوبة حصراً بقسمة عدد المتطلبات في كل تصنيف على إجمالي المتطلبات الـ 34 الموثقة في جدول القسم 16، وليست تقديراً إنشائياً عاماً.

---

## 2. Current IAM Architecture (المعمارية الحالية لمنظومة الهوية والصلاحيات)

يتكون مشروع YemScan من تطبيق خلفي **FastAPI** (`main.py` + `routers/`) وقاعدة بيانات **PostgreSQL** (`database.py`, `models/`), ومهام خلفية عبر **Celery + Redis** (`core/celery_app.py`, `core/tasks.py`), وواجهة أمامية **React + TypeScript + Vite** (`frontend/src/` مبنية في `frontend/dist/`).

### جرد الملفات والمكونات الفعلية المسؤولة عن الهوية والصلاحيات

| الطبقة | المسار الفعلي | المسؤولية الفعلية |
|---|---|---|
| **النماذج (ORM - Live)** | `models/user.py` | تعريف `UserRole` (`admin`, `user`) ونموذج `User` (`users` table). |
| **النماذج (ORM - Live)** | `models/scan.py` | ربط `Targets.owner_id` و `ScanSessions.owner_id` بجدول `users`، وتعريف `Assets`, `VulnerabilityFindings`, `SystemSettings`, `AIReports`. |
| **النموذج المستهدف (معزول)** | `models/target_schema.py` | مخطط DB3 المستهدف (`TargetUser`, `TargetScanJob`, `TargetReport`...) على `target_metadata` منفصلة وغير مفعّلة في التشغيل الحي. |
| **التشفير والمصادقة** | `core/security.py` | Argon2id/bcrypt (`pwd_context`), التحقق من قوة كلمة المرور، إنشاء وفك JWT (`HS256`). |
| **التفويض والعزل** | `core/dependencies.py` | `oauth2_scheme`, `get_current_user`, `get_optional_current_user`, `RoleChecker`, `verify_ownership`, `verify_strict_scan_ownership`, `filter_by_ownership`. |
| **تفويض الجلسات** | `core/scan_access.py` | `resolve_scan_owner`, `authorize_scan_access` (حل المالك من PostgreSQL أو `status.json`). |
| **نقاط المصادقة** | `routers/auth.py` | `/api/auth/register`, `/api/auth/login`, `/api/auth/refresh`, `/api/auth/me`. |
| **إدارة المستخدمين** | `routers/admin_users.py` | `/api/admin/users`, `PATCH .../role`, `PATCH .../status` (حصرية لـ `admin`). |
| **تهيئة الحسابات CLI** | `create_user.py` | إنشاء/تحديث المستخدمين وأدوارهم وتهيئة حساب `admin` افتراضي عبر CLI. |
| **النقاط الرئيسية** | `main.py` | نقاط الفحص المتسلسل والنتائج والقوالب والإثراء + ترحيل الأدوار القديمة على الإقلاع (`on_startup`). |
| **الأدوات المستقلة** | `routers/standalone/*.py` و `routers/standalone_nuclei.py` و `core/standalone_nuclei_service.py` | تشغيل الأدوات الست + كتالوج واختيارات وفحوصات Nuclei المستقلة وعزلها بالملكية. |
| **محرك ISAE والتقارير** | `routers/ai_analysis.py`, `routers/ai_reports.py`, `core/ai_analysis/integration/live_runtime.py`, `core/ai_analysis/integration/report_repository.py`, `core/ai_analysis/integration/data_protection.py`, `core/ai_analysis/integration/celery_tasks.py` | التحليل الأمني والتقارير، `AccessContext`, `EphemeralISAERuntimeStore`, وبوابة `ADR-007` Fail-Closed. |
| **المهام والملفات** | `core/celery_app.py`, `core/tasks.py`, `core/session.py`, `core/db_service.py` | جدولة Celery على Redis، تخزين `status.json` وملفات الفحص في `./scans/`، وحفظ النتائج في DB. |
| **الواجهة الأمامية** | `frontend/src/App.tsx`, `frontend/src/services/yemscanApi.ts`, `frontend/src/types/yemscan.ts`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/components/layout/Topbar.tsx`, `frontend/src/pages/LoginPage.tsx`, `RegisterPage.tsx`, `AccountSettingsPage.tsx`, `AdminPages.tsx`, `AiAnalysisPage.tsx`, `ReportsPage.tsx` | تخزين JWT في `localStorage`، إخفاء/إظهار قسم الإدارة، استهلاك مسارات المصادقة وإدارة المستخدمين. |
| **التشغيل والبنية** | `docker-compose.yml`, `database.py`, `init_db.py`, `.env` | حاويات PostgreSQL, Redis, Web, Worker, Beat, Flower وترحيلات SQL اليدوية. |
| **الاختبارات الأمنية** | `tests/test_auth_rbac.py`, `tests/test_standalone_nuclei_api.py`, `tests/test_security_enrichment.py`, `tests/ai_analysis/test_phase11_db3_and_task_integration.py`, `test_phase12_reporting_engine.py`, `test_phase13_frontend_security_and_scope.py`, `test_isae_runtime_activation.py` | اختبارات المصادقة وRBAC وعزل الملكية وفحص الواجهة الأمامية. |

---

## 3. Authentication and Session Management Assessment (تقييم المصادقة وإدارة الجلسات)

### الآلية المطبقة فعلياً
تعتمد المنصة حصرياً على **Stateless JWT Bearer Authentication** (`OAuth2PasswordBearer` في `core/dependencies.py:21-24`) مع إرسال التوكن في الترويسة `Authorization: Bearer <token>` وتخزينه في `window.localStorage` في المتصفح (`frontend/src/services/yemscanApi.ts:11-13,35-53`).

### فحص الضوابط التفصيلية

| الضابط الأمني | الحالة الفعلية | تصنيف التنفيذ | الدليل من الكود |
|---|---|---|---|
| **تجزئة كلمات المرور (Argon2id)** | مفعّلة كخوارزمية أساسية (`memory_cost=65536`, `time_cost=3`, `parallelism=4`) مع fallback لـ `bcrypt`. | `PARTIALLY_IMPLEMENTED` / `INSECURE_IMPLEMENTATION` (بسبب الـ fallback النصي) | `core/security.py:31-37,55-60` |
| **مقارنة كلمات المرور** | يوجد fallback خطير داخل `except Exception` يقوم بمقارنة نصية مباشرة `plain_password == hashed_password` (غير ثابتة الزمن وتسمح بكلمات مرور غير مجزأة). | `INSECURE_IMPLEMENTATION` | `core/security.py:40-53` |
| **مفتاح توقيع JWT (`JWT_SECRET_KEY`)** | يوجد مفتاح افتراضي صريح مضمّن في الكود عند غياب المتغير البيئي، كما لا يُمرّر `JWT_SECRET_KEY` في `docker-compose.yml` لخدمتي `web` و `worker`. | `INSECURE_IMPLEMENTATION` | `core/security.py:21-24`, `docker-compose.yml:43-76` |
| **Server-Side Sessions عبر Redis** | غير مطبقة نهائياً. Redis مستخدم فقط كـ Celery broker/backend وأقفال مزامنة `enrichment`. | `NOT_IMPLEMENTED` | `core/celery_app.py:37-51`, `core/tasks.py:715,757,812` |
| **توليد معرفات الجلسات** | لا توجد `session_id`؛ تُصدر توكنات JWT (`access` لمدة 30 دقيقة، `refresh` لمدة 7 أيام) بدون حتى معرّف فريد `jti`. | `NOT_IMPLEMENTED` | `core/security.py:26-27,80-119` |
| **انتهاء الجلسة وإبطالها عند Logout** | لا توجد نقطة `POST /api/auth/logout` في Backend ولا قائمة إبطال (Revocation/Blocklist). زر Log Out يمسح `localStorage` فقط ويبقى الـ Access/Refresh JWT صالحاً حتى انتهاء مدته. | `UI_ONLY` / `NOT_IMPLEMENTED` | `frontend/src/App.tsx:701-705`, `frontend/src/services/yemscanApi.ts:86-91`, `routers/auth.py` |
| **دعم الأجهزة المتعددة** | مدعوم ضمنياً لكون JWT عديم الحالة، لكن دون أي تتبع أو إدارة للأجهزة/الجلسات النشطة. | `PARTIALLY_IMPLEMENTED` | `routers/auth.py:196-212` |
| **إبطال الجلسات عند تعطيل الحساب** | لا يوجد إبطال فعلي للجلسة، لكن `get_current_user` تتحقق من `user.is_active` من PostgreSQL في كل طلب فتعيد `403`، و `/api/auth/refresh` تعيد `401`. | `PARTIALLY_IMPLEMENTED` | `core/dependencies.py:73-81`, `routers/auth.py:248-254` |
| **إبطال الجلسات عند تغيير الدور** | لا تُبطل الجلسة القديمة؛ يظل التوكن القديم مصادقاً عليه (مع قراءة الدور الجديد من DB في كل طلب API)، وتظل حالة الواجهة المخزنة في `localStorage` قديمة حتى إعادة التحميل. | `PARTIALLY_IMPLEMENTED` | `routers/admin_users.py:56-92`, `core/dependencies.py:73-83`, `frontend/src/services/yemscanApi.ts:63-84` |
| **إبطال الجلسات عند تغيير كلمة المرور** | لا توجد نقطة Backend لتغيير كلمة المرور ولا `token_version` ولا سجل جلسات لإبطالها. | `NOT_IMPLEMENTED` | `frontend/src/pages/AccountSettingsPage.tsx:38-49`, `routers/auth.py` |
| **خصائص Cookies (`HttpOnly`, `Secure`, `SameSite`)** | لا تُستخدم Cookies للمصادقة؛ التوكنات مخزنة في `localStorage` (عرضة للسرقة عند أي ثغرة XSS). | `NOT_IMPLEMENTED` | `frontend/src/services/yemscanApi.ts:11-53` |
| **الحماية من CSRF** | غير مطبقة (النظام يعتمد على `Authorization: Bearer` وليس Cookies، ولكن CORS يسمح بـ `allow_credentials=True` مع regex لجميع منافذ localhost). | `NOT_IMPLEMENTED` | `main.py:139-146` |
| **الحماية من Session Fixation** | غير منطبقة على النظام الحالي لعدم وجود Server-Side Session IDs؛ يجب تطبيق تدوير معرف الجلسة عند الانتقال لـ Redis Sessions. | `NOT_IMPLEMENTED` | `routers/auth.py:154-212` |
| **Rate Limiting لمحاولات الدخول** | غير مطبق في Backend نهائياً! يوجد فقط عدّاد React محلي (5 محاولات ثم قفل 30 ثانية) يُتجاوز بتحديث الصفحة أو استدعاء API مباشرة. | `UI_ONLY` | `frontend/src/pages/LoginPage.tsx:23-24,62-68`, `routers/auth.py:160` |
| **المصادقة متعددة العوامل (MFA)** | غير مطبقة في Backend أو Frontend أو قاعدة البيانات. | `NOT_IMPLEMENTED` | `models/user.py`, `routers/auth.py` |
| **منع كشف وجود الحساب (Anti-Enumeration)** | مطبق جزئياً: `/api/auth/login` يستخدم `DUMMY_HASH` ورسالة موحدة `"Invalid credentials"` لاسم المستخدم غير الموجود أو كلمة المرور الخاطئة، لكنه يُرجع `403` برسالة مختلفة إذا كان الحساب موجوداً ومعطلاً مع كلمة مرور صحيحة. كما أن `/api/auth/register` يفرّق صراحةً بين `"Username is already taken"` و `"Email address is already registered"`. | `PARTIALLY_IMPLEMENTED` | `routers/auth.py:36,125-134,173-194` |

### مدى التوافق مع التصميم المستهدف (الفصل الرابع — Server-Side Sessions مع Redis)
**غير متوافق معمارياً (0% تنفيذ لـ Redis Sessions):** التصميم المستهدف يعتمد على جلسات مخزنة على الخادم في Redis مع معرف جلسة عشوائي آمن في Cookie محمي (`HttpOnly`, `Secure`, `SameSite`) مع حماية CSRF وإبطال فوري للجلسات، بينما المنفّذ فعلياً هو Stateless JWT مخزن في `localStorage`.

---

## 4. User Management Assessment (تقييم إدارة المستخدمين)

| الوظيفة | Backend؟ | Frontend؟ | متصلة بالـ API؟ | خاضعة للصلاحيات؟ | اختبارات تثبت العمل؟ | الملفات والدوال ونقاط API | تصنيف التنفيذ |
|---|---|---|---|---|---|---|---|
| **التسجيل الذاتي وإنشاء الحسابات** | نعم | نعم | نعم | عامة وتفرض دور `user` قسرياً | نعم (في `test_auth_rbac.py` + اختبار معزول ناجح) | `routers/auth.py:register` (`POST /api/auth/register`), `RegisterPage.tsx`, `yemscanApi.ts:registerWithBackend` | `IMPLEMENTED` |
| **تسجيل الدخول** | نعم | نعم | نعم | عامة (تفحص `is_active` وArgon2id) | نعم (في `test_auth_rbac.py` + اختبار معزول ناجح) | `routers/auth.py:login` (`POST /api/auth/login`), `LoginPage.tsx`, `yemscanApi.ts:loginWithBackend` | `IMPLEMENTED` *(مع فجوة Rate Limiting وfallback كلمة المرور)* |
| **تسجيل الخروج** | لا | نعم | لا | لا | لا | `App.tsx:701-705,827-831`, `yemscanApi.ts:clearAuthSession` | `UI_ONLY` |
| **استعراض قائمة المستخدمين** | نعم | نعم | نعم | نعم (`admin` فقط) | نعم (اختبار معزول ناجح؛ لا يوجد اختبار في `tests/` بعد) | `routers/admin_users.py:list_users` (`GET /api/admin/users`), `AdminPages.tsx:AdminUsersPage`, `yemscanApi.ts:fetchBackendAdminUsers`, `App.tsx:171-178` | `IMPLEMENTED` |
| **البحث والتصفية داخل قائمة المستخدمين** | لا (تتم بالكامل على المتصفح بعد جلب الكل) | نعم | جزئياً (تفلتر بيانات API محلياً) | نعم (المصدر محمي لـ `admin`) | لا | `AdminPages.tsx:210-220` (`useMemo` على `search`, `tab`, `roleFilter`) | `PARTIALLY_IMPLEMENTED` |
| **عرض تفاصيل الحساب** | جزئياً (من بيانات القائمة فقط؛ لا يوجد `GET /api/admin/users/{id}`) | نعم (Modal) | جزئياً (يعرض بيانات القائمة، و`fullName` = `username` و`updatedAt` = `createdAt`) | نعم | لا | `AdminPages.tsx:369-388`, `yemscanApi.ts:mapBackendUserToAdminUser` | `PARTIALLY_IMPLEMENTED` |
| **تعديل البيانات الشخصية** | لا | نعم | لا (يحفظ `fullName` في React state و`localStorage` فقط) | لا | لا | `AccountSettingsPage.tsx:26-36`, `App.tsx:820-826` | `UI_ONLY` |
| **تغيير كلمة المرور** | لا | نعم | لا (وهمي بالكامل، يمسح الحقول ويطبع رسالة نجاح مضللة!) | لا | لا | `AccountSettingsPage.tsx:38-49` | `UI_ONLY` |
| **تفعيل الحسابات وتعطيلها** | نعم | نعم | نعم | نعم (`admin` فقط + منع تعطيل النفس وآخر admin) | نعم (اختبار معزول ناجح؛ غير مغطى في `tests/` بعد) | `routers/admin_users.py:update_user_status` (`PATCH /api/admin/users/{user_id}/status`), `AdminPages.tsx:235-246`, `yemscanApi.ts:updateBackendUserStatus` | `PARTIALLY_IMPLEMENTED` *(لا يوقف الفحوصات الجارية/المنتظرة)* |
| **تغيير دور المستخدم** | نعم | نعم | نعم | نعم (`admin` فقط + منع تعديل النفس وخفض آخر admin) | نعم (اختبار معزول ناجح؛ غير مغطى في `tests/` بعد) | `routers/admin_users.py:update_user_role` (`PATCH /api/admin/users/{user_id}/role`), `AdminPages.tsx:222-233`, `yemscanApi.ts:updateBackendUserRole` | `PARTIALLY_IMPLEMENTED` *(لا يبطل الجلسات القائمة)* |
| **حذف الحسابات** | لا | لا | لا | غير مطبق | لا | غير موجود | `NOT_IMPLEMENTED` |
| **استعادة كلمة المرور** | لا | لا | لا | غير مطبق | لا | غير موجود | `NOT_IMPLEMENTED` |
| **إدارة الجلسات النشطة** | لا | لا (زر Logout فقط في تبويب Security) | لا | غير مطبق | لا | `AccountSettingsPage.tsx:199-212` | `NOT_IMPLEMENTED` |
| **تهيئة أول حساب مسؤول عند النشر** | نعم (CLI يدوي فقط، ليس تلقائياً في الإقلاع/Docker) | لا | لا | CLI على الخادم | لا | `create_user.py:125-131` (ينشئ `admin` بكلمة مرور افتراضية ثابتة `Admin@123456` عند تشغيله دون معاملات وفراغ الجدول) | `BACKEND_ONLY` / `PARTIALLY_IMPLEMENTED` |

---

## 5. Roles and Permissions Assessment (تقييم الأدوار والصلاحيات)

- **نموذج التحكم في الوصول الفعلي:** نموذج هجين من **RBAC بسيط بدورين (`admin`, `user`)** + **ABAC/Ownership-Based Access Control** يعتمد على `owner_id == current_user.id`.
- **الأدوار الموجودة فعلياً:**
  - `admin` و `user` فقط في `models/user.py:23-31` (`UserRole(str, enum.Enum)`).
  - لا توجد أدوار أخرى في الكود المصدري بعد إزالة `analyst` و `viewer`.
- **تخزين الأدوار في قاعدة البيانات:** عمود نصي `users.role VARCHAR(50) NOT NULL DEFAULT 'user'` (`models/user.py:44`) **بدون قيد `CHECK (role IN ('admin', 'user'))` على مستوى PostgreSQL**.
- **تعيين الدور عند التسجيل:** مضبوط قسرياً في الخادم `role=UserRole.user.value` داخل `routers/auth.py:143` ولا يقبل نموذج `UserRegisterRequest` أي حقل `role` (`routers/auth.py:43-46`).
- **آلية تغيير الأدوار:** عبر `PATCH /api/admin/users/{user_id}/role` في `routers/admin_users.py:56-92` (مقيدة بـ `_ADMIN_ONLY`) أو عبر CLI في `create_user.py`.
- **الصلاحيات الدقيقة والمحرك المركزي:**
  - لا توجد صلاحيات دقيقة (Fine-Grained Permissions مثل `scan:create`, `user:disable`) ولا محرك مركزي شامل للسياسات (Policy Engine).
  - الفرض يتم عبر FastAPI Dependencies (`Depends(get_current_user)` و `Depends(RoleChecker([...]))`) بالإضافة إلى دوال تحقق موزعة داخل المسارات (`authorize_scan_access`, `verify_ownership`, `verify_strict_scan_ownership`, `_check_scan_read_access`, `AccessContext`).
- **مبدأ Default Deny و Least Privilege:**
  - **على مستوى الملكية:** مطبق بشدة (`verify_ownership` و `verify_strict_scan_ownership` ترفضان `owner_id is None` وترفضان وصول الـ `admin` لبيانات غيره).
  - **على مستوى نقاط النهاية:** ليس Default Deny شاملاً على مستوى Middleware؛ بل يعتمد على تذكّر المطور وضع `Depends(get_current_user)` أو `Depends(RoleChecker(["admin"]))` على كل مسار. نتيجة لذلك، توجد نقاط عامة مثل `/api/target/validate` (يمكن استخدامها لإجراء استعلامات DNS عشوائية دون مصادقة)، و `/api/nuclei/info` و `/api/templates/status` و `/api/tools/status` (تكشف حالة الحاويات وتفاصيل القوالب دون مصادقة).
- **التحقق عند كل طلب محمي والوصول المباشر للـ API:**
  - نعم، جميع مسارات الإدارة المطبقة في Backend (`/api/admin/users*`, `/api/templates/update`, `/api/enrichment/sync-*`, `/api/enrichment/check-cwe-version`) تفرض `Depends(RoleChecker(["admin"]))` مباشرة على مستوى الخادم وتعيد `403 Forbidden` عند محاولة استدعائها من مستخدم `user`.
- **التوافق مع التصميم المستهدف (`User` و `System Administrator`):**
  - يتطابق التصميم الحالي مع توزيع الأدوار المستهدف من حيث المبدأ: يملك الـ `user` إدارة فحوصاته ونتائجه وتحليلاته وتقاريره، ويملك الـ `admin` نفس وظائف فحوصاته الشخصية بالإضافة للوظائف الإدارية دون الوصول لفحوصات الآخرين.
  - **نقاط عدم التوافق المتبقية:**
    1. لا توجد نقاط Backend لإدارة إعدادات النظام (`AdminSettingsPage`) أو السجلات التشغيلية (`AdminLogsPage`) أو إدارة مستودع القوالب الكاملة (مثل الترقية/التراجع بين الإصدارات، بل يوجد فقط `POST /api/templates/update`).
    2. لا توجد نقاط Backend لتعديل الحساب الشخصي أو تغيير كلمة المرور للمستخدم.

---

## 6. Actual Access Control Matrix (مصفوفة التحكم في الوصول الفعلية)

| المورد / الوظيفة | Anonymous | User (مالك) | User (غير مالك) | Admin (مالك) | Admin (غير مالك) |
|---|---|---|---|---|---|
| التسجيل والدخول وتجديد التوكن (`/api/auth/register,login,refresh`) | مسموح | مسموح | مسموح | مسموح | مسموح |
| ملف الحساب الحالي (`/api/auth/me`) | 401 | مسموح (200) | — | مسموح (200) | — |
| فحص صحة النظام، الأدوات، القوالب، التحقق من DNS (`/api/health`, `/api/tools/status`, `/api/templates/status`, `/api/nuclei/info`, `/api/target/validate`) | **مسموح (200)** | مسموح (200) | مسموح (200) | مسموح (200) | مسموح (200) |
| بدء فحص تسلسلي أو مستقل (`/api/scans/start`, `/api/tools/*`, `/api/tools/nuclei/scans`) | 401 | مسموح | — | مسموح | — |
| عرض قائمة الفحوصات (`/api/scans`, `/api/tools/nuclei/scans`) | 401 | فحوصاته فقط | — | فحوصاته فقط | — |
| عرض/إيقاف/استئناف/حذف/تصدير/إثراء فحص محدد (`scan_id`) | 401 | مسموح (200) | **403 Forbidden** | مسموح (200) | **403 Forbidden** |
| جلسة فحص قديمة بدون مالك (`owner_id IS NULL`) | 401 | — | **403 Forbidden** | — | **403 Forbidden** |
| إنشاء/إلغاء/عرض تحليلات وتقارير ISAE وتنزيلها (`/api/v2/isae/...`) | 401 | مسموح | **403 Forbidden** | مسموح | **403 Forbidden** |
| تصفح كتالوج قوالب Nuclei وتقييم الجاهزية (`/api/tools/nuclei/versions,templates,filters,tags,stats,validate,preview,evaluate`) | 401 | مسموح (200) | مسموح (200) | مسموح (200) | مسموح (200) |
| إدارة اختيارات قوالب Nuclei (`/api/tools/nuclei/selections/*`) | 401 | اختياراته فقط | **403 Forbidden** | اختياراته فقط | **403 Forbidden** |
| تحديث قوالب Nuclei ومزامنة KEV/EPSS/CWE-OWASP (`/api/templates/update`, `/api/enrichment/sync-*`) | 401 | **403 Forbidden** | **403 Forbidden** | مسموح (200) | مسموح (200) |
| إدارة المستخدمين (`/api/admin/users`, `PATCH .../role`, `PATCH .../status`) | 401 | **403 Forbidden** | **403 Forbidden** | مسموح (200) *(ما عدا تعديل النفس/آخر admin -> 400)* | مسموح (200) |
| لوحة Flower للمهام الخلفية (`http://<host>:5555`) | **مسموح بالكامل (بدون مصادقة!)** | **مسموح بالكامل** | **مسموح بالكامل** | **مسموح بالكامل** | **مسموح بالكامل** |

---

## 7. Database Schema Assessment (تقييم تصميم قاعدة البيانات)

### أ) الجداول الفعلية المفعّلة في التشغيل الحي (`database.Base` — `models/user.py`, `models/scan.py`, `models/template_repository.py`, `models/template_catalog.py`)
1. **`users`** (`models/user.py:35-62`):
   - `id` (`Integer`, PK, autoincrement, indexed)
   - `username` (`String(100)`, `unique=True`, `index=True`, `nullable=False`)
   - `email` (`String(255)`, `unique=True`, `index=True`, `nullable=False`)
   - `hashed_password` (`String(255)`, `nullable=False`)
   - `role` (`String(50)`, `nullable=False`, `default='user'`) — **بدون `CHECK` constraint**.
   - `is_active` (`Boolean`, `nullable=False`, `default=True`) — **لا يوجد حقل `status` نصي**.
   - `created_at` (`DateTime(timezone=True)`, `nullable=False`, `default=func.now()`)
   - **الحقول المفقودة:** لا يوجد `full_name`، لا يوجد `updated_at`، لا يوجد `token_version` أو `password_changed_at` أو `sessions_invalidated_at` لإبطال الجلسات وتتبع التغييرات الأمنية.
   - **العلاقات:** `targets` (`cascade="all, delete-orphan"`) و `scan_sessions` (`cascade="all, delete-orphan"`).
2. **`targets`** (`models/scan.py:38-63`):
   - `domain_name` (`String(255)`, **`unique=True`**, `nullable=False`) — **خطأ تصميمي في العزل متعدد المستخدمين!**
   - `owner_id` (`Integer`, `ForeignKey("users.id", ondelete="SET NULL")`, `nullable=True`, `index=True`).
3. **`scan_sessions`** (`models/scan.py:68-115`):
   - `scan_id` (`String(100)`, `unique=True`, `nullable=False`), `target_id` (`FK targets.id CASCADE`), `owner_id` (`FK users.id SET NULL`, **`nullable=True`**).
4. **الجداول التابعة والمرجعية:** `assets` (`FK scan_sessions.scan_id CASCADE`), `vulnerability_findings` (`FK scan_sessions.scan_id CASCADE`), `vulnerability_catalog`, `finding_cve_links`, `cwe_definitions`, `cisa_kev_entries`, `enrichment_sync_metadata`, `ai_reports` (قديم مهمل), `system_settings`, `template_repository_versions`, `nuclei_templates`.
5. **جداول الهوية والأمان غير الموجودة في التشغيل الحي:** لا يوجد جدول `sessions`، ولا `audit_logs`، ولا `roles`/`permissions`، ولا `scan_jobs`، ولا `reports` (الجديد).

### ب) مقارنة ORM بملفات Alembic والمخطط المستهدف (`models/target_schema.py`) وقاعدة البيانات الفعلية
- **Alembic:** **غير موجود إطلاقاً** في المشروع (نتيجة البحث عن `*alembic*`: صفر ملفات). الترحيلات تتم عبر سكريبت SQL يدوي غير مُرقّم في `init_db.py:113-369` و `Base.metadata.create_all()` في `main.py:311`.
- **الوصول لقاعدة البيانات الفعلية:** تعذّر فحص جداول PostgreSQL الحية مباشرة من بيئة المراجعة بسبب حظر الاتصالات الشبكية المحلية في بيئة الاختبار (`localhost:5432 Permission denied 0x0000271D/10013`) — لذا فإن تطابق الجداول الفعلية داخل حاوية PostgreSQL مُصنّف كـ **`UNVERIFIED`**.
- **الاختلاف بين المخطط الفعلي (`models/user.py` + `models/scan.py`) والمخطط المستهدف (`models/target_schema.py` والتصميم البسيط المستهدف):**

| العنصر | التصميم المستهدف | المخطط الحي الفعلي (`database.Base`) | المخطط المعزول (`models/target_schema.py`) |
|---|---|---|---|
| **حقل الدور** | `users.role` (`admin`/`user`) | `users.role` (`VARCHAR(50)`, default `'user'`, بلا CHECK) | `TargetUser.role` (`VARCHAR(50)`, default `'User'` بحرف كبير!) |
| **حالة الحساب** | `users.status` | `users.is_active` (`Boolean`) | `TargetUser.status` (`VARCHAR(50)`, default `'active'`) |
| **اسم المستخدم والاسم الكامل** | `username`, `full_name`, `updated_at` | `username`, `email`, لا يوجد `full_name` ولا `updated_at` | `username`, `full_name`, `updated_at` (بدون `email`) |
| **حقل كلمة المرور** | `password_hash` | `hashed_password` | `password_hash` |
| **ربط الفحص بالمستخدم** | `scan_jobs.user_id` (`NOT NULL`) | `scan_sessions.owner_id` (`NULLABLE`) + `targets.owner_id` (`NULLABLE`) | `TargetScanJob.user_id` (`NOT NULL`, `FK users.id RESTRICT`) |
| **التشفير** | `encryption_metadata` | غير موجود | `TargetUser.encryption_metadata` (`JSONB`) |
| **جداول التدقيق والجلسات** | جلسات Redis + سجل تدقيق أمني | غير موجودة | غير موجودة حتى في `target_schema.py` |

---

## 8. Data Ownership and Isolation Assessment (تقييم ملكية الموارد وعزل بيانات المستخدمين)

### ملكية الموارد حسب النوع
1. **الفحص التسلسلي:** يُربط بـ `owner_id=current_user.id` في `status.json` (`core/session.py:40`) و `scan_sessions.owner_id` (`main.py:490-493`).
2. **الفحص المستقل (الأدوات الست + Nuclei):** يُربط بـ `owner_id=current_user.id` في `status.json` (`core/session.py:319`) وفي `scan_sessions` (عند الحفظ أو لنواة Nuclei في `core/standalone_nuclei_service.py:892,938` أو `core/tasks.py:294-305`).
3. **مراحل الفحص والأدوات داخل الجلسة:** ترث ملكية `scan_id` عبر `authorize_scan_access(db, scan_id, current_user)` (`main.py:683,710,743,768`).
4. **الأصول والنتائج الأمنية (`assets`, `vulnerability_findings`):** مرتبطة بـ `scan_id` وتُقرأ بعد `authorize_scan_access` / `_check_scan_read_access`. **ملاحظة:** لا توجد `asset_relationships` مفعّلة في التشغيل الحي (موجودة في `target_schema.py` فقط).
5. **الأدلة الأمنية والمخرجات الخام (`./scans/<scan_id>/raw_evidence/`):** مخزنة كنص صريح على القرص، ولا توجد نقطة API مباشرة لتنزيل ملفات `raw_evidence/`؛ بل يُقرأ المحتوى المصفّى عبر نقاط النتائج/التصدير بعد `authorize_scan_access`.
6. **بيانات الإثراء الأمني (`vulnerability_catalog`, `cwe_definitions`, `cisa_kev_entries`):** جداول مرجعية عالمية مشتركة (لا تحتوي على بيانات خاصة بالمستخدمين)، بينما نقطة إثراء جلسة `POST /api/scans/{scan_id}/enrich` تتحقق من `verify_strict_scan_ownership` (`main.py:2423`).
7. **تحليلات وتقارير ISAE وملفاتها (التنفيذية والتقنية):** تُعزل عبر `AccessContext(owner_id=current_user.id, scan_id=scan_id)` و `EphemeralISAERuntimeStore.get_analysis_checked` / `get_report_checked` (`core/ai_analysis/integration/live_runtime.py:1659-1671,1763-1774`), مع التحقق المزدوج من تطابق `owner_id` و `scan_id` معاً.

### الإجابة الصريحة على الأسئلة الـ 12 لعزل البيانات
1. **هل يحدد الخادم المالك من هوية المستخدم المصادق عليه؟** **نعم** (`current_user.id`) في جميع مسارات إنشاء الفحص (`main.py:490,493`, `routers/standalone/*.py`, `core/standalone_nuclei_service.py:892,938`).
2. **هل يمكن للعميل التأثير على `owner_id` أو `user_id`؟** **لا** — لا تقبل أي من نماذج الطلب (`ScanRequest`, `Standalone*Req`, `IndependentNucleiScanStartPayload`, `CreateISAEAnalysisRequest`, `CreateISAEReportRequest`) حقل `owner_id`/`user_id` (وفي ISAE وNuclei المستقل يُفرض `extra="forbid"`، بينما في `main.py` و`routers/standalone/schemas.py` يتم تجاهل الحقول الزائدة دون خطأ).
3. **هل تعتمد جميع استعلامات الفحوصات على ملكية الحساب؟** **نعم في الإخراج** (`filter_by_ownership` و `_owned_disk_scans`)، باستثناء استعلامات التجميع المسبق في `main.py:836-861` التي تجمع `VulnerabilityFindings` و `Assets` لجميع المستخدمين في DB قبل التصفية على `db_sessions` الخاصة بالمستخدم (لا تُسرّب بيانات، لكنها عبء تشغيلي وعدم عزل على مستوى الاستعلام).
4. **هل تنتقل الملكية بصورة صحيحة إلى الموارد التابعة؟** **نعم** عبر `scan_id`؛ لكن جدول `targets` يُمثّل خرقاً لنموذج الملكية لأن `domain_name` فريد عالمياً (`unique=True`).
5. **هل يتحقق النظام من ارتباط الموارد الفرعية بالفحص الصحيح؟** **نعم** في ISAE (`entry.scan_id != access.scan_id` في `live_runtime.py:1666,1770` و `TargetReport.scan_id == scan_uuid` في `report_repository.py:121`) وفي قراءة أصول وثغرات الجلسة (`filter(Assets.scan_id == scan_id)`).
6. **هل يستطيع المستخدم الوصول إلى بيانات مستخدم آخر عبر API؟** **لا** — مُختبر ومُؤكد (يرفض بـ `403`).
7. **هل يستطيع مسؤول النظام الوصول إلى بيانات فحوصات مستخدم آخر عبر API؟** **لا** — الـ `admin` غير مستثنى في `verify_ownership`, `verify_strict_scan_ownership`, `filter_by_ownership`, و `AccessContext` (`core/dependencies.py:109-201`). **لكن يمكنه (وأي مستخدم على الشبكة!) رؤية أهداف الفحوصات عبر Flower غير المحمي على المنفذ 5555.**
8. **هل توجد استثناءات إدارية تتجاوز الملكية في الكود؟** **لا** (تمت إزالة/منع أي استثناءات للـ `admin`).
9. **هل تشمل الحماية العرض والتعديل والتنزيل وفك التشفير؟** العرض والتعديل والتنزيل محمية بملكية المستخدم؛ أما فك التشفير المركزي فغير مطبق أصلاً (`ADR-007` في وضع Fail-Closed).
10. **هل يُفرض العزل على مستوى Backend مستقلاً عن Frontend؟** **نعم**.
11. **هل توجد سياسات PostgreSQL Row-Level Security (RLS)؟** **لا** — العزل يعتمد على طبقة التطبيق فقط.
12. **هل يمكن أن تؤدي العلاقات غير المتسقة لخلط بيانات مستخدمين؟** **نعم — خطورة حقيقية مكتشفة:**
    - في `models/scan.py:46` و `core/db_service.py:66-81`: عمود `targets.domain_name` فريد عالمياً (`unique=True`). إذا فحص المستخدم A نطاق `example.com` ثم فحص المستخدم B نفس النطاق، ترتبط جلسة المستخدم B بسجل `Targets` المملوك للمستخدم A. وعند وجود `cascade="all, delete-orphan"` على `User.targets` (`models/user.py:51-56`) و `Targets.scan_sessions` (`models/scan.py:57-62`)، فإن حذف المستخدم A سيؤدي لحذف فحوصات المستخدم B! كما أن السطرين `80-81` و `102-103` في `core/db_service.py` يقومون بإسناد تلقائي لـ `owner_id` إذا كان `NULL` (`if owner_id and not target.owner_id: target.owner_id = owner_id`) مما يتعارض مع سياسة عدم الإسناد التلقائي للسجلات القديمة.

### فحص BOLA / IDOR / Path Traversal / Enumeration
- **Path Traversal في `scan_id` (`P0/P1`):** الدالة `get_session_dir(scan_id)` في `core/session.py:83-85` تنفذ `os.path.join(SCANS_DIR, scan_id)` دون أي تحقق من `..` أو `/` أو `\` أو `Path.relative_to(SCANS_DIR)`. يتم استدعاؤها عبر `get_status(scan_id)` داخل `resolve_scan_owner` (`core/scan_access.py:36`) قبل رفض الطلب! على الرغم من أن FastAPI يقسم المسارات على `/`، فإن تمرير `..` أو `\` (على Windows) قد يسمح باستكشاف أو الوصول إلى ملف `status.json` خارج مجلد `scans/`.
- **تضارب مصدر الحقيقة للملكية في Nuclei المستقل (`P2`):** في `core/standalone_nuclei_service.py:991-993` إذا كان `db_sess.owner_id` يساوي `None`، يعود الكود لقراءة `status.get("owner_id")` من القرص، بخلاف `core/scan_access.py:30-34` الذي يعتبر PostgreSQL مصدراً وحيداً للحقيقة لمنع تجاوز عزل الجلسات القديمة.
- **تسريب وجود المعرفات (403 vs 404 Oracle — `P2`):** جميع نقاط الفحص والتقارير (`core/scan_access.py:54-58`, `routers/ai_analysis.py:111-128`, `routers/ai_reports.py:108-121`) تُرجع `404` إذا لم يوجد المعرف و `403` إذا وُجد وكان مملوكاً لمستخدم آخر، وهو ما يسمح باستنتاج وجود معرفات فحوصات/تقارير لمستخدمين آخرين.
- **حذف الفحص لا يحذف مجلد القرص (`P2`):** `DELETE /api/scans/{scan_id}` (`main.py:664-683`) يحذف صف `ScanSessions` من PostgreSQL فقط دون حذف `./scans/<scan_id>`، فيعود الفحص للظهور في `GET /api/scans` من القرص (`main.py:929-932`).

---

## 9. Background Tasks Authorization Assessment (تقييم الفحص التسلسلي والمستقل والمهام الخلفية)

| المكون | مصدر `owner_id` وتمريره | الفجوات والمخاطر المكتشفة |
|---|---|---|
| **Sequential Scanning (`celery_run_full_pipeline`, `stage1/2/3`, `tool_in_session`)** | لا يُمرّر `owner_id` كوسيط لـ Celery (`core/tasks.py:44,70,77,85,99`). عند الانتهاء، تقرأ `ingest_scan_from_directory` (`core/db_service.py:1204-1209`) قيمة `owner_id` من ملف `status.json` على القرص! | 1) يمكن تشغيل مهمة Celery داخلياً دون التحقق من صلاحية `owner_id` أو حالة `User.is_active`.<br>2) تمرير `domain` نصياً في `args` لـ Redis/Flower.<br>3) الاعتماد على ملف القرص `status.json` كمصدر لـ `owner_id` عند الحفظ النهائي.<br>4) لا تتوقف المهام المنتظرة أو الجارية عند تعطيل الحساب. |
| **Independent Scanning (`celery_run_standalone_tool`)** | يُمرّر `owner_id` فقط إلى `create_standalone_session` لكتابته في `status.json` (`core/tasks.py:609`)، ثم عند الانتهاء يُقرأ من `status.json` لحفظ نتائج Wapiti/Nuclei في DB (`core/tasks.py:294-305`). | 1) نفس الثغرة: `target` و `options` مكشوفة في وسائط Celery بـ Flower.<br>2) لا يوجد تحقق من `User.is_active` داخل العامل قبل التنفيذ.<br>3) أدوات Subfinder/Naabu/HTTPX/Kiterunner/Origin لا تُسجّل في `scan_sessions` تلقائياً إلا عند استدعاء `/api/tools/save-to-db`، فتبقى معزولة عبر `status.json` فقط. |
| **Security Enrichment (`celery_enrich_cves`, `sync_*`)** | تعمل على الجداول المرجعية العامة (`vulnerability_catalog`, `cisa_kev_entries`, `cwe_definitions`) فقط (`core/tasks.py:662-887`). | آمنة من حيث عدم خلط بيانات المستخدمين، لأن الإثراء مفهرس بـ `cve_id` العام. |
| **ISAE Analysis & Reporting (`live_runtime.py`, `celery_tasks.py`)** | `celery_isae_run_security_analysis` (`core/ai_analysis/integration/celery_tasks.py:194-214`) يفرض `assert_safe_celery_broker_message` لتمرير المعرفات فقط (`analysis_id`, `scan_id`, `owner_id`, `execution_environment`) دون أي أهداف أو أدلة أو أسرار. كما يتحقق `LiveScanAnalysisInputBuilder` من ملكية `scan_id` قبل بناء اللقطة. | **ملاحظة معمارية:** التنفيذ الحي الحالي في `LiveRuntimeAnalysisService` (`live_runtime.py`) يعمل عبر `ThreadPoolExecutor` داخل عملية Web وليس عبر `celery_isae_run_security_analysis` (الذي يرمي `ProductionModeBlockedError` إذا لم تُحقن factory اختبارية). كما لا يتحقق من تعطيل الحساب أثناء تنفيذ التحليل. |
| **سلوك الفحص عند انتهاء الجلسة أو Logout** | الفحص يستمر في الخلفية دون إلغاء لأن المهام غير مربوطة بجلسة HTTP. | متوافق مع السياسة المستهدفة ("عدم إلغاء الفحص بسبب تسجيل الخروج العادي أو انتهاء الجلسة وحدهما"). |

---

## 10. Administration Interfaces & Operational Monitoring Assessment (تقييم الواجهات الإدارية والمراقبة التشغيلية)

### تقييم الواجهات الإدارية الخمس الموجودة في `frontend/src/pages/AdminPages.tsx`

| الواجهة الإدارية | حالة التنفيذ | الوظائف والبيانات المعروضة | الـ APIs المرتبطة | الصلاحيات | بيانات تجريبية / Mock؟ | مخاطر تسريب |
|---|---|---|---|---|---|---|
| **System Overview** (`AdminOverviewPage`, `AdminPages.tsx:30-191`) | `PARTIALLY_IMPLEMENTED` | حالة API وDocker وعدد الحسابات النشطة/المعطلة (من `adminUsers`)؛ لكن حالة DB وRedis وStorage وAI وNuclei Repo (`Staging (v10.5.1)`) وWorker Concurrency (`2`) وQueue Depth (`N/A`) **قيم ثابتة/مستنتجة وليست مقاسة فعلياً**! | `GET /api/health`, `GET /api/tools/status` (كلاهما عامان!) + `GET /api/admin/users` | مخفية في UI لغير `admin` | **نعم** (`Storage Availability: Healthy`, `Nuclei Repository Status: Staging (v10.5.1)`, `AI Analysis Service: Healthy`, `Worker Concurrency: 2` ثابتة في الكود) | لا تسرب بيانات فحوصات المستخدمين |
| **User Management** (`AdminUsersPage`, `AdminPages.tsx:196-391`) | `IMPLEMENTED` *(وظيفياً للعرض وتغيير الدور والحالة)* | قائمة المستخدمين، البحث/التصفية (محلياً)، عرض التفاصيل، تغيير الدور (`admin`/`user`)، التفعيل/التعطيل. | `GET /api/admin/users`, `PATCH /api/admin/users/{id}/role`, `PATCH /api/admin/users/{id}/status` | `RoleChecker(["admin"])` في Backend + فحص في Frontend | **لا** (مربوطة بالـ Backend، باستثناء عرض `username` مكان `fullName` و`createdAt` مكان `updatedAt` لعدم وجود الحقلين في DB) | لا تسرب فحوصات أو كلمات مرور |
| **System Settings** (`AdminSettingsPage`, `AdminPages.tsx:396-482`) | `UI_ONLY` | تعرض Scope Guard وRate Limit وWorker Concurrency وحالة AI وادعاء تشفير `AES-256-GCM`. زر `Save Changes` يغير رسالة حالة محلية فقط دون أي طلب API! | **لا يوجد أي API** (رغم وجود جدول `system_settings` و `ISAERuntimeSettingsStore` في Backend دون Endpoints) | UI فقط | **نعم بالكامل** + **ادعاء مضلل بتفعيل `AES-256-GCM`** | مضللة أمنياً (تعطي انطباعاً زائفاً بالتشفير) |
| **Security & Operational Logs** (`AdminLogsPage`, `AdminPages.tsx:487-620`) | `UI_ONLY` | جدول سجلات أمنية وإدارية وتشغيلية. | **لا يوجد أي API**؛ تقرأ مصفوفة `adminLogs` في React state (`App.tsx:179`) وتضيع عند تحديث الصفحة! | UI فقط | **نعم (ذاكرة المتصفح فقط)** | لا توجد سجلات خادم أصلاً |
| **Template Repository** (`AdminTemplateRepoPage`, `AdminPages.tsx:625-845`) | `PARTIALLY_IMPLEMENTED` | عرض الإصدارات والإحصائيات والكتالوج وتشغيل التحديث `POST /api/templates/update`. لا توجد وظائف ترقية staging إلى active أو rollback. | `GET /api/tools/nuclei/versions`, `GET /api/templates/status`, `POST /api/tools/nuclei/templates/query`, `POST /api/templates/update` | التحديث محمي بـ `admin`؛ القراءة مفتوحة للمسجلين (و`/api/templates/status` عامة) | Fallback ثابت (`v10.5.1`, `79fb682760ab`, `NUCLEI_CATALOG_ITEMS`) عند فشل API | لا تسرب بيانات المستخدمين |
| **Tool Management / AI Settings / System Monitoring** | `NOT_IMPLEMENTED` | لا توجد واجهات مستقلة لإدارة الأدوات أو إعدادات AI أو مراقبة موارد النظام. | يوجد فقط `GET /api/tools/status` (عام) و `ISAERuntimeSettingsStore` (غير مكشوف كـ API). | غير مطبق | — | — |

- **الفصل بين Dashboard الشخصية لـ `admin` و `System Overview`:** متحقق فعلياً؛ إذ يرى الـ `admin` في `Workspace` (`Dashboard`, `My Scans`, `Assets`, `Findings`, `AI Analysis`, `Reports`) فحوصاته الشخصية فقط، وفي قسم `Administration` يرى صفحات إدارة المنصة فقط دون أي وصول لبيانات مستخدمين آخرين.

### مراجعة المراقبة التشغيلية وتكامل Flower (البند 11)
- **FastAPI / PostgreSQL:** مراقبة بدائية عبر `GET /api/health` (`SELECT 1` فقط — دون مصادقة).
- **Redis / Celery Workers / Task Queues / System Resources:** لا توجد أي API إدارية داخل FastAPI لمراقبة Redis أو Celery Workers أو Queue Depth أو CPU/RAM/Disk.
- **Docker / الأدوات:** عبر `GET /api/tools/status` (عام دون مصادقة) و `GET /api/nuclei/info` (عام دون مصادقة).
- **مخاطر Flower الحرجة (`P0` — `docker-compose.yml:189-207`):**
  - تعمل خدمة `flower` على المنفذ `5555:5555` بأمر `celery -A core.celery_app flower --port=5555` مع **`FLOWER_UNAUTHENTICATED_API=true`** ودون أي `--basic-auth` أو تقييد شبكة!
  - لأن `celery_run_full_pipeline` (`core/tasks.py:423-424`) و `celery_run_standalone_tool` (`core/tasks.py:628-629`) يمرّران `domain` / `clean_target` / `options` كنص صريح داخل `args` لمهام Celery، فإن **أي شخص يصل للمنفذ 5555 يستطيع قراءة أهداف الفحص الخاصة بجميع المستخدمين ومعرفات فحوصاتهم وتفاصيل تشغيل المهام**، مما ينسف عملياً عزل خصوصية الأهداف على مستوى الشبكة!
  - كما أن **Redis** مكشوف على المنفذ `6379:6379` دون كلمة مرور (`requirepass`) و **PostgreSQL** على `5432:5432` بكلمة مرور ثابتة في `docker-compose.yml:9-13,22-27`.

---

## 11. File and Encryption Access Control Assessment (تقييم حماية الملفات والتقارير والتشفير)

| المحور | الوضع الفعلي | تصنيف التنفيذ | الدليل |
|---|---|---|---|
| **تشفير الملفات والمخرجات بـ AES-256-GCM وKEK/DEK** | **غير مطبق بالكامل!** ملف `core/ai_analysis/integration/data_protection.py:5-17` ينص صراحةً على عدم تنفيذ أي خوارزمية تشفير (`CentralizedDataProtectionBoundary` مجرد `Protocol` فارغ، ويفرض Fail-Closed على التخزين الدائم في DB3). | `NOT_IMPLEMENTED` *(مع UI مضللة في `AdminPages.tsx:457` و `App.tsx:335,632`)* | `core/ai_analysis/integration/data_protection.py:1-249`, `AdminPages.tsx:457` |
| **حماية ملفات الفحص الخام (`./scans/<scan_id>/`)** | تُخزّن كنص صريح على القرص (`status.json`, `active_urls.json`, `unified_vulnerabilities.json`, `raw_evidence/*`). غير مكشوفة عبر `StaticFiles` (إيجابي: `main.py:158-163` يعرض `/static` و `/assets` فقط). | `PARTIALLY_IMPLEMENTED` | `main.py:158-163`, `core/pipeline.py:85-107`, `core/session.py:35-80` |
| **التحقق من الملكية قبل فتح الملفات** | نعم على مستوى نقاط API (`authorize_scan_access`), لكن `get_session_dir(scan_id)` لا ينقي `scan_id` من `..` أو `\` قبل استدعاء `get_status(scan_id)` في `resolve_scan_owner`. | `INSECURE_IMPLEMENTATION` | `core/session.py:83-85`, `core/scan_access.py:36` |
| **حماية تقارير ISAE وتنزيلها** | محمية بملكية `AccessContext(owner_id, scan_id)` + رفض التوكن في Query String (`?token=` -> `400`) + ترويسات `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `CSP` + التحقق من `SHA-256`. في التشغيل الحي تُحفظ في الذاكرة وtmpfs (`/run/yemenscan_isae_ram`, `mode=0700`, ملفات `0600`) مع وسم HMAC-SHA-256 (وليس تشفيراً). وفي `DB3ReportRepository` (غير المفعّل حياً) يوجد حصر صارم للمسار ومنع symlinks. | `PARTIALLY_IMPLEMENTED` *(عزل وسلامة ممتازان، لكن بدون تشفير فعلي ولا تخزين دائم مشفر)* | `routers/ai_reports.py:96-103,195-218`, `core/ai_analysis/integration/live_runtime.py:1347-1402,3487-3500`, `core/ai_analysis/integration/report_repository.py:55-80` |
| **منع Admin من فك تشفير/قراءة ملفات غيره عبر التطبيق** | متحقق على مستوى نقاط API (يرفض `403`). | `IMPLEMENTED` | `core/dependencies.py:109-193`, `routers/ai_reports.py:108-112` |
| **حماية الأسرار ومفاتيح API من الواجهات الإدارية** | لا تقبل أو تعرض أي واجهة أو endpoint مفاتيح `GEMINI_API_KEY` أو مفاتيح HMAC؛ و`DataProtectionStorageGuard` يمنع حفظ أي مفاتيح أو `PseudonymizationMap`. | `IMPLEMENTED` | `routers/ai_analysis.py:56-63`, `core/ai_analysis/integration/data_protection.py:121-157` |
| **التمييز بين عزل التطبيق ومشغّل البنية التحتية** | على مستوى التطبيق، الـ `admin` معزول عن بيانات الآخرين. أما مشغّل البنية التحتية (Host/Docker root) فيملك وصولاً مباشراً للقرص `./scans/` (نص صريح)، وقاعدة PostgreSQL، وRedis، و`/var/run/docker.sock`، وtmpfs، ولوحة Flower. | — | `docker-compose.yml:78-85,142-160` |

---

## 12. Security and Audit Logging Assessment (تقييم سجلات التدقيق الأمني والتشغيلي)

| حدث التدقيق المطلوب | مسجّل في Backend / DB؟ | مسجّل في Frontend UI؟ | تصنيف التنفيذ |
|---|---|---|---|
| تسجيل الدخول الناجح | لا (سجل uvicorn HTTP عام فقط، بلا سجل تدقيق منظم) | نعم (في الذاكرة فقط: `App.tsx:523-529`) | `UI_ONLY` |
| تسجيل الدخول الفاشل | لا | لا | `NOT_IMPLEMENTED` |
| تسجيل الخروج | لا | نعم (في الذاكرة فقط: `App.tsx:702`) | `UI_ONLY` |
| إنشاء الحسابات | لا | نعم (في الذاكرة فقط: `App.tsx:650`) | `UI_ONLY` |
| تغيير حالة الحساب (تفعيل/تعطيل) | لا | نعم (في الذاكرة فقط: `App.tsx:862`) | `UI_ONLY` |
| تغيير دور المستخدم (مع القيمة السابقة والجديدة) | لا | جزئياً (القيمة الجديدة فقط، في الذاكرة: `App.tsx:850`) | `UI_ONLY` |
| تغيير كلمة المرور / إبطال الجلسات | لا | لا | `NOT_IMPLEMENTED` |
| محاولات الوصول غير المصرح بها (401/403) | لا | لا | `NOT_IMPLEMENTED` |
| تعديل إعدادات المنصة | لا | لا | `NOT_IMPLEMENTED` |
| تحديث مستودع القوالب ونشر إصداراته | سجل نصي `logger.info` في `core/tasks.py:561` فقط (بلا هوية المنفذ ولا جدول تدقيق) | لا | `NOT_IMPLEMENTED` |

- **حماية السجلات وخلوها من البيانات الحساسة:**
  - لا يوجد جدول `audit_logs` ولا مسار `GET /api/admin/logs` ولا آلية منع التعديل/الحذف (Append-Only/WORM).
  - داخل وحدة ISAE فقط توجد أداة تنقية السجلات `core/ai_analysis/security/safe_logging.py` (`sanitize_log_message`)، بينما في `main.py` و `core/tasks.py:47,168` و `core/db_service.py:68,88` تُطبع أسماء النطاقات المستهدفة (`domain`, `clean_target`) صراحةً في `stdout`/`logger.info`.

---

## 13. API Authorization Matrix (مصفوفة تفويض نقاط API)

### حصر جميع نقاط النهاية الفعلية (54 مساراً أساسياً + مسارات توافقية)

| Method | Path | الوظيفة | مصادقة؟ | الدور المطلوب | تحقق الملكية؟ | آلية الفرض | رموز الرفض | الملف والدالة | المشكلات المكتشفة |
|---|---|---|---|---|---|---|---|---|---|
| `GET` | `/`, `/react` | واجهة React | لا | عام | لا | — | — | `main.py:207,213` | لا توجد |
| `GET` | `/api/health` | فحص صحة API/DB | لا | عام | لا | — | — | `main.py:422` (`get_system_health`) | مكشوفة دون مصادقة (مقبول لـ healthcheck، لكنها لا تكفي كمراقبة إدارية) |
| `POST` | `/api/target/validate` | التحقق من صحة النطاق وحل DNS | **لا** | عام | لا | — | 400 | `main.py:363` (`validate_target_endpoint`) | **مشكلة (P2):** يمكن استغلالها لإجراء استعلامات DNS عشوائية دون مصادقة |
| `GET` | `/api/nuclei/info` | حالة محرك Nuclei والقوالب | **لا** | عام | لا | — | — | `main.py:1890` (`get_nuclei_info`) | **مشكلة (P2):** تكشف معلومات البنية وDocker والقوالب دون مصادقة |
| `GET` | `/api/templates/status` | حالة وإحصائيات القوالب | **لا** | عام | لا | — | — | `main.py:1981` (`get_templates_status_endpoint`) | **مشكلة (P2):** عامة دون مصادقة |
| `GET` | `/api/tools/status` | جاهزية الحاويات الست | **لا** | عام | لا | — | — | `routers/standalone/hub_router.py:74` | **مشكلة (P2):** تكشف حالة Docker والحاويات دون مصادقة |
| `POST` | `/api/auth/register` | تسجيل حساب جديد | لا | عام (يعين `user`) | لا | `UserRegisterRequest` | 400/422 | `routers/auth.py:106` (`register`) | لا يوجد Rate Limiting؛ يفرق بين تكرار username و email |
| `POST` | `/api/auth/login` | تسجيل الدخول وإصدار JWT | لا | عام | لا | `verify_password` + `is_active` | 401/403 | `routers/auth.py:154` (`login`) | لا يوجد Rate Limiting في Backend؛ fallback نصي في `verify_password`؛ `403` يكشف الحساب المعطل |
| `POST` | `/api/auth/refresh` | تجديد التوكن | Refresh JWT | أي حساب نشط | لا | `decode_token` + `is_active` | 401 | `routers/auth.py:215` (`refresh_token`) | لا يوجد تدوير/إبطال للتوكن القديم (Replayable خلال 7 أيام) |
| `GET` | `/api/auth/me` | بيانات المستخدم الحالي | نعم | `admin`, `user` | ذاتي | `get_current_user` | 401/403 | `routers/auth.py:275` (`get_me`) | لا توجد |
| `GET` | `/api/admin/users` | قائمة المستخدمين | نعم | `admin` | لا (بيانات حسابات فقط) | `RoleChecker(["admin"])` | 401/403 | `routers/admin_users.py:43` (`list_users`) | لا يوجد pagination ولا audit log |
| `PATCH` | `/api/admin/users/{user_id}/role` | تغيير دور مستخدم | نعم | `admin` | لا | `RoleChecker(["admin"])` + سياسة النفس/آخر admin | 400/401/403/404/422 | `routers/admin_users.py:56` (`update_user_role`) | لا يُبطل الجلسات النشطة ولا يسجل Audit Log |
| `PATCH` | `/api/admin/users/{user_id}/status` | تفعيل/تعطيل حساب | نعم | `admin` | لا | `RoleChecker(["admin"])` + سياسة النفس/آخر admin | 400/401/403/404/422 | `routers/admin_users.py:95` (`update_user_status`) | لا يلغي مهام الفحص المنتظرة/الجارية ولا يسجل Audit Log |
| `POST` | `/api/templates/update` | تحديث قوالب Nuclei | نعم | `admin` | لا | `RoleChecker(["admin"])` | 401/403 | `main.py:1988` (`update_templates_endpoint`) | لا يسجل Audit Log بهوية المنفذ |
| `POST` | `/api/enrichment/sync-kev`, `sync-epss`, `check-cwe-version`, `sync-cwe-owasp` | مزامنة المراجع الرسمية | نعم | `admin` | لا | `RoleChecker(["admin"])` | 401/403/502 | `main.py:2277,2317,2353,2367` | لا تسجل Audit Log دائم |
| `GET` | `/api/enrichment/status` | حالة الإثراء المرجعي | نعم | `admin`, `user` | لا (بيانات عامة) | `get_current_user` | 401/403 | `main.py:2196` (`get_enrichment_status`) | تكشف إعدادات NVD tier للمستخدم العادي (تشغيلية بسيطة) |
| `POST` | `/api/scans/start` (+ `/api/scan/start`) | بدء فحص تسلسلي | نعم | `admin`, `user` | يضبط `owner_id=current_user.id` | `get_current_user` | 400/401/403 | `main.py:451` (`start_scan`) | تصادم `targets.domain_name` عند فحص نفس النطاق من مستخدمين مختلفين |
| `GET` | `/api/scans` | قائمة فحوصات المستخدم | نعم | `admin`, `user` | نعم (`filter_by_ownership` + `_owned_disk_scans`) | `get_current_user` | 401/403 | `main.py:802` (`get_all_scans`) | تجميع SQL مسبق غير مفلتر بملكية المستخدم (أداء فقط) |
| `POST` | `/api/scans/{scan_id}/stop`, `/resume` (+ aliases) | إيقاف / استئناف فحص | نعم | `admin`, `user` | نعم (`authorize_scan_access`) | `get_current_user` | 400/401/403/404 | `main.py:529,572` | يعيد 403 لغير المالك (كشف وجود المعرف)؛ `get_session_dir` بلا تنقية |
| `DELETE` | `/api/scans/{scan_id}` | حذف جلسة فحص | نعم | `admin`, `user` | نعم (`authorize_scan_access`) | `get_current_user` | 401/403/404 | `main.py:664` (`delete_scan_endpoint`) | لا يحذف مجلد القرص `./scans/<scan_id>` |
| `POST` | `/api/scans/{scan_id}/stages/stage1..3`, `/tools/{tool_name}` | تشغيل مرحلة/أداة داخل جلسة | نعم | `admin`, `user` | نعم (`authorize_scan_access`) | `get_current_user` | 400/401/403/404 | `main.py:686,714,736,770` | يعيد 403 لغير المالك |
| `GET` | `/api/scans/{scan_id}/status`, `/results`, `/vulnerabilities`, `/discovery`, `/endpoints`, `/export/json` (+ aliases) | قراءة وتصدير نتائج الفحص | نعم | `admin`, `user` | نعم (`authorize_scan_access` / `_check_scan_read_access`) | `get_current_user` | 401/403/404 | `main.py:939,1014,1564,1704,1766,2011` | يعيد 403 لغير المالك؛ `get_session_dir` بلا تنقية |
| `POST` | `/api/scans/{scan_id}/enrich` | إثراء CVEs الخاصة بجلسة | نعم | `admin`, `user` | نعم (`verify_strict_scan_ownership`) | `get_current_user` | 401/403/404 | `main.py:2404` (`enrich_scan_cves_endpoint`) | يعيد 403 لغير المالك |
| `POST` | `/api/vulnerabilities/normalize`, `/api/nuclei/scan` | تطبيع ثغرات / فحص Nuclei قديم | نعم | `admin`, `user` | نعم في `/api/nuclei/scan` | `get_current_user` | 400/401/403/503 | `main.py:1912,1952` | لا توجد `extra="forbid"` |
| `POST` | `/api/tools/subfinder`, `naabu`, `httpx`, `kiterunner`, `wapiti`, `origin-ip`, `nuclei` | تشغيل أداة مستقلة | نعم | `admin`, `user` | يضبط `owner_id=current_user.id` | `get_current_user` | 400/401/403/503 | `routers/standalone/*_router.py` | أهداف الفحص مكشوفة في وسائط Celery بـ Flower |
| `GET` | `/api/tools/{scan_id}/status`, `/results` | متابعة ونتائج أداة مستقلة | نعم | `admin`, `user` | نعم (`authorize_scan_access`) | `get_current_user` | 401/403/404 | `routers/standalone/hub_router.py:80,105` | يعيد 403 لغير المالك؛ `get_session_dir` بلا تنقية |
| `POST` | `/api/tools/save-to-db` | حفظ نتائج أداة مستقلة في DB | نعم | `admin`, `user` | يضبط `owner_id=current_user.id` | `get_current_user` | 401/403/500 | `routers/standalone/hub_router.py:148` | يقبل `results` عشوائية من العميل وتصادم `targets.domain_name` |
| `GET/POST` | `/api/tools/nuclei/versions,filters,tags,templates,templates/query,templates/{id},stats,templates/matching-ids,validate,preview,evaluate` | تصفح وتقييم كتالوج Nuclei | نعم | `admin`, `user` | نعم عند تمرير `selection_id` (`get_owned_selection`) | `get_current_user` | 400/401/403/404/409 | `routers/standalone_nuclei.py:202-580` | `extra="forbid"` مطبق (إيجابي) |
| `POST` | `/api/tools/nuclei/selections/manage`, `/scans`, `/scans/{scan_id}/stop` | إدارة اختيارات وتشغيل/إيقاف Nuclei | نعم | `admin`, `user` | نعم (`verify_ownership`) | `RoleChecker(["admin", "user"])` | 400/401/403/404/409 | `routers/standalone_nuclei.py:430,586,652` | fallback لـ `status.json` عند `db_sess.owner_id is None` (`standalone_nuclei_service.py:991-993`) |
| `GET` | `/api/tools/nuclei/selections/{id}`, `/scans`, `/scans/{id}/status`, `/scans/{id}/results` | قراءة اختيارات ونتائج Nuclei | نعم | `admin`, `user` | نعم (`verify_ownership` / `owner_id == current_user.id`) | `get_current_user` | 401/403/404 | `routers/standalone_nuclei.py:472,614,626,639` | يعيد 403 لغير المالك |
| `POST` | `/api/v2/isae/scans/{scan_id}/analyses`, `.../cancel` | بدء/إلغاء تحليل ISAE | نعم | `admin`, `user` | نعم (`AccessContext`) | `RoleChecker(["admin", "user"])` | 401/403/404/409/422/503 | `routers/ai_analysis.py:143,208` | يعيد 403 لغير المالك |
| `GET` | `/api/v2/isae/scans/{scan_id}/analyses`, `.../{analysis_id}`, `.../result` | قراءة حالة ونتائج ISAE | نعم | `admin`, `user` | نعم (`AccessContext`) | `get_current_user` | 401/403/404/409 | `routers/ai_analysis.py:173,192,222` | يعيد 403 لغير المالك |
| `POST` | `/api/v2/isae/scans/{scan_id}/reports` | توليد تقرير ISAE | نعم | `admin`, `user` | نعم (`AccessContext`) | `RoleChecker(["admin", "user"])` | 401/403/404/409/422/503 | `routers/ai_reports.py:127` | يعيد 403 لغير المالك |
| `GET` | `/api/v2/isae/scans/{scan_id}/reports`, `.../{report_id}`, `.../download` | قراءة وتنزيل تقارير ISAE | نعم | `admin`, `user` | نعم (`AccessContext`) + رفض `?token=` (`400`) | `get_current_user` | 400/401/403/404/409 | `routers/ai_reports.py:162,181,195` | يعيد 403 لغير المالك (وليس 404) |

### تقييم اتساق رموز HTTP (401 / 403 / 404 / 409)
- **`401 Unauthorized`**: متسق بشكل عام عند غياب التوكن أو انتهائه أو بطلانه (`core/dependencies.py:35-75`).
- **`403 Forbidden`**: مستخدم لرفض الدور (`RoleChecker`)، ولتعطيل الحساب (`get_current_user`), **وأيضاً لمحاولات الوصول لموارد مستخدم آخر** (`verify_ownership`, `CrossTenantViolationError`).
- **`404 Not Found`**: مستخدم **فقط عند عدم وجود المورد فعلياً**؛ لا يُستخدم لإخفاء وجود الموارد الخاصة خارج ملكية المستخدم (مخالف للمطلب القياسي في البند 14).
- **`409 Conflict`**: مستخدم بشكل جيد ومنظم في ISAE (تعارض تحليل نشط `ActiveAnalysisConflictError`، عدم أهلية التقرير `ReportEligibilityError`) وفي Nuclei المستقل (خلط إصدارات المستودع، عدم جاهزية staging).

---

## 14. Security Testing Results (نتائج اختبارات المراجعة والقبول الأمني)

### أ) الاختبارات القائمة في المستودع
| ملف الاختبار | نتيجة التنفيذ الفعلي | ملاحظات |
|---|---|---|
| `tests/ai_analysis/test_phase13_frontend_security_and_scope.py` | **PASSED (8/8)** (`0.039s`) | تحقق من ربط مسارات ISAE، ووجود `RoleChecker` و`get_current_user`، وعدم وجود توكنات في URLs، وعزل iframe. |
| `tests/test_auth_rbac.py`, `tests/test_standalone_nuclei_api.py`, `tests/test_security_enrichment.py`, `tests/test_standalone_routers_modular.py`, `tests/ai_analysis/test_phase11_*`, `test_phase12_*` | **NOT EXECUTED** | تتطلب اتصالاً حياً بـ PostgreSQL على `localhost:5432` عند استيراد `database.py`، وهو محجوب في بيئة المراجعة (`Permission denied 0x0000271D/10013`). |

### ب) نتائج التحقق المعزول لسيناريوهات القبول الـ 14 (البند 15)
تم تنفيذ سيناريوهات المنطق الفعلي ضد دوال المشروع (`authorize_scan_access`, `get_current_user`, `_ADMIN_ONLY`, `register`, `login`, `refresh_token`, `update_user_role`, `update_user_status`, `EphemeralISAERuntimeStore.get_report_checked`) باستخدام قاعدة بيانات معزولة في الذاكرة (دون المساس ببيانات المشروع الفعلية):

| # | السيناريو الاختباري | حالة التنفيذ في الكود | نتيجة الاختبار الفعلي | التفاصيل / الدليل |
|---|---|---|---|---|
| 1 | مستخدم يقرأ فحصه الشخصي | `IMPLEMENTED` | **PASS (معزول)** | `authorize_scan_access` أعادت `owner_id=1`. |
| 2 | مستخدم يحاول الوصول لفحص مستخدم آخر | `IMPLEMENTED` | **PASS (معزول)** | رُفض بـ `HTTP 403` (`Cross-user scan access is strictly prohibited`). |
| 3 | مسؤول يحاول الوصول لفحص مستخدم آخر | `IMPLEMENTED` | **PASS (معزول)** | رُفض بـ `HTTP 403` (`Cross-user scan access is strictly prohibited`). |
| 4 | مستخدم يحاول تحميل تقرير لا يملكه | `IMPLEMENTED` | **PASS (معزول)** | أطلق `CrossTenantViolationError` (يُترجم لـ `HTTP 403` في `routers/ai_reports.py:108-112`). |
| 5 | مستخدم يحاول الوصول لوظيفة إدارية | `IMPLEMENTED` | **PASS (معزول)** | `_ADMIN_ONLY` رفض بـ `HTTP 403` (`Role 'user' is not authorized`). |
| 6 | مستخدم يحاول تعيين الدور الإداري لحسابه | `IMPLEMENTED` | **PASS (معزول)** | محجوب في `PATCH /api/admin/users/{id}/role` (`HTTP 403`) والتسجيل الذاتي يفرض `role='user'`. |
| 7 | مستخدم يرسل قيمة ملكية مختلفة أثناء إنشاء الفحص | `IMPLEMENTED` | **VERIFIED BY CODE (غير مُنفّذ عبر HTTP حي)** | `ScanRequest` و `Standalone*Req` لا تتضمن `owner_id`؛ والخادم يفرض `owner_id=current_user.id`. |
| 8 | طلب يحمل `scan_id` مملوك للمستخدم و `report_id` تابع لفحص مختلف | `IMPLEMENTED` | **PASS (معزول)** | أطلق `CrossTenantViolationError` (`HTTP 403`) لتطابق `entry.scan_id != access.scan_id`. |
| 9 | حساب معطّل يحاول استخدام جلسة قديمة | `PARTIALLY_IMPLEMENTED` | **PASS لطلبات API (معزول)** | `get_current_user` رفضت Access JWT بـ `403`، و`refresh_token` رفضت Refresh JWT بـ `401`. *(غير مُبطلة في Redis لعدم وجود جلسات خادم)*. |
| 10 | جلسة قديمة بعد تغيير دور الحساب | `PARTIALLY_IMPLEMENTED` | **FINDING / FAIL لشرط إبطال الجلسة** | التوكن القديم **لم يُبطل** وبقي يصادق المستخدم (مع فرض الدور الجديد من DB عند استدعاء مسار إداري -> `403`). |
| 11 | جلسة قديمة بعد تغيير كلمة المرور | `NOT_IMPLEMENTED` | **NOT EXECUTED (غير مطبق)** | لا توجد نقطة Backend لتغيير كلمة المرور ولا آلية إبطال جلسات. |
| 12 | تنفيذ مهمة منتظرة مرتبطة بحساب معطّل | `NOT_IMPLEMENTED` | **NOT EXECUTED (فجوة مؤكدة بالكود)** | `core/tasks.py` لا يتحقق من `User.is_active` قبل تنفيذ المهام المجدولة. |
| 13 | محاولة تعطيل آخر مسؤول نشط | `IMPLEMENTED` | **PASS (معزول)** | رُفض بـ `HTTP 400` (`routers/admin_users.py:109-124`). |
| 14 | الوصول غير المصرح به للمخرجات الخام أو ملفات التقارير | `PARTIALLY_IMPLEMENTED` | **PASS للعزل عبر API / FINDING على القرص و`scan_id`** | `/static` لا تعرض `./scans/`، والجلسات القديمة بلا مالك مرفوضة بـ `403`؛ لكن ملفات `./scans/` غير مشفرة و`get_session_dir` بلا تنقية لـ `scan_id`. |

---

## 15. Security Findings and Risks (النتائج والمخاطر الأمنية المكتشفة)

### مخاطر حرجة (`P0`)
1. **[P0-01] كشف لوحة Flower غير المصادق عليها مع تمرير أهداف الفحص نصياً (`docker-compose.yml:189-201`, `core/tasks.py:423-424,628-629`):**
   - `FLOWER_UNAUTHENTICATED_API=true` على المنفذ `5555` بدون مصادقة يكشف أهداف جميع المستخدمين وسجلات مهام Celery لأي متصل على الشبكة، وهو خرق مباشر لعزل بيانات المستخدمين.
2. **[P0-02] مفتاح توقيع JWT ثابت مضمّن في الكود وعدم تمريره في Docker (`core/security.py:21-24`, `docker-compose.yml:43-76`):**
   - عند تشغيل Docker Compose، لا يُمرّر `JWT_SECRET_KEY` لحاوية `web` فتسقط تلقائياً على المفتاح المكشوف في الكود المصدري (`yemenscan_sec_jwt_auth_key_prod_2026_...`)، ما يتيح لأي شخص يملك الكود تزوير JWT بصلاحية `admin` لأي مستخدم!
3. **[P0-03] مقارنة نصية صريحة احتياطية لكلمات المرور (`core/security.py:48-52`):**
   - في `verify_password`: أي استثناء في `pwd_context.verify` ينفذ `return plain_password == hashed_password`، ما يفتح باباً لتجاوز التجزئة وهجمات التوقيت عند وجود بيانات غير قياسية.
4. **[P0-04] غياب التشفير الفعلي للملفات والمخرجات الخام (`ADR-007`) مع ادعاء مضلل في الواجهة (`core/ai_analysis/integration/data_protection.py:5-17`, `AdminPages.tsx:457`):**
   - جميع مخرجات الفحص في `./scans/` مخزنة بنص صريح على القرص، ومخرجات ISAE في الذاكرة/tmpfs بوسم HMAC فقط دون تشفير.
5. **[P0-05] غياب تنقية `scan_id` ضد Path Traversal في `core/session.py:83-85`:**
   - `os.path.join(SCANS_DIR, scan_id)` بدون تحقق `^[A-Za-z0-9_.-]+$` وحصر المسار داخل `SCANS_DIR`.
6. **[P0-06] كشف Redis و PostgreSQL على منافذ المضيف دون تقوية (`docker-compose.yml:4-34`):**
   - Redis بدون كلمة مرور على `6379` (يسمح بحقن مهام Celery عشوائية وتنفيذ حاويات Docker عبر `/var/run/docker.sock`!) وPostgreSQL بكلمة مرور ثابتة مكشوفة في `docker-compose.yml`.

### مخاطر عالية (`P1`)
7. **[P1-01] غياب Server-Side Sessions (Redis) وتخزين JWT في `localStorage` دون Logout فعلي أو إبطال جلسات (`core/security.py`, `routers/auth.py`, `yemscanApi.ts:11-53`):**
   - التوكنات عرضة لـ XSS ولا يمكن إبطالها عند تسجيل الخروج أو تغيير الدور أو تغيير كلمة المرور.
8. **[P1-02] غياب Backend Rate Limiting على `/api/auth/login` و `/api/auth/register` (`routers/auth.py:106,154`, `LoginPage.tsx:62-68`):**
   - يسمح بهجمات تخمين كلمات المرور (Brute Force / Credential Stuffing) مباشرة ضد API.
9. **[P1-03] تصادم ملكية جدول `targets` عند تكرار النطاق بين مستخدمين (`models/scan.py:46`, `core/db_service.py:66-81`, `models/user.py:51-56`):**
   - `domain_name` فريد عالمياً + `cascade="all, delete-orphan"` على `User.targets` يربط جلسات مستخدمين مختلفين بسجل هدف مملوك لمستخدم واحد ويهدد بحذف بيانات غيره، مع إعادة إسناد تلقائي للـ `owner_id` الفارغ.
10. **[P1-04] عدم تنفيذ تغيير كلمة المرور وتعديل الملف الشخصي في Backend (`AccountSettingsPage.tsx:26-49`):**
    - الواجهة تعطي المستخدم رسالة نجاح كاذبة (`"Password updated. Server invalidates active sessions..."`) دون أي تغيير فعلي!
11. **[P1-05] غياب سجلات التدقيق الأمني الدائمة (`Audit Logs`) (`AdminPages.tsx:487-620`, `App.tsx:179-207`):**
    - لا يوجد أي أثر تدقيقي في الخادم لعمليات الدخول الفاشلة أو تغيير الأدوار أو تعطيل الحسابات أو محاولات الوصول المرفوضة.
12. **[P1-06] عدم إيقاف المهام الخلفية المنتظرة أو الجارية عند تعطيل الحساب (`routers/admin_users.py:95-128`, `core/tasks.py`):**
    - يستمر تنفيذ مهام فحص مملوكة لحساب معطّل بعد تعطيله.

### مخاطر متوسطة (`P2`)
13. **[P2-01] تسريب وجود المعرفات (403 vs 404 Oracle) في نقاط الفحص والتقارير (`core/scan_access.py:54-58`, `routers/ai_analysis.py:111-128`, `routers/ai_reports.py:108-121`).**
14. **[P2-02] نقاط API غير مصادق عليها تكشف معلومات تشغيلية أو تجري DNS Lookups (`/api/target/validate`, `/api/tools/status`, `/api/nuclei/info`, `/api/templates/status`).**
15. **[P2-03] تباين مصدر الحقيقة للملكية في `core/standalone_nuclei_service.py:991-993` (عودة لـ `status.json` عند `db_sess.owner_id is None`).**
16. **[P2-04] عدم حذف مجلد القرص عند `DELETE /api/scans/{scan_id}` (`main.py:664-683`) فيعود الفحص للظهور من القرص.**
17. **[P2-05] `AdminSettingsPage` وبيانات المراقبة في `AdminOverviewPage` غير مربوطة بـ Backend (`UI_ONLY` / بيانات ثابتة).**
18. **[P2-06] غياب `CHECK` constraint لعمود `users.role` وغياب Alembic لإدارة الترحيلات.**

---

## 16. Target Design Gap Analysis (تحليل الفجوات مقارنة بالتصميم المستهدف)

| المتطلب | الوضع المستهدف | الوضع الفعلي | حالة التنفيذ | الدليل | الفجوة | الأولوية |
|---|---|---|---|---|---|---|
| **1. نموذج الأدوار (2 Roles)** | دورين ثابتين فقط: `User` و `System Administrator` | `UserRole` يحتوي `admin` و `user` فقط في Backend وFrontend | `IMPLEMENTED` | `models/user.py:23-31`, `frontend/src/types/yemscan.ts:1` | غياب `CHECK` constraint على DB؛ توحيد اسم العرض فقط | P2 |
| **2. التسجيل الذاتي بدور `user`** | إنشاء حساب بدور `user` ومنع رفع الصلاحية | `POST /api/auth/register` يفرض `role='user'` | `IMPLEMENTED` | `routers/auth.py:106-151` | يكشف تفريق تكرار username vs email ويفتقد Rate Limiting | P2 |
| **3. تجزئة Argon2id آمنة** | Argon2id فقط دون fallback نصي | Argon2id موجود مع fallback نصي خطير `plain == hashed` | `INSECURE_IMPLEMENTATION` | `core/security.py:31-53` | إزالة الـ fallback النصي فوراً | P0 |
| **4. مفتاح توقيع/سر آمن** | سر بيئي إلزامي بلا قيمة افتراضية في الكود | مفتاح JWT افتراضي مضمّن في الكود ولا يُمرّر في Docker | `INSECURE_IMPLEMENTATION` | `core/security.py:21-24`, `docker-compose.yml:43-76` | إلزام وجود السر بيئياً (Fail-Fast) وتمريره في Docker | P0 |
| **5. Server-Side Sessions مع Redis** | جلسات خادم في Redis مع TTL وإبطال فوري | Stateless JWT في `localStorage` بدون Redis Sessions | `NOT_IMPLEMENTED` | `core/security.py:80-119`, `yemscanApi.ts:11-53` | إعادة بناء طبقة الجلسات على Redis | P1 |
| **6. Cookies آمنة (`HttpOnly/Secure/SameSite`)** | معرف الجلسة في Cookie آمن | التوكنات في `localStorage` | `NOT_IMPLEMENTED` | `frontend/src/services/yemscanApi.ts:35-53` | نقل المصادقة إلى HttpOnly Cookies | P1 |
| **7. الحماية من CSRF و Session Fixation** | حماية CSRF + تدوير معرف الجلسة عند الدخول | غير مطبقة | `NOT_IMPLEMENTED` | `main.py:139-146`, `routers/auth.py:154-212` | إضافة حماية CSRF وتدوير Session ID عند تطبيق Cookies | P1 |
| **8. تسجيل الخروج على الخادم (`Logout`)** | `POST /api/auth/logout` يبطل الجلسة فورياً | مسح `localStorage` في المتصفح فقط | `UI_ONLY` | `App.tsx:701-705`, `yemscanApi.ts:86-91` | إضافة نقطة Logout وإبطال الجلسة في الخادم | P1 |
| **9. Rate Limiting للدخول والتسجيل** | تقييد محاولات الدخول على الخادم (Redis) | قفل محلي في React فقط (5 محاولات/30ث) | `UI_ONLY` | `LoginPage.tsx:62-68`, `routers/auth.py:154` | تطبيق Rate Limiting فعلي على الخادم | P1 |
| **10. منع كشف الحساب (Anti-Enumeration)** | استجابات موحدة زمنياً ونصياً | موحدة للدخول الخاطئ، لكنها تختلف للحساب المعطل (403) وفي التسجيل | `PARTIALLY_IMPLEMENTED` | `routers/auth.py:125-134,173-194` | توحيد رسائل الخطأ عند الحساب المعطل والتسجيل | P2 |
| **11. تعديل البيانات الشخصية (`full_name`)** | نقطة Backend تحفظ `full_name` في DB | يحفظ محلياً في React state و`localStorage` فقط | `UI_ONLY` | `AccountSettingsPage.tsx:26-36`, `models/user.py` | إضافة عمود `full_name`/`updated_at` و endpoint تحديث الملف | P1 |
| **12. تغيير كلمة المرور وإبطال الجلسات** | نقطة Backend تتحقق من القديمة وتحدّث التجزئة وتبطل كل الجلسات | وهمي في الواجهة فقط بلا أي طلب API | `UI_ONLY` | `AccountSettingsPage.tsx:38-49` | بناء endpoint تغيير كلمة المرور + إبطال شامل للجلسات | P1 |
| **13. قائمة المستخدمين وتغيير الدور والتفعيل/التعطيل** | إدارة كاملة من الخادم بصلاحية `admin` مع حماية النفس وآخر admin | مطبقة في `routers/admin_users.py` ومربوطة بـ `AdminUsersPage` | `IMPLEMENTED` | `routers/admin_users.py:43-128`, `App.tsx:838-867` | إضافة pagination/بحث خادم + اختبارات آلية في `tests/` | P2 |
| **14. منع تعطيل/خفض آخر مسؤول نشط** | منع تعطيل أو خفض آخر `admin` نشط أو تعديل النفس | مطبق في الخادم والواجهة (مُختبر معزولاً) | `IMPLEMENTED` | `routers/admin_users.py:67-86,109-124` | إضافة قفل معاملاتي (Row Lock) لمنع سباق متزامن | P2 |
| **15. إبطال الجلسات عند تعطيل الحساب** | إبطال فوري لجميع الجلسات ومنع الطلبات الجديدة | الطلبات الجديدة مرفوضة بـ 403/401 من DB، لكن لا إبطال لجلسات Redis | `PARTIALLY_IMPLEMENTED` | `core/dependencies.py:77-81`, `routers/auth.py:249` | ربط التعطيل بإبطال جميع الجلسات في Redis | P1 |
| **16. إبطال الجلسات عند تغيير الدور** | إبطال فوري لجميع جلسات المستخدم | التوكن القديم يستمر في المصادقة (مع تطبيق الدور الجديد من DB) | `PARTIALLY_IMPLEMENTED` | `routers/admin_users.py:56-92` | إبطال الجلسات النشطة عند تغيير الدور | P1 |
| **17. إيقاف المهام المنتظرة/الجارية عند تعطيل الحساب** | منع بدء المهام المنتظرة وإلغاء الجارية بأمان مع حفظ النتائج الجزئية | غير مطبق؛ المهام تستمر في التنفيذ | `NOT_IMPLEMENTED` | `routers/admin_users.py:95-128`, `core/tasks.py:44,118` | فحص `is_active` في Worker + طلب إلغاء آمن للفحوصات الجارية عند التعطيل | P1 |
| **18. بقاء الفحص عند Logout أو انتهاء الجلسة** | استمرار الفحص دون إلغاء | متحقق فعلياً | `IMPLEMENTED` | `core/tasks.py`, `App.tsx:701-705` | لا توجد فجوة | — |
| **19. إدارة الجلسات النشطة / حذف الحساب / استعادة كلمة المرور / MFA** | اختيارية/تكميلية حسب النضج | غير مطبقة بالكامل | `NOT_IMPLEMENTED` | `routers/auth.py`, `AccountSettingsPage.tsx` | تخطيطها وفق أولوية التشغيل | P3 |
| **20. تهيئة أول حساب مسؤول آمن** | آلية تهيئة أولية آمنة بلا كلمة مرور ثابتة | سكريبت CLI `create_user.py` يضع `Admin@123456` افتراضياً | `PARTIALLY_IMPLEMENTED` | `create_user.py:125-131` | إلزام إدخال كلمة مرور قوية عبر متغير بيئي أو تفاعل CLI | P2 |
| **21. عزل ملكية الفحوصات عن المستخدمين الآخرين والـ Admin** | لا وصول لبيانات الآخرين بما في ذلك `admin` | مطبق بصرامة في `dependencies.py` و `scan_access.py` و ISAE | `IMPLEMENTED` | `core/dependencies.py:109-201`, `core/scan_access.py:47-58` | معالجة `targets` المشترك و`scan_id` Path Traversal وFlower | P0 |
| **22. عزل الجلسات القديمة غير المملوكة (`owner_id IS NULL`)** | منع قراءتها أو إسنادها تلقائياً | مرفوضة بـ `403`، لكن `db_service.py:80,102` و `standalone_nuclei_service.py:992` فيها ثغرات fallback | `PARTIALLY_IMPLEMENTED` | `core/db_service.py:80-81,102-103`, `core/standalone_nuclei_service.py:991-993` | إزالة الإسناد التلقائي وتوحيد مرجعية PostgreSQL | P1 |
| **23. عدم خلط ملكية `targets` بين المستخدمين** | فحوصات كل مستخدم معزولة كلياً عن الآخرين | `targets.domain_name UNIQUE` يخلط `Targets` بين المستخدمين مع `CASCADE` | `INSECURE_IMPLEMENTATION` | `models/scan.py:46,57-62`, `models/user.py:51-56`, `core/db_service.py:66-81` | جعل التفرد `(owner_id, domain_name)` أو الانتقال لـ `scan_jobs.user_id` | P1 |
| **24. حماية `scan_id` من Path Traversal** | تنقية وحصر المسارات داخل `SCANS_DIR` | `os.path.join(SCANS_DIR, scan_id)` بلا تحقق | `INSECURE_IMPLEMENTATION` | `core/session.py:83-85` | إضافة regex وحصر `Path.resolve().relative_to(SCANS_DIR)` | P0 |
| **25. اتساق رموز HTTP (`404` لغير المالك)** | 401/403 للوظائف، 404 لمورد خاص خارج الملكية، 409 للتعارض | يعيد `403` لغير المالك (يكشف وجود المورد) | `PARTIALLY_IMPLEMENTED` | `core/scan_access.py:54-58`, `routers/ai_analysis.py:111-128` | إرجاع `404` موحد للموارد الخاصة خارج الملكية | P2 |
| **26. حماية مسارات API العامة غير الضرورية** | تقليص السطح المكشوف بدون مصادقة | `/api/target/validate`, `/api/tools/status`, `/api/nuclei/info`, `/api/templates/status` عامة | `PARTIALLY_IMPLEMENTED` | `main.py:363,1890,1981`, `hub_router.py:74` | اشتراط المصادقة على `/api/target/validate` ونقاط التفاصيل التشغيلية | P2 |
| **27. تأمين Flower وRedis وPostgreSQL** | عزل شبكي ومصادقة ومنع تسريب أهداف الفحص | Flower مفتوح بلا مصادقة (`5555`) + أهداف نصية في Celery args + Redis بلا كلمة مرور | `INSECURE_IMPLEMENTATION` | `docker-compose.yml:4-34,189-207`, `core/tasks.py:423,628` | إغلاق/تأمين Flower وRedis وإزالة الأهداف النصية من وسائط Celery | P0 |
| **28. التشفير المركزي للملفات والتقارير (`AES-256-GCM`)** | تشفير حقيقي بـ AES-256-GCM مع KEK/DEK | غير مطبق (`ADR-007` Fail-Closed)، وملفات `./scans/` نص صريح | `NOT_IMPLEMENTED` | `core/ai_analysis/integration/data_protection.py:1-249`, `AdminPages.tsx:457` | تنفيذ وحدة التشفير المركزية وتصحيح النص المضلل في الواجهة | P0 |
| **29. حماية Static Routes ومنع تنزيل ملفات خاصة** | عدم كشف `./scans/` أو `./storage/` عبر StaticFiles | متحقق (`/static` و `/assets` فقط) | `IMPLEMENTED` | `main.py:158-163` | لا توجد فجوة | — |
| **30. سجلات التدقيق الأمني الدائمة (`Audit Logging`)** | تسجيل كافة الأحداث الأمنية والإدارية في DB مع حماية من التعديل وتنقية الأسرار | غير مطبق في Backend؛ `AdminLogsPage` ذاكرة متصفح فقط | `NOT_IMPLEMENTED` | `AdminPages.tsx:487-620`, `App.tsx:179-207` | إنشاء جدول `audit_logs` (Append-Only) وخدمة تسجيل و API إداري | P1 |
| **31. واجهة `System Overview` ومراقبة حقيقية** | قراءات حية لـ API/DB/Redis/Celery/Docker/Repo | جزئية مع بيانات ثابتة (Mocked) لعدة خدمات | `PARTIALLY_IMPLEMENTED` | `AdminPages.tsx:117-187` | إنشاء `GET /api/admin/system/overview` محمي لـ `admin` | P2 |
| **32. واجهة `System Settings` مرتبطة بالـ Backend** | قراءة/تحديث الإعدادات المسموحة في `system_settings` | واجهة صورية غير مربوطة بأي API | `UI_ONLY` | `AdminPages.tsx:396-482`, `live_runtime.py:338` | ربطها بنقاط `GET/PATCH /api/admin/settings` لـ `admin` فقط | P2 |
| **33. إدارة مستودع القوالب (`Template Repository`)** | عرض الإصدارات والتحديث والتحقق والترقية/التراجع | قراءة + تشغيل تحديث `POST /api/templates/update` فقط | `PARTIALLY_IMPLEMENTED` | `main.py:1988`, `AdminPages.tsx:625-845` | إضافة نقاط الترقية/التراجع الإدارية وتسجيلها في Audit Log | P2 |
| **34. إدارة مخطط DB عبر Alembic ومواءمة المخطط المستهدف** | Alembic migrations + `users.status`/`full_name`/`updated_at` + `scan_jobs.user_id NOT NULL` | SQL يدوي في `init_db.py`؛ لا يوجد Alembic؛ `target_schema.py` معزول | `NOT_IMPLEMENTED` | `init_db.py`, `models/user.py`, `models/target_schema.py` | اعتماد Alembic ومواءمة حقول `users` وملكية الفحوصات | P2 |

---

## 17. Recommendations and Implementation Priorities (التوصيات وخارطة أولويات التنفيذ)

### الأولوية الحرجة (`P0` — يجب معالجتها قبل أي تشغيل فعلي أو اختبار قبول)
1. **تأمين البنية التحتية للـ Workers والرسائل:** تعطيل `FLOWER_UNAUTHENTICATED_API`، تقييد Flower بمصادقة وشبكة داخلية فقط (أو إزالة تعرضه على `0.0.0.0:5555`)، إزالة الأهداف النصية (`domain`/`target`) من وسائط Celery وتمرير `scan_id` فقط، فرض كلمة مرور لـ Redis (`requirepass`)، وإزالة كلمات المرور الثابتة من `docker-compose.yml`.
2. **إزالة الثغرات الحرجة في `core/security.py`:** حذف المقارنة النصية الاحتياطية `plain_password == hashed_password`، وإلغاء المفتاح الافتراضي المضمّن لـ `JWT_SECRET_KEY` مع فشل الإقلاع (`Fail-Fast`) عند غيابه وتمريره صراحة في `docker-compose.yml`.
3. **إغلاق ثغرة Path Traversal في `core/session.py:get_session_dir`:** فرض التحقق الصارم من صيغة `scan_id` وحصر المسار داخل `SCANS_DIR`.
4. **تنفيذ وحدة التشفير المركزية (`ADR-007` — AES-256-GCM + KEK/DEK)** لملفات `./scans/` ومخرجات وتقارير ISAE، أو إزالة الادعاء المضلل بتفعيل `AES-256-GCM` من الواجهة حتى اكتمال التنفيذ.

### الأولوية الأساسية (`P1` — مطلوبة لاعتماد منظومة الهوية والصلاحيات)
5. **الانتقال إلى Server-Side Session Management عبر Redis (وفق الفصل الرابع):**
   - حفظ الجلسات في Redis مع `session_id` عشوائي (256-bit) داخل `HttpOnly`, `Secure`, `SameSite=Lax/Strict` Cookie.
   - تطبيق `POST /api/auth/logout`، وتدوير معرف الجلسة ضد Session Fixation، وحماية CSRF.
   - ربط تغيير كلمة المرور وتغيير الدور وتعطيل الحساب بإبطال فوري لجميع جلسات المستخدم في Redis.
6. **استكمال إدارة الحساب الشخصي في Backend:** إضافة `full_name` و `updated_at` لجدول `users`، وتنفيذ نقاط `PATCH /api/auth/me` (أو `/api/account/profile`) و `POST /api/auth/change-password` وربط `AccountSettingsPage.tsx` بهما.
7. **إصلاح دورة حياة الحساب والمهام الخلفية:** التحقق من `User.is_active` داخل Celery Workers قبل بدء أي مهمة فحص منتظرة، وإرسال إشارة إلغاء آمنة للفحوصات الجارية عند تعطيل الحساب مع حفظ النتائج الجزئية.
8. **تطبيق Rate Limiting على الخادم (Redis-backed):** لنقاط `/api/auth/login` و `/api/auth/register`.
9. **بناء منظومة Audit Logging دائمة (Append-Only):** جدول `audit_logs` في PostgreSQL + تسجيل كل الأحداث الأمنية والإدارية (دخول ناجح/فاشل، خروج، تسجيل، تغيير دور/حالة، تغيير كلمة مرور، 403، تحديث قوالب/إعدادات) دون أسرار أو أهداف المستخدمين، وربطه بـ `AdminLogsPage`.
10. **إصلاح تصادم ملكية `targets`:** إزالة التفرد العالمي `targets.domain_name UNIQUE` واستبداله بتفرد مركّب `(owner_id, domain_name)` (أو الانتقال لـ `scan_jobs.user_id NOT NULL`)، وإزالة الإسناد التلقائي لـ `owner_id` الفارغ في `core/db_service.py:80,102`.

### الأولوية المهمة (`P2` — تقوية أمنية وتشغيلية)
11. توحيد رمز الرفض للموارد الخاصة خارج الملكية ليكون `404 Not Found` بدلاً من `403` لمنع كشف وجود المعرفات.
12. اشتراط المصادقة على `/api/target/validate` و `/api/tools/status` و `/api/nuclei/info` و `/api/templates/status`، وحذف مجلد القرص عند `DELETE /api/scans/{scan_id}`.
13. ربط `AdminOverviewPage` و `AdminSettingsPage` بـ APIs حقيقية لـ `admin` فقط، وتوحيد مصدر الملكية في `core/standalone_nuclei_service.py:991-993` مع `core/scan_access.py`.
14. إضافة `CHECK (role IN ('admin', 'user'))` واعتماد **Alembic** للترحيلات، وإضافة اختبارات آلية لـ `routers/admin_users.py` وتشغيل كامل حزمة الاختبارات ضد PostgreSQL/Redis معزولين في CI.

### الأولوية المستقبلية (`P3`)
15. إدارة الجلسات النشطة للأجهزة المتعددة، استعادة كلمة المرور الآمنة، حذف الحساب بضوابط، والمصادقة متعددة العوامل (MFA)، وتقييم إضافة PostgreSQL RLS كطبقة دفاع ثانية.

---

## 18. الخلاصة التنفيذية الصريحة (إجابات القرار النهائي)

- **ما الذي يعمل حاليًا؟**
  - التسجيل الذاتي (`user`)، تسجيل الدخول (Argon2id + JWT)، تجديد التوكن، واسترجاع بيانات المستخدم الحالي.
  - حصر الأدوار في `admin` و `user` فقط وفرض `RoleChecker(["admin"])` على تحديث القوالب ومزامنة الإثراء وإدارة المستخدمين.
  - إدارة المستخدمين الأساسية (`GET /api/admin/users`, `PATCH .../role`, `PATCH .../status`) مربوطة فعلياً بالـ Backend مع حماية النفس وآخر مسؤول نشط.
  - عزل قوي لملكية الفحوصات والتقارير والتحليلات على مستوى نقاط API (بما في ذلك منع `admin` من الوصول لفحوصات الآخرين ومنع الوصول للجلسات القديمة بلا مالك).
  - فصل واضح بين `Dashboard` فحوصات الـ `admin` الشخصية وقسم `Administration`.

- **ما الذي يعمل جزئيًا؟**
  - تعطيل الحساب وتغيير الدور (يُفرض التحقق الفوري على API عبر DB، لكن دون إبطال جلسات خادم ودون إيقاف المهام الخلفية المنتظرة/الجارية).
  - واجهة `System Overview` (تعتمد على `/api/health` و `/api/tools/status` وتكمّل الباقي بقيم ثابتة) وواجهة `Template Repository` (قراءة وتحديث فقط دون ترقية/تراجع).
  - منع كشف الحساب (جيد في الدخول الخاطئ، لكنه يكشف الحساب المعطل بـ `403` ويميز تكرار username عن email في التسجيل).
  - حماية الملفات والتقارير (غير مكشوفة كـ StaticFiles ووسوم سلامة SHA-256/HMAC موجودة، لكن بدون تشفير فعلي).

- **ما الذي لم يتم تنفيذه؟**
  - Server-Side Session Management باستخدام Redis، و `HttpOnly/Secure/SameSite Cookies`، وحماية CSRF و Session Fixation.
  - تسجيل الخروج على الخادم (`POST /api/auth/logout`) وإبطال الجلسات عند تغيير كلمة المرور/الدور/التعطيل.
  - تعديل البيانات الشخصية وتغيير كلمة المرور في Backend (`AccountSettingsPage` وهمي بالكامل).
  - Rate Limiting على الخادم، سجلات التدقيق الدائمة (`audit_logs` و `AdminLogsPage` وهمي)، ربط `AdminSettingsPage` بالـ Backend، التشفير المركزي `AES-256-GCM` (`ADR-007`)، ترحيلات Alembic، حذف الحساب، استعادة كلمة المرور، إدارة الجلسات النشطة، MFA، و PostgreSQL RLS.

- **ما المشكلات الأمنية الموجودة؟**
  - **حرجة (P0):** كشف Flower بلا مصادقة مع أهداف الفحص النصية؛ مفتاح JWT افتراضي في الكود غير ممرّر في Docker؛ مقارنة كلمة مرور نصية احتياطية؛ غياب تشفير ملفات `./scans/` مع ادعاء مضلل بالـ AES-256-GCM؛ غياب تنقية `scan_id` ضد Path Traversal؛ كشف Redis بلا كلمة مرور وPostgreSQL بكلمة مرور ثابتة.
  - **عالية/متوسطة (P1/P2):** JWT في `localStorage` بلا إبطال؛ غياب Rate Limiting بالخادم؛ تصادم ملكية `targets.domain_name UNIQUE`؛ عدم إيقاف مهام الحساب المعطل؛ غياب Audit Logging؛ كشف وجود المعرفات (403 بدل 404)؛ نقاط تشغيلية وDNS بدون مصادقة.

- **هل يوجد عزل كامل على مستوى التطبيق بين بيانات المستخدمين؟**
  - **عزل نقاط API قوي جداً لبيانات الفحوصات والنتائج والتقارير** (لا يستطيع مستخدم ولا `admin` قراءة فحوصات أو تقارير غيره عبر REST API).
  - **لكن العزل ليس كاملاً بعد (Not 100% Airtight)** بسبب: (1) كشف أهداف جميع المستخدمين عبر Flower غير المصادق عليه؛ (2) تصادم ملكية سجل `targets` عند فحص نفس النطاق من مستخدمين مختلفين مع `CASCADE`؛ (3) غياب تنقية `scan_id` في `get_session_dir`؛ (4) تسريب وجود المعرفات عبر `403 vs 404`.

- **ما الاختلافات بين التصميم المستهدف والتطبيق الحالي؟**
  - المصادقة حالياً **JWT في `localStorage`** بدلاً من **Server-Side Sessions في Redis مع HttpOnly Cookies + CSRF**.
  - المخطط الحي يستخدم `users.is_active` و `hashed_password` و `scan_sessions.owner_id (nullable)` و `targets (domain_name UNIQUE)` بدلاً من المخطط المستهدف (`users.status`, `full_name`, `updated_at`, `scan_jobs.user_id NOT NULL`).
  - غياب Audit Logging الدائم، والتشفير الفعلي (`AES-256-GCM`), وتكامل إيقاف مهام الحساب المعطل، وربط صفحات الإدارة المتبقية (`AdminSettingsPage`, `AdminLogsPage`, ومراقبة `AdminOverviewPage`).

- **ما المهام التي يجب تنفيذها للوصول إلى القبول النهائي؟**
  1. إغلاق ثغرات `P0` الستة (Flower/Redis/Docker، `JWT_SECRET_KEY`، fallback `verify_password`، تنقية `scan_id`، وحسم `ADR-007` وتصحيح نص التشفير في الواجهة).
  2. تنفيذ **Redis Server-Side Sessions + HttpOnly Cookies + CSRF + Logout + Rate Limiting** وإبطال الجلسات عند التعطيل/تغيير الدور/تغيير كلمة المرور.
  3. ربط `AccountSettingsPage` (تعديل الاسم + تغيير كلمة المرور) بـ Backend حقيقي وإضافة حقول `full_name` و `updated_at` و `status`/توافقها عبر Alembic.
  4. إصلاح تصادم `targets` وربط تعطيل الحساب بإيقاف/إلغاء مهام Celery المنتظرة والجارية.
  5. بناء `audit_logs` الدائم وربط `AdminLogsPage` و `AdminSettingsPage` و `AdminOverviewPage` بـ APIs حقيقية لـ `admin` فقط.
  6. توحيد `404` للموارد الخاصة خارج الملكية وتقييد النقاط العامة وتشغيل كامل اختبارات القبول الـ 14 ضد بيئة PostgreSQL + Redis + Celery معزولة لإثبات النجاح الفعلي.
