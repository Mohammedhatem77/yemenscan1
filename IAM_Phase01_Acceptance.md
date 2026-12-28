# تقرير قبول المرحلة الأولى — IAM Phase 01: Critical Security Hardening

**المشروع:** YemScan  
**الفرع المستقل (Git Branch):** `iam-phase01-hardening` (مبني على Commit `3e792ea` مع الحفاظ الكامل على جميع التعديلات المحلية السابقة، ودون أي نشر إلى المستودع البعيد `git push`)  
**المرجع الأساسي:** `IAM_Phase00_Baseline.md` و `YemScan_IAM_Current_State_Assessment_AR.md`  
**النطاق:** تنفيذ ضوابط التقوية الأمنية الحرجة (`IAM.1.1` حتى `IAM.1.8`) + استكمال فحص مخطط PostgreSQL الفعلي (`IAM.0.2`) والاختبارات المعزولة من Phase 00، دون المساس بمحركات الفحص أو ISAE أو التقارير، ودون تنفيذ التشفير المركزي (ADR-007) أو الانتقال إلى DB3 أو إعادة بناء المصادقة (Phase 02).

---

## 1. الملخص التنفيذي (Executive Summary)

تم تنفيذ جميع مهام **Phase 01 (`IAM.1.1` – `IAM.1.8`)** وإعادة تشغيل منظومة Docker الكاملة (`db`, `redis`, `web`, `worker`, `beat`, `flower`) بالإعدادات المقوّاة، مع التحقق الفعلي (الآلي والتشغيلي الحي) من كل إصلاح:

| المهمة | الوصف | الحالة | التحقق الآلي | التحقق التشغيلي الحي |
|---|---|---|---|---|
| **IAM.1.1** | تأمين Flower وإلغاء الوصول غير المصادق عليه | **COMPLETED** | PASS | PASS (`401` بدون مصادقة، `200` مع Basic Auth) |
| **IAM.1.2** | تأمين Redis وPostgreSQL، إزالة الأسرار الثابتة، واستبعاد `.env` من `.dockerignore` | **COMPLETED (مع متابعة تشغيلية لإعادة بناء الصورة القديمة)** | PASS | PASS (Redis `NOAUTH`/`PONG`، ربط `127.0.0.1` لجميع المنافذ) |
| **IAM.1.3** | إزالة مفتاح `JWT_SECRET_KEY` الافتراضي، تدوير المفتاح، وإبطال التوكنات القديمة | **COMPLETED** | PASS | PASS (`/api/health` = `200`، توكن المفتاح القديم مرفوض `401`) |
| **IAM.1.4** | إزالة المقارنة النصية الاحتياطية لكلمات المرور (Fail-Closed) + فحص الحسابات الحية | **COMPLETED** | PASS | PASS (13/13 حساب حي يستخدم `argon2` — صفر حسابات نصية) |
| **IAM.1.5** | حماية مسارات ملفات الفحوصات من Path Traversal (`validate_scan_id` + حصر `SCANS_DIR`) | **COMPLETED** | PASS | PASS (`400`/`404` على محاولات الاختراق الحية) |
| **IAM.1.6** | إزالة كلمة المرور الافتراضية لتهيئة المسؤول (`create_user.py`) | **COMPLETED** | PASS | PASS (`python create_user.py --help` واختبارات الفشل المغلق) |
| **IAM.1.7** | تصحيح ادعاءات تفعيل التشفير (`AES-256-GCM`) في واجهات React | **COMPLETED** | PASS | PASS (`npm run build`: `tsc && vite build` نجح بالكامل) |
| **IAM.1.8** | تنقية السجلات التشغيلية من الأسرار والروابط الحساسة وأهداف الفحص الخام | **COMPLETED** | PASS | PASS (تمت ملاحظة تنقية `DATABASE_URL` فعليًا في خطأ الاتصال + فحص `docker logs`) |

> [!IMPORTANT]
> لم تُطبع أو تُسجَّل أي قيم حقيقية لكلمات المرور أو مفاتيح JWT أو Redis أو Flower أو مفاتيح API في هذا التقرير أو في السجلات أو الاختبارات. كما لم تُجرَ أي تعديلات على صفوف قاعدة البيانات الحية `yemenscan_db`.

---

## 2. استكمال متبقيات Phase 00 (فحص Docker وقاعدة البيانات الحية)

بعد عودة محرك Docker للعمل وتشغيل حاويات `yemenscan_prod-*`، تم استكمال المهمة **`IAM.0.2`** بالقراءة فقط داخل الحاوية `yemenscan_prod-db-1`:

1. **قواعد البيانات الموجودة في PostgreSQL:**
   - `postgres`, `template0`, `template1`, `yemenscan_db`
   - قاعدة الاختبار المعزولة `yemenscan_test_db` **غير منشأة بعد** في خادم PostgreSQL الحي.
2. **الجداول الفعلية في المخطط `public` (14 جدولًا — مخطط v1 الحالي، وليس DB3):**
   - `ai_reports`, `assets`, `cisa_kev_entries`, `cwe_definitions`, `enrichment_sync_metadata`, `finding_cve_links`, `nuclei_templates`, `scan_sessions`, `system_settings`, `targets`, `template_repository_versions`, `users`, `vulnerability_catalog`, `vulnerability_findings`.
3. **سياسات العزل على مستوى الصف (Row-Level Security — `pg_policies`):**
   - النتيجة: **`0 rows`** (العزل يعتمد حاليًا على طبقة التطبيق فقط).
4. **بنية جدول `users` وبيانات الحسابات (قراءة إحصائية فقط دون كشف بيانات شخصية):**
   - الأعمدة (7 أعمدة): `id`, `username`, `email`, `hashed_password`, `role`, `is_active`, `created_at`.
   - لا يوجد قيد `CHECK` على `role` في قاعدة البيانات، ولا توجد حقول DB3 (`full_name`, `updated_at`, `status`, `encryption_metadata`).
   - توزيع الأدوار الفعلي: **`13` حسابًا إجماليًا** (`admin` = 4، `user` = 9؛ ولا توجد أي أدوار قديمة متبقية).
   - حالة تجزئة كلمات المرور: **`13/13` تبدأ بتجزئة `argon2` (`0` حسابات غير مجزّأة / نصية)** — مما يؤكد أن إزالة المقارنة النصية في `IAM.1.4` آمنة تمامًا ولا تؤثر على أي حساب قائم.
5. **توزيع الملكية وقيود الأهداف الحية:**
   - `scan_sessions`: `44` جلسة مملوكة (`owner_id IS NOT NULL`) مقابل **`217` جلسة قديمة غير مملوكة (`owner_id IS NULL`)** (ومحجوبة حاليًا بسياسة Deny-by-Default في `core/scan_access.py`).
   - `targets`: `6` أهداف مملوكة مقابل **`23` هدفًا غير مملوك**، مع تأكيد وجود القيد الفريد العالمي `ix_targets_domain_name UNIQUE (domain_name)` (مخطط لإصلاحه في مرحلة DB3 وليس Phase 01).

---

## 3. تفاصيل تنفيذ وقبول كل مهمة (IAM.1.1 — IAM.1.8)

### IAM.1.1 — تأمين Flower وإلغاء الوصول غير المصادق عليه
- **الملفات المعدّلة:** `docker-compose.yml`، `.env` (توليد `FLOWER_BASIC_AUTH` عشوائي)، `.env.example`.
- **ما تم تنفيذه:**
  - حصر المنفذ على الواجهة المحلية فقط: `127.0.0.1:5555:5555`.
  - تفعيل المصادقة الإلزامية وإغلاق API غير المصادق عليه عبر:
    - `FLOWER_UNAUTHENTICATED_API=false`
    - `FLOWER_BASIC_AUTH=${FLOWER_BASIC_AUTH:?FLOWER_BASIC_AUTH is required}`
  - ربط وسيط Celery بـ Redis المصادق عليه (`--broker=${CELERY_BROKER_URL:?...}`).
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_1_flower_secured_in_compose`): **PASS**.
  - الفحص الحي (`verify_phase01_live.py`):
    - `GET http://127.0.0.1:5555/` بدون مصادقة → **`401 Unauthorized`**.
    - `GET http://127.0.0.1:5555/api/workers` بدون مصادقة → **`401 Unauthorized`**.
    - `GET http://127.0.0.1:5555/api/workers` مع `FLOWER_BASIC_AUTH` → **`200 OK`**.

### IAM.1.2 — تأمين Redis وPostgreSQL وإزالة الأسرار الثابتة وحماية بناء Docker
- **الملفات المعدّلة/المنشأة:** `docker-compose.yml`، `.dockerignore`، `.env.example`، `.env`، `core/celery_app.py`.
- **ما تم تنفيذه:**
  - إزالة جميع كلمات المرور والأسرار الثابتة من `docker-compose.yml` واستبدالها بمتغيرات إلزامية Fail-Closed (`${POSTGRES_USER:?...}`, `${POSTGRES_PASSWORD:?...}`, `${POSTGRES_DB:?...}`, `${REDIS_PASSWORD:?...}`, `${DATABASE_URL:?...}`, `${REDIS_URL:?...}`, `${CELERY_BROKER_URL:?...}`, `${CELERY_RESULT_BACKEND:?...}`).
  - ربط جميع الخدمات المكشوفة على المضيف بـ `127.0.0.1` فقط:
    - `yemenscan_prod-db-1`: `127.0.0.1:5432->5432/tcp` (`healthy`)
    - `yemenscan_prod-redis-1`: `127.0.0.1:6379->6379/tcp` (`healthy`)
    - `yemenscan_prod-web-1`: `127.0.0.1:8000->8000/tcp`
    - `yemenscan_prod-flower-1`: `127.0.0.1:5555->5555/tcp`
  - تفعيل المصادقة على Redis (`--requirepass`) وتحديث فحص الصحة لاستخدام `REDISCLI_AUTH`، وتحديث `core/celery_app.py` لتحميل `.env` ودعم `REDIS_PASSWORD` في `_resolve_redis_url()`.
  - تحديث `.dockerignore` لاستبعاد `.env` و`.env.*` مع السماح فقط بـ `!.env.example`، وإنشاء ملف `.env.example` خالٍ تمامًا من أي أسرار حقيقية.
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_2_redis_postgres_and_dockerignore_hardened`): **PASS**.
  - الفحص الحي لـ Redis (`verify_phase01_live.py`):
    - `PING` بدون مصادقة → **`-NOAUTH Authentication required.`**
    - `AUTH` + `PING` بكلمة مرور `.env` → **`+OK` / `+PONG`**.
  - اتصال `worker` و`flower` بـ `redis://:**@redis:6379/0` → **PASS** (تم التحقق من `docker logs`).
  - **ملاحظة متبقية (Operational Hygiene):** بفحص طبقة الصورة المبنية مسبقًا (`docker run --rm --entrypoint sh yemenscan1-web:latest -c "test -f /app/.env ..."`), تبيّن أن الصورة المحلية القديمة `yemenscan1-web:latest` (التي بُنيت قبل تحديث `.dockerignore`) ما تزال تحتوي على طبقة `/app/.env` القديمة (علماً أن `JWT_SECRET_KEY` و`REDIS_PASSWORD` بداخلها قد تم تدويرهما وإبطالهما بالفعل). محاولة إعادة البناء `docker compose build web` بدأت بتحميل الصور الأساسية عبر الشبكة البطيئة فأُلغيت لتجنب تعطيل التسليم، وأُدرجت إعادة البناء ضمن قائمة المتبقيات التشغيلية أدناه.

### IAM.1.3 — إزالة مفتاح JWT الافتراضي وتدوير المفتاح وإبطال التوكنات المتأثرة
- **الملفات المعدّلة:** `core/security.py`، `docker-compose.yml`، `.env`، `.env.example`.
- **ما تم تنفيذه:**
  - إزالة المفتاح الافتراضي الثابت من `core/security.py` واستبداله بدالة Fail-Closed `_load_jwt_secret_key()` التي ترفض:
    - غياب `JWT_SECRET_KEY`.
    - طول أقل من 32 حرفًا.
    - القيم الصورية التي تبدأ بـ `CHANGE_ME`.
    - المفتاح القديم المتقاعد (يتم التحقق عبر بصمة `SHA-256` دون الاحتفاظ بقيمة المفتاح النصي داخل الكود).
  - توليد مفتاح عشوائي جديد بطول 64 محرفًا سداسيًا عشريًا (256-bit) في `.env` وتمريره صراحةً إلى `web`, `worker`, `beat`, `flower` عبر `docker-compose.yml`، مما أبطل تلقائيًا جميع التوكنات الموقعة بالمفتاح القديم.
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_3_jwt_secret_rotated_and_fail_closed`): **PASS**.
  - الفحص الحي (`verify_phase01_live.py` + `docker exec`):
    - `GET http://127.0.0.1:8000/api/health` → **`200 OK`**.
    - `GET http://127.0.0.1:8000/api/auth/me` باستخدام JWT موقّع بالمفتاح الافتراضي القديم → **`401 Unauthorized`**.
    - وجود `JWT_SECRET_KEY` بطول ≥ 32 داخل حاوية `yemenscan_prod-web-1` → **`True`**.

### IAM.1.4 — إزالة المقارنة النصية الاحتياطية لكلمات المرور
- **الملفات المعدّلة:** `core/security.py`.
- **ما تم تنفيذه:**
  - إضافة دالة `is_supported_password_hash()` التي لا تقبل إلا صيغ التجزئة المعتمدة (`$argon2...`, `$2a$`, `$2b$`, `$2y$`).
  - إزالة `return plain_password == hashed_password` نهائيًا من `verify_password()`؛ عند مصادفة سجل غير مجزّأ أو تالف، تعيد الدالة `False` فورًا (Fail-Closed) مع تسجيل تحذير أمني آمن خالٍ من أي قيم كلمات مرور.
  - التحقق الحي من جدول `users` أثبت أن **13 من أصل 13 حسابًا** تستخدم تجزئة `argon2` بالفعل، فلا توجد حسابات متعطلة.
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_4_no_plaintext_password_fallback`): **PASS** (تقبل تجزئة Argon2 وترفض أي كلمة مرور نصية أو صيغة غير مدعومة).

### IAM.1.5 — حماية مسارات ملفات الفحوصات من Path Traversal
- **الملفات المعدّلة:** `core/session.py`، `core/scan_access.py`، `core/standalone_nuclei_service.py`.
- **ما تم تنفيذه:**
  - إضافة `validate_scan_id()` بتعبير منتظم صارم `^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$` يرفض `..`, `/`, `\`, `:`, `\x00`.
  - تقوية `get_session_dir()` لحصر المسار الناتج كدليل فرعي مباشر غير رمزي (non-symlink) داخل `SCANS_DIR.resolve()` فقط، وتحديث `get_status()` لالتقاط `ValueError` وإرجاع `None`.
  - استدعاء `validate_scan_id()` داخل `core/scan_access.py:authorize_scan_access` (يرجع `400 Bad Request`) و`core/standalone_nuclei_service.py:_resolve_owned_nuclei_session` (يرجع `StandaloneNucleiApiError(400, ...)`).
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_5_scan_id_path_traversal_blocked`): **PASS** (حجب `../`, `..\`, `/etc/passwd`, `%00`, إلخ، وقبول المعرفات الصالحة).
  - الفحص الحي (`verify_phase01_live.py`):
    - طلب غير مصادق `GET /api/scans/..%2F..%2Fetc/status` → **`404`**.
    - طلب مصادق `GET /api/scans/..%5Cetc/status` → **`400 Bad Request`** (`معرف جلسة الفحص غير صالح.`).

### IAM.1.6 — إزالة كلمة المرور الافتراضية لتهيئة المسؤول
- **الملفات المعدّلة:** `create_user.py`.
- **ما تم تنفيذه:**
  - إزالة رابط `DATABASE_URL` الافتراضي الذي كان يحتوي على كلمة مرور ثابتة (`yemenscan_secure_password123`).
  - إزالة كلمة المرور الافتراضية `Admin@123456` وإضافة خيار `--bootstrap-admin` الذي يطلب كلمة المرور عبر `--password` أو متغير البيئة `YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD` أو الإدخال التفاعلي الآمن `getpass.getpass()`، مع فرض فحص قوة كلمة المرور عبر `validate_password_strength()` وحجب طباعة كلمة المرور (`[REDACTED]`).
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_6_no_default_admin_password_in_cli`): **PASS**.
  - التحقق التشغيلي (`python create_user.py --help`): **PASS (exit code 0)**.

### IAM.1.7 — تصحيح ادعاءات تفعيل التشفير في الواجهات الأمامية
- **الملفات المعدّلة:** `frontend/src/types/yemscan.ts`، `frontend/src/App.tsx`، `frontend/src/pages/AdminPages.tsx`، `frontend/src/pages/ScanDetailsPage.tsx`، مع إعادة بناء `frontend/dist/`.
- **ما تم تنفيذه:**
  - استبدال جميع العبارات المضللة التي كانت تدّعي أن البيانات مشفرة فعليًا بـ `AES-256-GCM` في وقت التشغيل الحالي بعبارات دقيقة وصريحة (`Pending (ADR-007 Not Yet Active)` / `Server-Side (Encryption Pending)`).
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_7_no_misleading_encryption_claims_in_ui`): **PASS**.
  - بناء الواجهة (`npm run build` / `tsc && vite build`): **PASS (exit code 0)**.

### IAM.1.8 — تنقية السجلات التشغيلية من المعلومات الحساسة
- **الملفات المنشأة/المعدّلة:** `core/log_sanitizer.py` (جديد)، `database.py`، `core/tasks.py`، `core/db_service.py`، `core/standalone_nuclei_service.py`، `main.py`، `init_db.py`.
- **ما تم تنفيذه:**
  - إنشاء وحدة `core/log_sanitizer.py` لتوفير `sanitize_log_text()`, `redact_target_ref()`, وفلتر التسجيل العام `OperationalLogSanitizerFilter` الذي ينقّي كلمات المرور في روابط `postgresql://` و`redis://` و`http(s)://`، ومفاتيح API (`AIza...`)، وتوكنات `Bearer`/JWT، والقيم السرية المقترنة بالمفاتيح الحساسة.
  - تثبيت الفلتر عند إقلاع التطبيق والمهام الخلفية (`main.py`, `core/tasks.py`, `init_db.py`)، واستخدام `redact_target_ref()` في سجلات المهام والخدمات لتفادي طباعة أهداف الفحص الخام في السجلات التشغيلية، وحماية رسالة خطأ الاتصال في `database.py`.
- **نتيجة التحقق:**
  - اختبار الوحدة (`test_iam_1_8_operational_log_sanitization`): **PASS**.
  - التحقق الحي: عند فشل الاتصال بـ PostgreSQL داخل الـ sandbox ظهر الرابط منقّى فعليًا كـ `postgresql+psycopg2://[REDACTED]@localhost:5432/yemenscan_db`، كما أكدت مراجعة `docker logs` للحاويات `web`, `worker`, `flower` عدم تسرب أي أسرار أو كلمات مرور.

---

## 4. ملخص اختبارات القبول والانحدار (Acceptance & Regression Results)

| حزمة الاختبار | النطاق | النتيجة | الملاحظات |
|---|---|---|---|
| `tests/test_iam_phase01_hardening.py` | قبول جميع مهام `IAM.1.1` – `IAM.1.8` | **8/8 PASS** | اختبارات وحدة وفشل مغلق وتنقية سجلات |
| `verify_phase01_live.py` + فحص Docker الحي | التحقق الحي ضد الحاويات النشطة | **4/4 PASS** | Flower, Redis, JWT Rotation, Path Traversal, `127.0.0.1` |
| `frontend` (`npm run build`: `tsc && vite build`) | انحدار TypeScript وبناء React | **PASS (exit 0)** | إعادة توليد `frontend/dist/` بدون أخطاء |
| `tests/ai_analysis/test_phase13_frontend_security_and_scope.py` | انحدار أمن الواجهة ونطاق ISAE | **8/8 PASS** | صفر تأثير سلبي من تعديلات `IAM.1.7` |
| `tests/ai_analysis/test_phase4_security_privacy.py` | انحدار بوابة الخصوصية وحماية ADR-007 في ISAE | **21/21 PASS** | توافق تام مع محرك ISAE |
| `tests/test_standalone_routers_modular.py` | انحدار مسارات الفحص المستقل (`routers/standalone/*`) | **3/3 PASS** | جميع الـ 11 مسارًا والعقود سليمة |
| `tests/test_legacy_ai_removal.py` | انحدار خلو المشروع من AI القديم وبقاء ISAE | **10/10 PASS** | 1 فئة Runtime تخطت بالتصميم بدون `RUN_RUNTIME_REMOVAL_TESTS=1` |
| `iam_audit_tests.py` (المعزول) | انحدار ضوابط RBAC والملكية وإدارة المستخدمين | **PASS (صفر انحدار)** | فجوات Phase 02 المعروفة (إبطال الجلسة بعد تغيير الدور/كلمة المرور وفحص `is_active` في Worker) بقيت كما هي دون انحدار |
| `python create_user.py --help` | انحدار CLI إدارة المستخدمين | **PASS (exit 0)** | يعرض `--bootstrap-admin` دون كلمة مرور افتراضية |
| `tests/test_auth_rbac.py`, `test_security_enrichment.py`, `test_phase11_*`, `test_phase12_*` | اختبارات تكامل PostgreSQL الكاملة | **NOT_EXECUTED (بقرار أمان)** | قاعدة `yemenscan_test_db` غير موجودة بعد؛ امتنعنا عن تشغيل اختبارات كتابية ضد `yemenscan_db` الحية |

---

## 5. المهام المكتملة مقابل المتبقية قبل Phase 02

### المهام المكتملة في Phase 01
- عزل العمل في فرع مستقل `iam-phase01-hardening` مع الحفاظ على التعديلات المحلية السابقة دون `git push`.
- استكمال فحص مخطط PostgreSQL الحي (`IAM.0.2`) والتحقق من عدم وجود أي حسابات نصية.
- تنفيذ والتحقق من جميع ضوابط `IAM.1.1` إلى `IAM.1.8` مع اختبارات قبول مخصصة (`tests/test_iam_phase01_hardening.py`) واختبارات انحدار شاملة.

### المتبقيات التشغيلية والتوصيات قبل/أثناء Phase 02
1. **إعادة بناء صورة Docker المحلية (`yemenscan1-web:latest`):**
   - تشغيل `docker compose build web && docker compose up -d --force-recreate web worker beat flower` عند توفر اتصال شبكة مناسب، لإزالة طبقة `/app/.env` القديمة المخبوزة قبل تحديث `.dockerignore` (مع التوصية بتدوير `POSTGRES_PASSWORD` داخل مجلد البيانات وتدوير `GEMINI_API_KEY` إذا كانت الصورة القديمة قد غادرت الجهاز).
2. **إنشاء قاعدة اختبار PostgreSQL معزولة (`yemenscan_test_db`):**
   - لتمكين تشغيل حزم التكامل الكتابية (`test_auth_rbac.py`, `test_security_enrichment.py`, `test_phase11_db3_and_task_integration.py`, `test_phase12_reporting_engine.py`) بصورة معزولة تمامًا عن `yemenscan_db`.
3. **نطاق Phase 02 وما يليها (خارج نطاق Phase 01 عمدًا):**
   - بناء منظومة الجلسات المركزية عبر Redis (Server-Side Sessions)، وإبطال الجلسات عند تعطيل الحساب أو تغيير الدور أو كلمة المرور، وحماية CSRF/Cookies، والتحقق من `User.is_active` داخل Celery Workers، وترحيل DB3، وتطبيق التشفير المركزي ADR-007.
