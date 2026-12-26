# تقرير قبول المرحلة الثالثة — IAM Phase 03: Redis Server-Side Sessions, Cookie Auth, CSRF & JWT Retirement

**المشروع:** YemScan  
**الفرع المستقل (Git Branch):** `iam-phase03-sessions` (مع الحفاظ الكامل على تعديلات Phase 01 وPhase 02 والتعديلات المحلية السابقة، ودون أي نشر إلى المستودع البعيد `git push`)  
**المرجع الأساسي:** `IAM_Phase02_Acceptance.md`  
**النطاق:** استبدال منظومة JWT و`localStorage` بالكامل بمنظومة **Redis Server-Side Sessions + HttpOnly/Secure/SameSite Cookies + CSRF + Strict CORS + Backend Auth Rate Limiting + Instant Session Revocation** (`IAM.3.1` – `IAM.3.8`)، والتحقق من سببي فشل اختباري ISAE Phase 12 السابقين دون تعديل غير ضروري لمنطق التقارير.

---

## 1. الملخص التنفيذي (Executive Summary)

| المهمة | الوصف | الحالة | نتيجة التحقق |
|---|---|---|---|
| **IAM.3.1** | تنفيذ Server-Side Sessions في Redis بمعرفات عشوائية 256-bit ومدد صلاحية (Idle + Absolute) ودعم متعدد الأجهزة وFail-Closed | **COMPLETED** | PASS (`test_01`, `test_05` داخل حاوية الإنتاج `web-1` + `yemenscan_test_db` + Redis) |
| **IAM.3.2** | تطوير نقاط المصادقة (`register`, `login`, `logout`, `logout-all`, `me`, `sessions`) وفصل انتهاء الجلسة عن استمرار الفحوصات | **COMPLETED** | PASS (`test_01` + التحقق من بقاء الفحص `running` بعد `logout`) |
| **IAM.3.3** | تطبيق `HttpOnly` و`Secure` (وفق البيئة/HTTPS) و`SameSite=Lax` على Cookies الجلسة وCSRF | **COMPLETED** | PASS (`test_01`: التحقق من ترويسات `Set-Cookie` ومنطق `resolve_cookie_secure`) |
| **IAM.3.4** | تطبيق CSRF Protection (`X-CSRF-Token` مقابل جلسة Redis + Double-Submit Cookie) وتقييد CORS وتدوير معرف الجلسة عند الدخول | **COMPLETED** | PASS (`test_02`: رفض `403` لغياب/خطأ CSRF وOrigin خارجي، وتدوير `session_id` وإبطال القديم) |
| **IAM.3.5** | تطبيق Backend Rate Limiting عبر Redis على `/api/auth/login` و`/api/auth/register` مع `429` و`Retry-After` | **COMPLETED** | PASS (`test_03`: `401` موحّد ثم `429` مع `Retry-After`) |
| **IAM.3.6** | إبطال جميع جلسات الحساب فورًا عند تغيير الدور أو التعطيل + توفير `revoke_sessions_on_password_change()` لـ Phase 04 | **COMPLETED** | PASS (`test_04`: إبطال فوري لجميع الأجهزة + فحص تطابق الدور الحي في `get_current_user`) |
| **IAM.3.7** | تحديث جميع واجهات React وخدمات API (`yemscanApi.ts`, `isaeApi.ts`, `App.tsx`) للتكامل مع Cookies و`X-CSRF-Token` | **COMPLETED** | PASS (`npm run build`: `tsc && vite build` ناجح + `test_phase13` 8/8 PASS) |
| **IAM.3.8** | إزالة JWT وRefresh Tokens وتخزين `localStorage` نهائيًا، وإلغاء `/api/auth/refresh`، ورفض `Authorization: Bearer` القديم | **COMPLETED** | PASS (`test_06` + `verify_phase03_live.py`: `/api/auth/refresh` = `404`، وBearer = `401`) |

---

## 2. تفاصيل تنفيذ المهام (IAM.3.1 — IAM.3.8)

### IAM.3.1 — Redis Server-Side Sessions (`core/session_store.py`)
- إنشاء وحدة مركزية [core/session_store.py](file:///c:/Users/dell/Desktop/yemenscan1/core/session_store.py) متصلة بـ Redis المصادق عليه عبر مجمع اتصالات (Connection Pool) مع سياسة **Fail-Closed** (`SessionStoreUnavailableError` → `HTTP 503 Service Unavailable` عند تعذر الوصول إلى Redis).
- توليد معرف جلسة عشوائي آمن بـ 256 بت (`secrets.token_urlsafe(32)`) ورمز CSRF عشوائي مرتبط بالجلسة بـ 256 بت.
- حفظ بيانات الجلسة في `yemscan:session:<session_id>` مع تتبع متعدد الأجهزة عبر `yemscan:user_sessions:<user_id>`.
- تطبيق مدتي صلاحية:
  - مهلة خمول منزلقة (`SESSION_IDLE_TTL_SECONDS`, افتراضي `1800` ثانية / 30 دقيقة).
  - عمر أقصى مطلق (`SESSION_ABSOLUTE_TTL_SECONDS`, افتراضي `28800` ثانية / 8 ساعات).

### IAM.3.2 — نقاط المصادقة وإدارة الجلسات (`routers/auth.py` و`core/dependencies.py`)
- `POST /api/auth/register`: تسجيل ذاتي بدور `user` وتجزئة Argon2id وتقييد معدل الطلبات.
- `POST /api/auth/login`: مصادقة ثابتة الزمن (Anti-User Enumeration باستخدام `DUMMY_HASH`)، وتدوير الجلسة القديمة إن وُجدت، وإصدار Cookies الجلسة وCSRF.
- `POST /api/auth/logout`: إبطال الجلسة الحالية في Redis ومسح الـ Cookies دون إلغاء أو مقاطعة أي فحوصات جارية في Celery.
- `POST /api/auth/logout-all`: إبطال جميع جلسات الحساب النشطة عبر كافة الأجهزة.
- `GET /api/auth/me`: التحقق من الجلسة الحية وإرجاع ملف المستخدم ومزامنة `X-CSRF-Token`.
- `GET /api/auth/sessions`: عرض بيانات وصفية غير حساسة للجلسات النشطة (`session_ref`, `created_at`, `last_seen_at`, `absolute_expires_at`, `ip_address`, `user_agent`, `is_current`) دون كشف أي معرف جلسة خام أو رمز CSRF.
- إزالة `POST /api/auth/refresh` نهائيًا (`404 Not Found`).

### IAM.3.3 — خصائص Cookies الأمنية (`core/session_store.py`)
- `yemscan_session`: `HttpOnly=True`، `Path=/`، `SameSite=lax` (قابل للضبط عبر `SESSION_COOKIE_SAMESITE`)، و`Secure` ديناميكي عبر `resolve_cookie_secure(request)`:
  - `Secure=True` تلقائيًا في الإنتاج/Staging (`APP_ENV=production|staging`) أو HTTPS (`scheme=https` أو `X-Forwarded-Proto: https`) أو أي نطاق غير محلي.
  - `Secure=False` فقط على HTTP المحلي (`localhost` / `127.0.0.1`) عند `SESSION_COOKIE_SECURE=auto` لضمان عمل المتصفح محليًا دون التضحية بالإنتاج.
- `yemscan_csrf`: `HttpOnly=False` ليقرأه React ويرسله عبر الترويسة `X-CSRF-Token` مع نفس `Secure` و`SameSite`.

### IAM.3.4 — CSRF Protection وتقييد CORS وتدوير معرف الجلسة (`main.py` و`routers/auth.py`)
- **تدوير الجلسة عند الدخول (Anti-Session Fixation):** عند استدعاء `POST /api/auth/login` مع وجود `yemscan_session` سابق، يُبطَل المعرف القديم فورًا في Redis ويُولَّد معرف جديد ورمز CSRF جديد.
- **حماية CSRF (`csrf_and_origin_protection_middleware` في `main.py`):**
  - تتحقق في جميع الطلبات المغيّرة للحالة (`POST`, `PUT`, `PATCH`, `DELETE`) على `/api/*` (باستثناء `/api/auth/login` و`/api/auth/register`) من تطابق ترويسة `X-CSRF-Token` (وكوكي `yemscan_csrf`) بمقارنة ثابتة الزمن `hmac.compare_digest` مقابل `csrf_token` المخزن في جلسة Redis، وإلا ترفض بـ **`403 Forbidden`**.
  - ترفض أي طلب مغيّر للحالة يحمل ترويسة `Origin` غير مدرجة في قائمة `_allowed_origins` بـ **`403 Forbidden`**.
- **تقييد CORS (`CORSMiddleware` في `main.py`):**
  - إزالة `allow_origin_regex` و`allow_methods=["*"]` و`allow_headers=["*"]`.
  - حصر `allow_origins` في القائمة الصريحة `CORS_ALLOWED_ORIGINS`، وحصر `allow_methods` و`allow_headers` (`Content-Type`, `X-CSRF-Token`, `Accept`, `X-Requested-With`) مع `allow_credentials=True`.

### IAM.3.5 — Backend Auth Rate Limiting (`core/session_store.py` و`routers/auth.py`)
- تقييد معدل الطلبات عبر Redis على `POST /api/auth/login` (حسب بصمة IP وبصمة المعرّف دون تخزين PII خام في مفاتيح Redis) و`POST /api/auth/register` (حسب بصمة IP).
- إرجاع **`429 Too Many Requests`** مع ترويسة `Retry-After` عند تجاوز الحد، وإعادة تصفير عدّاد الحساب عند نجاح الدخول.

### IAM.3.6 — إبطال الجلسات الفوري وتجهيز خطاف Phase 04 (`routers/admin_users.py` و`core/dependencies.py`)
- عند تغيير دور مستخدم (`PATCH /api/admin/users/{user_id}/role`) → استدعاء `revoke_all_user_sessions(target.id, reason="role_changed")`.
- عند تعطيل حساب (`PATCH /api/admin/users/{user_id}/status`, `is_active=False`) → استدعاء `revoke_all_user_sessions(target.id, reason="account_disabled")`.
- دفاع في العمق داخل `get_current_user`: التحقق من `user.is_active` ومطابقة `session["role"] == user.role` عند كل طلب، وإبطال الجلسة فورًا في حال أي تعارض.
- توفير الخطاف الجاهز `revoke_sessions_on_password_change(user_id, keep_session_id=None)` في `core/session_store.py` لاستخدامه مباشرة في Phase 04.

### IAM.3.7 & IAM.3.8 — تحديث React وإزالة JWT و`localStorage` بالكامل
- **Backend (`core/security.py`, `core/dependencies.py`, `routers/auth.py`, `.env.example`):**
  - إزالة `create_access_token` و`create_refresh_token` و`decode_token` و`JWT_SECRET_KEY` و`oauth2_scheme` و`/api/auth/refresh` نهائيًا مع الإبقاء الكامل على تجزئة Argon2id وقوة كلمات المرور في `core/security.py`.
  - رفض أي طلب يحمل `Authorization: Bearer <token>` بدون كوكي جلسة Redis صالح برمز **`401 Unauthorized`**.
- **Frontend (`frontend/src/services/yemscanApi.ts`, `frontend/src/services/isaeApi.ts`, `frontend/src/App.tsx`):**
  - إزالة `ACCESS_TOKEN_KEY` و`REFRESH_TOKEN_KEY` و`refreshAuthToken` وجميع عمليات حفظ/قراءة التوكنات في `localStorage` وترويسة `Authorization: Bearer` (مع تنظيف أي مفاتيح قديمة مخزنة سابقًا في `localStorage` تلقائيًا).
  - تمرير `credentials: 'include'` وإرفاق ترويسة `X-CSRF-Token` تلقائيًا في جميع طلبات API وISAE والتقارير، وتفعيل `logoutWithBackend()` عند تسجيل الخروج، واستعادة الجلسة عند التحميل عبر `GET /api/auth/me`.
  - إعادة بناء `frontend/dist/` بنجاح (`npm run build`: `tsc && vite build`) وإعادة بناء صورة Docker `yemenscan1-web:latest` (تم التحقق: `IMAGE_BAKED_DOTENV_ABSENT`).

---

## 3. تحليل سببي فشل اختباري ISAE Phase 12 السابقين

تم التحقق الدقيق من سببي فشل `test_01` و`test_10` في `tests/ai_analysis/test_phase12_reporting_engine.py` دون تعديل غير ضروري لمنطق التقارير:

1. **فشل `test_01_executive_and_technical_generation_all_4_formats_and_stats_parity` (`tests/ai_analysis/test_phase12_reporting_engine.py`, السطر `384-395`):**
   - **السبب الجذري:** الاختبار يتحقق من وجود 13 عنوانًا مرقّمًا في التقرير التنفيذي (`for n in range(1, 14): self.assertIn(f"<h2>{n}. ", eh_str)` و`"## 13."`)، بينما تم تبسيط قالب التقرير التنفيذي في Commit سابق (`3e792ea`, `reporting-2.0.0 / template-2.0.0`) ليضم **10 أقسام مرقّمة** تنتهي عند `<h2>10. معلومات مصدر التقرير</h2>`.
   - **الصلة بمنظومة IAM:** صفر — انجراف اختبار سابق لتحديث قالب التقارير.
2. **فشل `test_10_fastapi_reporting_router_rbac_ownership_no_query_token_csp_and_503` (`tests/ai_analysis/test_phase12_reporting_engine.py`, السطر `796-800`):**
   - **السبب الجذري:** الاختبار يتوقع أن تعيد التبعية الافتراضية `get_isae_report_service()` رمز `503` (`ISAE_REPORTING_PRODUCTION_BLOCKED`) كما كان قبل تفعيل ISAE في الإنتاج، بينما قام Commit سابق (`3e792ea`) بتفعيل `ISAE_REPORT_API_PRODUCTION_ENABLED = True` وربط `get_isae_report_service()` بخدمة `get_live_report_service()` التي تبحث عن معرف الفحص الاصطناعي في قاعدة `scan_sessions` الحية فتعيد **`404 Not Found`** بدل `503`.
   - **الصلة بمنظومة IAM:** صفر — انجراف اختبار ناتج عن تفعيل ISAE الحي قبل بدء مراحل IAM.

---

## 4. نتائج اختبارات القبول والانحدار (Acceptance & Regression Results)

| حزمة الاختبار | البيئة | النتيجة | التفاصيل |
|---|---|---|---|
| `tests/test_iam_phase03_sessions.py` | داخل حاوية `web-1` (`yemenscan_test_db` + Redis) | **6/6 PASS** | `IAM.3.1` حتى `IAM.3.8` + Fail-Closed عند تعطل Redis |
| `tests/test_iam_phase02_ownership.py` | داخل حاوية `web-1` (`yemenscan_test_db` + Redis) | **8/8 PASS** | انحدار Phase 02 كامل (صفر تراجع) |
| `tests/test_iam_phase01_hardening.py` | داخل حاوية `web-1` + محلي | **8/8 PASS** | انحدار Phase 01 كامل (مع تحديث `IAM.1.3` ليعكس إزالة JWT في `IAM.3.8`) |
| `tests/test_standalone_routers_modular.py` | داخل حاوية `web-1` (`yemenscan_test_db`) | **3/3 PASS** | عقود جميع المسارات المستقلة الـ 11 |
| `tests/test_auth_rbac.py` | داخل حاوية `web-1` (`yemenscan_test_db` + Redis) | **100% PASS** | المصادقة بالجلسات، رفض Bearer القديم، RBAC، وعزل الملكية |
| `tests/ai_analysis/test_phase13_frontend_security_and_scope.py` | محلي | **8/8 PASS** | أمن واجهات ISAE بعد ترحيل `isaeApi.ts` إلى Cookies + CSRF |
| `tests/ai_analysis/test_phase4_security_privacy.py` | محلي | **21/21 PASS** | بوابة الخصوصية وعدم التسرب في ISAE |
| `tests/test_legacy_ai_removal.py` | محلي | **10/10 PASS** | ثبات إزالة AI القديم وبقاء ISAE (1 runtime class skipped بالتصميم) |
| `frontend` (`npm run build`: `tsc && vite build`) | محلي | **PASS (exit 0)** | إعادة بناء `frontend/dist/assets/index-D2Jm4SM0.js` بدون أخطاء |
| `verify_phase03_live.py` + فحص صورة Docker | حي (Docker Stack `127.0.0.1:8000`) | **6/6 PASS + `IMAGE_BAKED_DOTENV_ABSENT`** | `/api/health` (`200`), `/` (`200`), `/api/auth/refresh` (`404`), `/api/auth/me` (`401`), Bearer (`401`), Evil Origin (`403`) |

---

## 5. ما يتبقى للمرحلة القادمة (Phase 04+)

- **Phase 04 (دورة حياة الحسابات وإدارة المستخدمين والعمال الخلفيين):**
  - نقطة تغيير كلمة المرور للمستخدم (وتفعيل خطاف `revoke_sessions_on_password_change()` الجاهز من `IAM.3.6`)، وتحديث البيانات الشخصية، وإعادة تعيين كلمة المرور إداريًا.
  - التحقق من حالة `User.is_active` داخل Celery Workers لمنع بدء المهام المنتظرة للحسابات المعطلة وإلغاء الفحوصات الجارية لها بأمان مع الاحتفاظ بالنتائج الجزئية.
  - سجلات التدقيق الأمني الدائمة (Audit Logging) في قاعدة البيانات.
- **ملاحظة تشغيلية:** حافظنا على `JWT_SECRET_KEY` غير مستخدم في منطق المصادقة (تمت إزالته كليًا من مسار المصادقة)، مع إبقائه اختياريًا في البيئة للتوافق مع فحص عدم تصادم مفاتيح `trust_keys.py`.
