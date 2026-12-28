# سجل التطوير والتوثيق الهندسي — المرحلتان 1 و 2
**التاريخ:** 2026-12-20  
**المشروع:** YemScan (Attack Surface & Vulnerability Scanning Platform)  
**الغرض:** توثيق تفصيلي للتعديلات والأسباب الهندسية وضمانات الأمان ونتائج التحقق، ليكون مرجعاً مباشراً عند استكمال توثيق فصلي **التنفيذ (Implementation)** و**الاختبارات (Testing)** في مشروع التخرج.

---

## 1) المبدأ الهندسي الحاكم
- **الأولوية القصوى:** تحقيق **أعلى تغطية شاملة ممكنة** و**أعلى دقة للنتائج** في الفحص الآلي المتسلسل.
- **ليس هدفنا تقليص وقت الفحص الفعلي** على الهدف أو استبعاد أي قالب أو تقليص عمق الزحف؛ وإنما إزالة **الانتظار الميت الناتج عن إعادة حسابات مكررة** (قراءة وتحليل وتجزئة نفس الملفات غير القابلة للتعديل 3 مرات في كل فحص) بحيث يُخصَّص كامل وقت وميزانية الفحص للعمل الفعلي الحقيقي على الهدف دون انقطاع (`partial_success` / `OwnershipLostError`).

---

## 2) المرحلة الأولى: دعم الهدف المحلي (`Local Lab`) في الواجهة الجديدة ومواءمة سير العمل

### المشكلة (السبب الجذري)
عند إدخال هدف المختبر المحلي المصرح به (مثل `http://juice-shop:3000`) في الواجهة الجديدة (React)، كانت الواجهة ترفضه بالرسالة:
`Invalid Target: Please enter a valid public external domain (e.g., example.ye).`

وتبين أن الخلفية (`core/target_validator.py`) تدعم المختبر المحلي بالكامل ومؤمّنة، لكن الخلل كان في طبقتين بالواجهة:
1. الدالة `validateTargetInput` في `frontend/src/utils/security.ts` كانت تقتطع البروتوكول (`http://`) والمنفذ (`:3000`) وترفض أي اسم مضيف بدون نطاق عام (TLD) أو أي عنوان محلي بشكل مطلق دون الرجوع لسياسة السيرفر.
2. الصفحة `frontend/src/pages/NewScanPage.tsx` كانت تُرسل `normalizedHost` فقط (بدون البروتوكول والمنفذ)، وكان مخطط معاينة سير العمل يعرض الترتيب القديم (`Nuclei & Wapiti`) بدلاً من الترتيب المحدّث (`Wapiti DAST → Unified Input Inventory → Nuclei`).
3. الدالة `handleStartSequential` في `frontend/src/App.tsx` كانت تمرر `'safe'` كافتراضي بدلاً من السياسة الموحدة `'comprehensive'`.

### التعديلات المنفّذة
| الملف | التعديل |
| :--- | :--- |
| `main.py` | إضافة نقطة نهاية قراءة آمنة `GET /api/system/target-policy` تُرجع فقط حالة تفعيل المختبر المحلي (`local_lab_enabled`) والبيانات الوصفية الآمنة للأهداف المسجلة (`id`, `description`, `aliases`, `allowed_schemes`, `authorized_ports`, `display_target`). في بيئة الإنتاج (`production`) تكون القائمة فارغة دائماً `[]` ولا يُكشف أي اسم بنية تحتية أو شبكة Docker أو متغيرات اتصال. |
| `frontend/src/services/yemscanApi.ts` | إضافة الأنواع `RegisteredLabTarget` و`TargetPolicyInfo` والدالة `fetchTargetPolicy()` مع سلوك آمن (fail-closed fallback لبيئة إنتاج بدون أهداف محلية عند أي خطأ)، وتحديث `startBackendScan` لقبول `'comprehensive'` كقيمة افتراضية. |
| `frontend/src/App.tsx` | تحديث `handleStartSequential` لتمرير `'comprehensive'` إلى الخلفية. |
| `frontend/src/utils/security.ts` | توسيع `validateTargetInput` بمعامل رابع اختياري `policy?: TargetValidationPolicy` يحافظ 100% على التوافق الخلفي. عند تفعيل المختبر المحلي بالسيرفر، يتم التحقق من تطابق `(scheme, host, port)` مع هدف مسجل صراحةً، مع **استمرار حظر** كافة عناوين البنية التحتية الدائمة (`db`, `postgres`, `redis`, `celery`, `flower`, `web`, `worker`, `host.docker.internal`, `169.254.169.254`, إلخ) وأي هدف محلي غير مسجل (مثل `http://127.0.0.1:5432`). |
| `frontend/src/pages/NewScanPage.tsx` | تحميل السياسة من الخلفية عند فتح الصفحة، عرض شريط اختيار سريع للأهداف المخبرية المسجلة عند تفعيل المختبر فقط، الحفاظ على البروتوكول والمنفذ في `normalizedTarget` عند إرسال الفحص المتسلسل والمستقل، وتحديث شرائح **Workflow Preview** إلى: `Initial Security Assessment (No WAF Bypass) → Subfinder → Naabu → HTTPX → Scope Classification → Kiterunner → Wapiti DAST → Unified Input Inventory → Nuclei → Result Processing`. |

### ضمانات الأمان
- المتصفح لا يملك صلاحية تفعيل المختبر المحلي أو تجاوز التحقق؛ السيرفر يعيد التحقق الكامل عبر `validate_target_decision(..., check_dns=True, verify_lab_network=True)`.
- الأهداف المحلية غير المسجلة وعناوين Cloud Metadata وخدمات المنصة الداخلية تبقى محظورة دائماً.

---

## 3) المرحلة الثانية: إزالة التأخير الميت بعد `Wapiti` وبعد اكتمال تخطيط القوالب

### القياسات الفعلية التي كشفت المشكلة (من `nuclei_planning_metrics.json`)
| المرحلة الفرعية | الزمن الفعلي قبل التعديل (فحص `skyway-trave` / `juice-shop`) | السبب الجذري |
| :--- | :--- | :--- |
| `snapshot_verify_ms` | **169 – 419 ثانية** (~3–7 دقائق) | إعادة قراءة وحساب SHA-256 تسلسلياً لـ **14,491 ملفاً** في كل فحص رغم أن اللقطة `immutable` ومقفلـة للقراءة فقط. |
| `template_evaluation_ms` (`auth_vars_inspect_ms`) | **196 – 250 ثانية** (~3.3–4.2 دقائق) | تحليل **12,113 ملف YAML** من القرص من الصفر مع كل فحص بكاش ذاكرة فارغ. |
| `dast_inspect_ms` + `protocol_compat_resolve_ms` | **~17 – 19 ثانية** | إعادة تحليل قوالب DAST (244) وقوالب الشبكة/JS (176) من القرص في كل فحص. |
| `headless_readiness_ms` | **21 – 31 ثانية × مرتين** | تشغيل حاوية Chromium تجريبية مرة أثناء التخطيط ثم إجبار `force_refresh=True` لتشغيلها مرة ثانية قبل بدء الدفعات. |
| ما بعد التخطيط وقبل الدفعة الأولى | **2 – 5 دقائق صمت تام** | استدعاء `ExecutionSecurityValidator.validate()` **مرتين متتاليتين** داخل `NucleiExecutionEngine.execute()`، مما يعيد حساب `manifest_hash` لملف 9.4MB ويعيد استعلام PostgreSQL وإعادة تحليل 8,576 قالب YAML وإعادة حساب SHA-256 لـ 8,576 ملفاً مرة أخرى! |

### التعديلات المنفّذة
| الملف | التعديل | ضمان السلامة وعدم العبث (`Tamper-Safety`) |
| :--- | :--- | :--- |
| `core/nuclei_shared.py` | إضافة الدالة `resolve_writable_nuclei_cache_dir()` والثابت `NUCLEI_CACHE_DIR` لاختيار مسار كاش قابل للكتابة خارج اللقطات المقفلـة (`YEMENSCAN_NUCLEI_CACHE_DIR` ثم `storage/nuclei/.cache` مع التحويل التلقائي إلى `scans/.nuclei_cache` عندما يكون `./storage` مركباً للقراءة فقط `:ro` كما في `docker-compose.lab-dev.yml`). | لا يُكتب أي ملف كاش داخل مجلدات اللقطات غير القابلة للتعديل `storage/nuclei/versions/<id>/`، وتجاهل `list_all_scans()` لمجلد `.nuclei_cache` لأنه لا يحتوي `status.json`. |
| `core/nuclei_repository_service.py` | 1) مسح سريع `os.scandir()` لحساب بصمة `(rel_path, size, mtime_ns)`.<br>2) تسريع `compute_deterministic_snapshot_hash` بالقراءة المتوازية على دفعات (256 ملفاً / `ThreadPoolExecutor`) مع الدمج التسلسلي بترتيب POSIX للحفاظ على نفس الهاش حرفياً.<br>3) كاش ذاكرة + قرص خارج اللقطة (`NUCLEI_CACHE_DIR/.snapshot_verify_cache.json`).<br>4) دالة `get_verified_snapshot_stat_map(...)` للاستخدام الآمن بعد التحقق من العزل الشبكي. | لا يُقبل أي `cache_hit` إلا عند تطابق `real_path` و`expected_hash` و`stat_fingerprint` وأن يكون عمر جميع الملفات **أكبر من ثانيتين** (لمنع أي تلاعب ضمن دقة `mtime`). عند أي اختلاف أو فشل يُعاد التجزئة الكاملة ويُحذف الكاش القديم فوراً. |
| `core/auth_vars_readiness.py` | إضافة كاش مشترك للعملية + كاش قرص خارج اللقطة (`NUCLEI_CACHE_DIR/readiness/auth_vars_<snap>.json`) مربوط بـ `(rel_path, size, mtime_ns, sig)` ويُكتب ذرياً مرة واحدة via `flush_disk_cache()`. | يملأ `self._cache` دائماً للحفاظ على عدادات القياس (`auth_yaml_cache_entries_added`)، ويفحص `os.stat` ونافذة الأمان (ثانيتان) قبل استخدام أي نتيجة مخزنة. |
| `core/dast_readiness.py` | تطبيق نفس الكاش المشترك/القرصي (`NUCLEI_CACHE_DIR/readiness/dast_<snap>.json`) واستخدام `yaml.CSafeLoader` لتسريع الفحص البارد. | مطابق لضمانات كاش `auth_vars`. |
| `core/headless_readiness.py` | إضافة كاش مشترك للعملية `_GLOBAL_HEADLESS_READY_CACHE` (TTL = 300s) ودالة `has_fresh_ready_report()`. | يُستخدم **فقط** لـ `DockerHeadlessProbeExecutor` الحقيقي (لا يُستخدم مع أي mock في الاختبارات)، وفقط عند `ready=True`. |
| `core/sequential_execution_planner.py` | 1) كاش قرصي لـ `_inspect_protocol_compatibility` (`NUCLEI_CACHE_DIR/readiness/proto_compat_<snap>.json`).<br>2) استدعاء `flush_disk_cache()` مرة واحدة بعد حلقة التقييم.<br>3) إعادة استخدام تقرير Headless الصالح بدلاً من إجبار `force_refresh=True` مرتين.<br>4) تسريع فحص الهاش في `validate_plan_for_execution` عبر `get_verified_snapshot_stat_map` + `ThreadPoolExecutor`. | أي ملف لا يتطابق `size/mtime_ns` له مع خريطة اللقطة الموثقة يُعاد حساب SHA-256 له فوراً ويُطلق `PlanIntegrityError` عند أي تلاعب. |
| `core/stage3_vulnerabilities.py` | مشاركة كائن `HeadlessReadinessService` واحد بين المخطط ومحرك التنفيذ، وإرسال رسائل تقدم لحظية واضحة قبل التخطيط وقبل التحقق من العزل الشبكي. | لا يُضعف أي فحص جاهزية؛ يمنع فقط تكرار تشغيل حاوية Chromium خلال نفس الدقيقة. |
| `core/nuclei_execution_engine.py` | 1) إضافة `ExecutionSecurityValidator.verify_post_egress_integrity(...)` واستبدال الاستدعاء الثاني المكرر لـ `validate()` في `execute()`.<br>2) بث رسالة تقدم لحظية للواجهة قبل كل دفعة Nuclei (`جاري تنفيذ دفعة Nuclei i/N...`). | يُنفذ التحقق الكامل من العقد/قاعدة البيانات/الأمان **مرة واحدة كاملة**، ثم بعد العزل الشبكي يُتحقق من سلامة الملفات والهاش وجاهزية Headless مباشرة دون إعادة تحليل 8,576 ملف YAML مرتين. |

---

## 4) معايير التقييم والاختلافات المرجعية (للفصل القادم: مقارنة الفحص المحلي vs الخارجي)
> **ملاحظة لتوثيق الفصول:** سيتم استكمال الجدول الرقمي الكامل بعد تشغيل الاختبارات اليدوية على الهدفين (`http://juice-shop:3000` محلياً و`https://skyway-trave.onrender.com` خارجياً):

| المعيار | الهدف المحلي (`juice-shop:3000`) | الهدف الخارجي (`skyway-trave.onrender.com`) | سبب الاختلاف |
| :--- | :--- | :--- | :--- |
| قوالب `DNS` / `WHOIS` | محجوبة (29 قالباً) | مخططة وتعمل (28 قالباً) | اسم حاوية Docker داخلية بلا سجلات DNS/WHOIS عامة |
| قوالب `SSL/TLS` | محجوبة (40 قالباً) | مخططة وتعمل (40 قالباً) | المختبر يعمل HTTP فقط بينما الهدف الخارجي يفعّل HTTPS |
| قوالب `Network` | محجوبة لعدم تطابق المنافذ | تُطابق المنافذ المفتوحة فعلياً | بوابة Naabu تمنع تشغيل قوالب FTP/Telnet على منافذ مغلقة |
| قوالب `OAST (Interactsh)` | محجوبة (482 قالباً) | محجوبة (482 قالباً) | غياب خادم OAST ذاتي الاستضافة (`-ni` لمنع تسريب البيانات) |
| قوالب `Auth` / `Variables` | محجوبة (424 قالباً) | محجوبة (424 قالباً) | غياب بيانات مصادقة جلسة (متاحة مستقبلاً عبر Authenticated Scan) |
| قوالب `Out-of-Scope` | محجوبة (960 قالباً) | محجوبة (960 قالباً) | عناوين ثابتة لمواقع طرف ثالث (`atlassian.com`, `codepen.io`, ...) |
| قوالب `Safety Policy` | محجوبة (1,511 قالباً — قيد المراجعة في المرحلة 3) | محجوبة (1,511 قالباً — قيد المراجعة في المرحلة 3) | منع الأفعال التخريبية (`dos`, `bruteforce`, `DELETE/DROP`, رفع webshell)، مع مراجعة الحجب المبالغ فيه (`time_delay` و`unresolved_active_safety`) |

---

## 5) الاختبارات اليدوية المطلوبة من الفريق بعد هذه المرحلة
1. **اختبار قبول الهدف المحلي في الواجهة الجديدة:**
   - افتح `New Scan` ← `Sequential Scanning`.
   - تأكد من ظهور شريط `Local Lab Mode` (عند تشغيل السيرفر بإعدادات المختبر المحلي).
   - أدخل `http://juice-shop:3000` (أو اضغط على الشارة) ← تحقق من قبوله وبدء الفحص المتسلسل وظهور الترتيب الجديد في `Workflow Preview`.
2. **اختبار سلبي (ضمان بقاء الحماية الأمنية):**
   - جرّب إدخال `http://127.0.0.1:5432` أو `http://db:5432` أو `http://juice-shop:9999` وتأكد من رفضه فوراً.
3. **اختبار زمن التحضير بعد `Wapiti` في فحص متسلسل فعلي:**
   - شغّل فحصاً متسلسلاً على `http://juice-shop:3000`، وراقب سجل التقدم بين نهاية `Wapiti` وبدء `دفعة Nuclei 1/N`.
   - تحقق من ملف `nuclei_planning_metrics.json` داخل مجلد الفحص:
     - في التشغيل **الأول** (بناء الكاش البارد) ثم **الثاني** (قراءة من الكاش الدافئ)، يُتوقع هبوط `snapshot_verify_ms` و`auth_vars_inspect_ms` من دقائق طويلة إلى ثوانٍ معدودة، مع بقاء **نفس عدد القوالب المؤهلة والمخططة بالضبط**.

---

## 6) نتائج التحقق والاختبارات الآلية وبناء الواجهة
- **اختبارات المرحلة 1 و 2 الجديدة (`tests/test_stage1_stage2_local_target_and_caching.py`):** **7 passed** (18.30s).
- **اختبارات مستودع القوالب ومقاييس التخطيط (`tests/test_nuclei_repository_service.py` + `tests/test_task04_3_planning_metrics.py`):** **22 passed** (28.70s).
- **اختبارات التحقق الموحد من الأهداف وجاهزية Headless (`tests/test_unified_target_validation.py` + `tests/test_headless_readiness.py`):** **76 passed** (90.35s).
- **اختبارات جاهزية Auth/Vars (`tests/test_auth_vars_readiness.py`):** **9 passed** (158.79s).
- **اختبارات محرك التنفيذ (`tests/test_nuclei_execution_engine.py`):** **19 passed** (197.33s).
- **اختبارات مخطط التنفيذ المتسلسل (`tests/test_sequential_execution_planner.py`):** **11 passed** (374.15s).
- **فحص حي لنقطة النهاية `GET http://127.0.0.1:8000/api/system/target-policy`:** `200 OK`، وتُرجع `local_lab_enabled: true` و`owasp-juice-shop-local` (`http://juice-shop:3000`).
- **بناء الواجهة الأمامية (`frontend/`):** نجح `npm ci --no-audit --no-fund` ثم `npm run build` (`tsc && vite build`) وأنتج حزمة جديدة في `frontend/dist/` (`index.html`, `assets/index-DnIrZKK7.js`, `assets/index-dT8rr-EC.css`)، وتم التحقق من تقديمها مباشرة عبر `http://127.0.0.1:8000/`.
- **إعادة تحميل عامل Celery (`yemenscan_prod-worker-1`):** تم التحقق من عدم وجود مهام نشطة ثم إعادة التشغيل بنجاح (`celery@8a749df650b0 ready.`)، والتحقق من تحميل الكود الجديد (`NUCLEI_CACHE_DIR = /app/scans/.nuclei_cache`، `has_verify_post_egress = True`، `has_fresh_ready = True`).
- **ملاحظات شفافية (انحرافات قديمة سابقة لتعديلاتنا لم يتم المساس بها):**
  - `tests/test_dast_readiness.py::test_07_real_catalog_244_dast_readiness_sequential_and_independent`: فرق `201 vs 200` في الكتالوج الحي (موثق مسبقاً في فحص `2026-12-17` قبل تعديلاتنا).
  - `tests/test_phase733_sequential_integration.py`: الاختبارات المعتمدة على `_make_sqlite_db()` (7 اختبارات) تفشل على SQLite بسبب استخدام `models/template_catalog.py` لنوع `ARRAY` الخاص بـ PostgreSQL. أما الاختبارات الأربعة الباقية فنجح منها `test_07` وفشلت `test_06` (اختلاف نص رسالة خطأ قديم: `egress_network` مقابل `lab_network`) و`test_08` (توقع `timeout_seconds == 15` بينما القيمة الحالية `10`) و`test_11` (نقص الخاصية `planning_metrics` في الكائن الوهمي `fake_plan` مقارنةً بالكود السابق في `stage3_vulnerabilities.py:1695`). جميعها انحرافات مسبقة خارج نطاق تعديلات المرحلتين 1 و 2.
