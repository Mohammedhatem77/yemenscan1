# خطة التنفيذ الشاملة — المراحل 2b و 3 و 4 (مشروع YemScan)

**التاريخ:** 2026-12-21  
**مساحة العمل:** `d:\yemenscan1`  
**البيئة:** Windows Host + Docker Desktop (`docker-compose.yml` + `docker-compose.lab-dev.yml`) — PostgreSQL 15، Redis 7، FastAPI (`yemenscan_prod-web-1`)، Celery (`yemenscan_prod-worker-1`)، هدف المختبر المحلي `http://juice-shop:3000`، هدف الاختبار الخارجي `https://skyway-trave.onrender.com`.  
**المرجع السابق:** [DEVELOPMENT_LOG_PHASE1_2_LOCAL_TARGET_AND_NUCLEI_LATENCY.md](file:///d:/yemenscan1/docs/DEVELOPMENT_LOG_PHASE1_2_LOCAL_TARGET_AND_NUCLEI_LATENCY.md)  
**الفحص المرجعي الأخير:** `scans/scan_20261220_212011_23c47d_juice-shop`  
- الحالة: `partial` (85%) — نجحت 4 أدوات (`naabu`, `httpx`, `kiterunner`, `wapiti`) وكانت `nuclei` بحالة `partial_success`.
- محاسبة Nuclei الفعلية: `eligible=12,113` | `planned/submitted=8,304` | `verified_executed=7,623` (91.8%) | `verified_errored=85` (1.0%) | **`unverified=596` (7.2%)** | `unprocessed_batches=0` | `exit_code=0` لجميع الدفعات الـ 16.
- النتائج الموحّدة: `15` (`2 Medium`, `2 Low`, `11 Info`).
- فجوة التخطيط/التحقق قبل الدفعة الأولى: التخطيط البارد `8m 20s` (`21:28:10 → 21:36:30`)، وفجوة التحقق قبل الدفعة 1 **`11m 48s`** (`21:36:31 → 21:48:19`).
- قوالب DAST المحجوبة: **`201 / 244`** بسبب `dast_missing_query_parameters` (مُخطط 12 قالباً فقط) رغم أن `Wapiti` اكتشف مواصفة OpenAPI (`outcome=spec_discovered`).

---

## 1) المبادئ الهندسية الحاكمة (غير قابلة للتنازل)

1. **أعلى تغطية شاملة ممكنة ودقة النتائج أولاً — وليس السرعة على حساب التغطية:**  
   يُمنع حذف أي قالب مؤهل أو تقليص عمق الزحف أو إضعاف أي بوابة أمان (`SSRF` / `Egress Isolation` / `Tamper Safety`) بغرض تسريع الفحص.
2. **التوثيق المخصص لكل مرحلة:**  
   كل تعديل أو إصلاح مشكلة يجب أن يُوثّق في ملف Markdown عربي مخصص داخل `docs/` ليكون مرجعاً مباشراً لفصلي **التنفيذ (Implementation)** و**الاختبارات (Testing)** في مشروع التخرج، بما يشمل معايير المقارنة بين الفحص المحلي (`local_lab`) والفحص الخارجي (`public`) وأسباب الحجب.
3. **نقطة تحقق يدوي بعد كل مرحلة رئيسية:**  
   بعد إكمال الاختبارات الآلية لكل مرحلة وإعادة تشغيل عامل Celery (عند خلوّه)، يتم التوقف لاختبار الفحص يدوياً على `http://juice-shop:3000` (محلياً) و/أو `https://skyway-trave.onrender.com` (خارجياً) قبل الانتقال للمرحلة التالية.

---

## 2) المرحلة 2b — إزالة فجوة الـ 11m 48s وحل مشكلة `partial_success` في Nuclei

### المهمة 2b.1 — إزالة فجوة الـ 11 دقيقة و48 ثانية قبل الدفعة الأولى (`21:36:31 → 21:48:19`)
**السبب الجذري المُقاس فعلياً داخل `yemenscan_prod-worker-1`:**
- استدعاء `os.path.realpath() + os.path.isfile() + os.stat()` لملف واحد عبر جسر Windows↔Docker bind-mount (`./storage:/app/storage:ro`) يستغرق **`~33.8 ms` لكل ملف**.
- في المقابل، مسح كامل الـ `14,491` ملفاً بدفعة واحدة عبر `os.scandir()` يستغرق **`~32 ثانية` فقط** (~2ms/ملف).
- كلٌّ من `ExecutionSecurityValidator.validate()` في `core/nuclei_execution_engine.py:2095-2134` و`verify_post_egress_integrity()` في `core/nuclei_execution_engine.py:2169-2214` استدعيا `realpath + isfile + stat` بشكل فردي **`8,304 × 2 = 16,608` مرة** (~9.4 دقائق ضائعة حتى عند `cache hit` بنسبة 100%!).

**التعديلات الدقيقة المطلوبة:**
1. **`core/auth_vars_readiness.py`** (`AuthVarsReadinessService.inspect_template`, الأسطر `2098–2169`):
   - إضافة معامل اختياري `precomputed_stat_map: Optional[Dict[str, Tuple[int, int]]]` (أو عبر الـ constructor) بحيث يُقرأ `(st_size, st_mtime_ns)` مباشرة من الذاكرة عند وجود المسار في الخريطة الموثقة (`get_verified_snapshot_stat_map`)، مع الرجوع إلى `os.stat()` فقط إذا غاب المسار من الخريطة.
   - الحفاظ الكامل على نافذة أمان `mtime` (ثانيتان) وفحوص منع اجتياز المسار (`path traversal`).
2. **`core/nuclei_execution_engine.py`** (`ExecutionSecurityValidator.validate` الأسطر `2095–2134` و`verify_post_egress_integrity` الأسطر `2169–2214`):
   - جلب `verified_stat_map` **مرة واحدة** عبر `get_verified_snapshot_stat_map(...)` وتمريرها إلى `AuthVarsReadinessService`.
   - داخل `verify_post_egress_integrity`، التحقق من تطبيع المسار النسبي ومنع `..` والمسارات المطلقة ثم المطابقة داخل `verified_stat_map` (التي أثبتت أصلاً `is_file` وقيمة `(size, mtime_ns)` تحت `realpath(trusted_snap)`).
   - استدعاء `os.path.realpath()` + `_compute_sha256_file_local()` **فقط** لأي ملف غير موجود في `verified_stat_map` أو مختلف عنه.
3. **`core/sequential_execution_planner.py`**:
   - إعادة استخدام نفس `verified_stat_map` داخل `build_execution_plan` و`validate_plan_for_execution`.

**الأثر المتوقع:** هبوط فجوة ما قبل الدفعة الأولى من **`11m 48s`** إلى **`~35–45 ثانية`**، وهبوط التخطيط الدافئ إلى **`~40–60 ثانية`** مع نفس ضمان سلامة الملفات (`Tamper Safety`) حرفياً.

---

### المهمة 2b.2 — معالجة القوالب الـ `596` غير المثبتة التي تسببت في `partial_success`
**التحليل الجنائي الكامل من `scan_20261220_212011_23c47d_juice-shop`:**

1. **`242` قالباً لم يحمّلها Nuclei أصلاً (`loaded < submitted`):**
   - التوزيع: **`147`** في `grp-006-http-list--b008` + **`90`** في `grp-006-http-list--b009` + **`5`** متفرقة (`b001`, `b004`, `b006`).
   - منها **`239`** قالباً من `http/technologies/wordpress/plugins/*.yaml` تشير إلى مسار نسبي:
     ```yaml
     payloads:
       last_version: helpers/wordpress/plugins/really-simple-captcha.txt
     ```
   - **خطة التشخيص والإصلاح:** إجراء تجربة Docker معزولة وسريعة للتحقق مما إذا كان ضبط `workdir` للحاوية على `/opt/nuclei-templates` (أو إتاحة قراءة `helpers/` ضمن اللقطة للقراءة فقط `:ro` حصراً، **دون تمكين `-lfa` عشوائي خارج `/opt/nuclei-templates/helpers/`**) يسمح لـ Nuclei بتحميل هذه القوالب وتنفيذها بأمان. إذا كان Nuclei v3.11 يرفض تحميلها إطلاقاً بدون `-lfa` عام، يُوثّق القرار الأمني بدقة وتُصنّف قوالب `helpers/` بوضوح تام في التخطيط (`requires_local_helper_file`) بدلاً من تركها `unverified` صامتة (وتُفضَّل دائماً الطريقة الآمنة التي تحفظ التغطية دون فتح Host File Access).

2. **`348` قالباً في `b008` حُمّلت (`loaded=853`) لكن توقف تنفيذ النصف الثاني منها بـ `exit_code=0` + قالبا `global-matchers`:**
   - في `b008` نُفّذت `505` قوالب حتى `http/miscellaneous/sitemap-detect.yaml` ثم توقف التنفيذ تماماً عن مجلدات `http/misconfiguration` (30)، `http/osint` (122)، `http/technologies` (327)، و`http/vulnerabilities` (12) رغم أن نفس المجلدات نُفّذت 100% في `b009`.
   - `b008` هي الدفعة الوحيدة التي تحتوي قالبي `http/global-matchers/secrets-patterns-pii.yaml` و`secrets-patterns-rules.yaml` (`global-matchers: true` — قوالب مطابقة سلبية لا ترسل طلبات مستقلة ولا تكتب أسطراً في `-tlog`).
   - **خطة التشخيص والإصلاح:** إعادة تشغيل معزولة ومختصرة لقائمة `b008` لاختبار: هل وجود `global-matchers` مع `-dc` يسبب توقفاً مبكراً في Nuclei v3.11؟ أم `rdap-whois.yaml` / `max-host-error` / حجم الدفعة؟ ثم إصلاح السبب الجذري (مثل عزل/معالجة `global-matchers` محاسبياً وتنفيذياً بحيث ينفّذ كل قالب HTTP محمّل فعلياً ويكتب `-tlog`).

3. **قوالب HTTP بمنافذ ثابتة مغلقة أو مضيفين خارجيين ثابتين:**
   - مثل `rdap-whois.yaml` (`https://www.rdap.net/domain/...` الذي حظرته شبكة العزل)، `CVE-2024-6396` (`:43800`)، `apache-mesos-panel` (`:5050`)، `novnc-login-panel` (`:6080`)، `CVE-2018-8024` (`:4040`)، `anonymous-distribution-point-sccm` (`:80`)، إلخ.
   - **التعديل:** تعزيز `core/sequential_execution_planner.py` و/أو `core/auth_vars_readiness.py` لتصنيف القوالب التي تثبّت منفذاً غير مفتوح (مقابل نتائج `Naabu`) أو مضيف طرف ثالث خارج النطاق كـ `blocked` تخطيطياً (`incompatible_protocol_port_mismatch` / `target_out_of_scope_hardcoded_host`) لمنع فشلها العشوائي في وقت التشغيل وتلويث سجل الأخطاء.

4. **تقليل انفجار انتهاء المهلة (`Client.Timeout`) ضد الأهداف أحادية الخيط (~70 خطأً في `b002` و`b005`):**
   - مراجعة معاملات التزامن والمهلة (`-c`, `-bs`, `-timeout`, `-retries`) في `core/nuclei_execution_engine.py` بحيث لا يُسقط هدف Node.js مثل `juice-shop` طلبات القوالب متعددة المسارات (`phpinfo-files.yaml`, `laravel-env.yaml`, `jellyfin-default-login.yaml`) مع **إبقاء كامل تغطية القوالب دون نقصان**.

**التحقق والتوثيق للمرحلة 2b:**
- اختبارات وحدة لـ `precomputed_stat_map`، واكتشاف التلاعب (`PlanIntegrityError`)، ومعالجة `helpers/` و`global-matchers`، وإعادة إنتاج `b008`، وفلترة المنافذ/المضيفين الثابتة.
- مستند التوثيق: `docs/DEVELOPMENT_LOG_PHASE2B_PARTIAL_SUCCESS_AND_BINDMOUNT.md`.
- اختبار يدوي على `http://juice-shop:3000`: يُتوقع انتهاء Nuclei بحالة **`completed`** (وليس `partial`) مع ~0 قوالب غير مثبتة وفجوة ما قبل الدفعة الأولى **< دقيقة واحدة**.

---

## 3) المرحلة 3 — تعظيم تغطية Nuclei من مخرجات الأدوات السابقة (`Wapiti` / `OpenAPI` / `Kiterunner` / `HTTPX` / `SPA`)

### المهمة 3.1 — الحفاظ على مواصفات OpenAPI/Swagger وتغذية DAST بها
**السبب الجذري المكتشف في الكود:**
- الدالة `discover_in_scope_openapi_spec_for_origin` في `core/stage3_vulnerabilities.py:3912-3957` تنجح فعلياً في اكتشاف `swagger.json` على `juice-shop` (`outcome=spec_discovered`) وتكتبه إلى `wapiti_swagger_{idx}.json`.
- **لكن الأسطر `4017–4019` في `core/stage3_vulnerabilities.py` تقوم بحذف الملف فوراً (`os.remove(swagger_spec_file)`) بعد انتهاء Wapiti** قبل أن تستفيد منه أداة Nuclei إطلاقاً!
- ونتيجةً لذلك، أخرج `wapiti_discovered_inputs.json` خمسة مسارات فقط دون معاملات Query ← حُجب **`201 / 244`** قالب DAST (`dast_missing_query_parameters`).

**التعديلات الدقيقة المطلوبة:**
1. **`core/stage3_vulnerabilities.py` (الأسطر `4017–4019`):**
   - عدم حذف `wapiti_swagger_{idx}.json`؛ الاحتفاظ بنسخة نظيفة ومنقحة داخل النطاق في `session_dir/discovered_openapi_specs/` (أو إبقاء الملف نفسه) وتسجيل مساره في `wapiti_metadata.json` و`wapiti_discovered_inputs.json`.
2. **`core/dast_readiness.py`** (`DastInputCollector`, الأسطر `546–1120`) و**`core/sequential_execution_planner.py`** (`SequentialAssetInventory`, الأسطر `747–1470`):
   - تحليل ملفات OpenAPI 2.0 / 3.x المحفوظة (`wapiti_swagger_*.json`) **بصرامة داخل النطاق المصرح به فقط** لتوليد سجلات `DastInputRecord` مكتملة تتضمن:
     - معاملات `query` بقيم تجريبية واقعية مطابقة للنوع (`string` / `integer` / `boolean`).
     - معاملات `path`.
     - أجسام `JSON request body` للطلبات المسموحة.
     - أساليب HTTP (`GET`, `POST`, وغيرها وفق سياسة الأمان).
     - تنقية وحجب أي بيانات أو معاملات حساسة.
   - دمج المسارات ذات المعاملات والنماذج من `wapiti_discovered_inputs.json` و`api_endpoints.json` (`Kiterunner`) ومسارات SPA/JS الآمنة المكتشفة أثناء الزحف (بما في ذلك روابط ملفات JS/HTML داخل النطاق).
   - تمرير الترويسات والكوكيز غير الحساسة ضمن النطاق عند السماح بذلك، مع الحفاظ التام على سياسة تنقيح الأسرار.

**الأثر المتوقع:** فتح جزء كبير من الـ **`201` قالب DAST المحجوبة** على `juice-shop` (وعلى `skyway-trave.onrender.com` حيث يوجد `wapiti_swagger_1.json` بحجم 30KB!) مما يفعّل فحوص SQLi/XSS/IDOR/LFI/SSTI الحقيقية.

---

### المهمة 3.2 — إزالة تكرار `Mirror Origins` بشكل محافظ (للأهداف الخارجية متعددة المنافذ)
**المشكلة:** على `skyway-trave.onrender.com` ضاعفت 4 أصول (`http:80`, `https:443`, `http:8080`, `https:8443`) الـ `8,264` قالب HTTP إلى `33,056` زوجاً (44,433 إجمالاً) رغم أن بعضها مجرد تحويل 301 أو مرآة مطابقة تماماً.

**التعديلات الدقيقة المطلوبة (في `core/sequential_execution_planner.py` / `core/stage3_vulnerabilities.py`):**
- إزالة التكرار **فقط عند الإثبات القاطع للتطابق**:
  - (أ) أصول تحويل خالصة (`301`/`302`/`308` تُحوّل مباشرة إلى أصل قياسي مشمول أصلاً على نفس المضيف).
  - (ب) أصول مرآة مثبتة بتطابق (رمز الحالة + العنوان + بصمة المحتوى المطبّعة + ترويسات `Server`/التقنيات) عبر **مسارين فحص على الأقل**.
- إبقاء **جميع المنافذ والأصول** للقوالب الخاصة بالبروتوكول أو المنفذ (`SSL/TLS`, `Network`, اللوحات المرتبطة بمنفذ).
- تسجيل كل أصل مكرر مستبعد بشفافية كاملة في `nuclei_metadata.json` و`execution_manifest.json` تحت `deduplicated_mirror_origins`. يُمنع دمج أي تطبيقات أو vhosts مختلفة.

---

### المهمة 3.3 — مراجعة الحجب المبالغ فيه في `core/auth_vars_readiness.py`
**الوضع الحالي على `juice-shop`:** `safety_policy_restricted = 1,511` قالباً، تشمل:
- `operational_policy_time_delay_payload`: **`275` قالباً** (كثير منها قوالب كشف Blind SQLi/RCE قياسية تستخدم تأخيراً محدوداً مثل `sleep(5)` / `pg_sleep(6)` / `WAITFOR DELAY`).
- `operational_policy_unresolved_active_safety`: **`471` قالباً** (الأسطر `1488–1499`: تحجب أي قالب يحمل وسوم `rce/ssti/file-upload/deserialization/...` يرسل `POST body` غير فارغ حتى لو كان فحص كشف قرائياً غير تخريبي مثل `{{7*7}}` أو إثبات رياضي بريء).

**التعديلات الدقيقة المطلوبة:**
- فحص عينات حقيقية من الـ `275` قالب `time_delay_payload` والـ `471` قالب `unresolved_active_safety` من الكتالوج الحي.
- الفصل الدقيق بين:
  - **أفعال تخريبية/ضارة تبقى محجوبة دائماً:** `dos`, `bruteforce`, `DELETE/DROP/INSERT/UPDATE`, رفع `webshell`, `reverse shell`, تعديل/حذف الملفات أو الحالة.
  - **قوالب كشف آمنة غير تخريبية:** فحوص تأخير زمني محدودة وقصيرة (`<= 10s`)، وفحوص SSTI/انعكاس رياضية بريئة (`7*7`)، وطلبات POST قرائية لا تحتوي أي توقيع تعديل حالة أو تنفيذ أوامر أو كتابة ملفات.
- إظهار تمييز واضح في التقارير بين سياسة **المختبر المحلي (`local_lab`)** و**الهدف الخارجي (`public`)** مع توثيق الأعداد الدقيقة ومبررات كل فئة لرسالة التخرج.

---

### المهمة 3.4 — ترتيب أولوية تنفيذ الدفعات (بدون حذف أي قالب)
في `core/sequential_execution_planner.py`: ترتيب مجموعات ودفعات التنفيذ كالتالي:
1. قوالب **DAST** (على نقاط النهاية ذات المعاملات من Wapiti/OpenAPI/Kiterunner).
2. قوالب التقنيات المطابقة لما اكتشفته `HTTPX` / `Wapiti` / بصمات التقنيات.
3. الأعلى خطورة أولاً (`critical` → `high` → `medium` → `low` → `info`).

**الضمان:** **100% من القوالب المؤهلة المخططة تستمر في التنفيذ**؛ التغيير في الترتيب فقط لضمان ظهور الثغرات الحرجة مبكراً.

**التحقق والتوثيق للمرحلة 3:**
- اختبارات وحدة شاملة لتحليل OpenAPI وتوليد مدخلات DAST، وإزالة تكرار `Mirror Origins` (حالات إيجابية وسلبية)، وحدود سياسة السلامة المعدلة في `auth_vars_readiness` (مع إثبات بقاء الحمولات التخريبية محجوبة تماماً)، وترتيب أولوية الدفعات.
- مستند التوثيق: `docs/DEVELOPMENT_LOG_PHASE3_MAX_COVERAGE_AND_DAST.md`.

---

## 4) المرحلة 4 — القضاء على النتائج الكاذبة (`LDAP Injection` والتحقق النشط من الحقن)

**السبب الجذري الجنائي من `scans/scan_20261217_154820_1e2be1_skyway-trave.onrender.com/wapiti_findings.json`:**
1. **النتيجة الكاذبة 1:** `GET /api/v1/flights?id=%2A%29%29%00nosuchvalue` أرجع `HTTP 500 JSON` يحتوي `sqlite3.ProgrammingError: the query contains a null character` + Python Traceback، فأكده `core/injection_verifier.py` كثغرة **LDAP Injection** لأن:
   - السطر `464` (`has_real_engine_error(corpus)`) لا يفلتر حسب عائلة الثغرة `cov_family`، فاعتبر خطأ SQLite/Python إثباتاً لثغرة LDAP!
   - السطر `597` (`if attack_status >= 500 and 200 <= clean_status < 500:`) يؤكد أي `HTTP 500` بشكل أعمى دون اختبار شاهد محايد (`%00` أو قيمة بنوع خاطئ).
2. **النتيجة الكاذبة 2:** `GET /.git/config?%2A%29%29%00nosuchvalue` أرجع ملف `.git/config` الثابت (`200 text/plain`) وصُنّف خطأً كـ LDAP Injection.

**التعديلات الدقيقة المطلوبة في `core/injection_verifier.py`:**
1. **جعل `has_real_engine_error(text, expected_family=None)` صارمة حسب العائلة:**
   - وسم كل نمط في `REAL_ENGINE_ERROR_PATTERNS` (و`is_real_database_error`) بعائلته (`sql_injection`, `ldap_injection`, `file_inclusion`, `command_execution`, `ssti`, `runtime_generic`).
   - يُمنع منعاً باتاً تأكيد `ldap_injection` من أخطاء SQL/SQLite/PostgreSQL/MySQL أو من Traceback عام لـ Python/Java.
2. **كاشف التناقض بين العائلات (`cross_family_error_contradiction`):**
   - إذا ادّعت النتيجة `ldap_injection` (أو `ssti` / `command_execution`) وأظهرت الاستجابة خطأ قاعدة بيانات صريحاً (مثل `sqlite3.ProgrammingError: the query contains a null character`) دون أي مؤشر LDAP، تُستبعد النتيجة الكاذبة بسبب عربي واضح (مع إمكانية تدوين ملاحظة بأن الخلفية SQL/SQLite ترفض المحارف الصفرية).
3. **تشديد قاعدة `HTTP 500` العمياء (السطر `597`):**
   - قبل تأكيد `confirmed_http500_anomaly`، إرسال شواهد تحكم محايدة (شاهد نوع خاطئ + شاهد `null-byte` بريء `ys_null%00canary` عندما تحتوي حمولة الهجوم على `%00`).
   - إذا أعاد الشاهد نفس `HTTP 500` أو نفس الخطأ، تُستبعد كـ `generic_http500_input_error` (ليست ثغرة حقن مثبتة).
   - بالنسبة لـ `ldap_injection` تحديداً: لا تُؤكد أبداً من `HTTP 500` عام بدون توقيع محرك LDAP حقيقي أو فارق منطقي خاص بـ LDAP (`*(objectClass=*)` مقابل `*(objectClass=nonexistent)`).
4. **حارس الموارد الثابتة (`Static-file / non-executable resource guard`):**
   - كشف الملفات الثابتة وملفات الإعداد (`text/plain`, `.git/`, `.env`, `.css`, `.js`, الصور) حيث لا يؤدي إرفاق `query string` إلى أي تغيّر حقيقي في بنية المحتوى.

**التحقق والتوثيق للمرحلة 4:**
- اختبارات وحدة تعيد تشغيل حالتي `skyway-trave.onrender.com` بالضبط (يجب استبعادهما)، بالإضافة إلى ضوابط إيجابية (أخطاء OpenLDAP/Active Directory حقيقية، أخطاء SQLi حقيقية، DOM XSS حقيقي، فوارق منطقية عمياء حقيقية — يجب بقاؤها مؤكدة).
- مستند التوثيق: `docs/DEVELOPMENT_LOG_PHASE4_FALSE_POSITIVE_FIXES.md`.

---

## 5) ملاحظات البيئة وتجنّب العثرات (لجلسة التنفيذ الجديدة)

- **الصدفة (Shell):** Windows PowerShell 5.1 — لا تستخدم `&&` أو `||`؛ استخدم `;` وتحقق من `$LASTEXITCODE`. لأوامر Python المضمّنة متعددة الأسطر استخدم صيغة `@' ... '@ | python -`.
- **تشغيل الاختبارات:** استخدم `python -m pytest` وليس `pytest` مباشرة.
- **Node/npm على المضيف:** `C:\nodejs\node-v22.11.0-win-x64\npm.cmd` (أضف `C:\nodejs\node-v22.11.0-win-x64` إلى بداية `$env:Path`).
- **إعادة تحميل الخدمات في Docker:**
  - `yemenscan_prod-web-1` يعيد التحميل تلقائياً (`uvicorn --reload`).
  - `yemenscan_prod-worker-1` (**Celery**) **لا** يعيد التحميل تلقائياً — بعد أي تعديل على كود Python الخلفي:
    ```powershell
    docker exec yemenscan_prod-worker-1 celery -A core.celery_app inspect active --timeout 5
    docker restart yemenscan_prod-worker-1
    ```
- **مسار الكاش القابل للكتابة:** `./storage` مركب للقراءة فقط (`:ro`) داخل Docker؛ الكاش القابل للكتابة موجود في `NUCLEI_CACHE_DIR` (`scans/.nuclei_cache`).
- **اختبارات بها انحرافات قديمة معروفة قبل هذه المراحل (لا تخلط بينها وبين التراجعات الجديدة):**
  - `tests/test_dast_readiness.py::test_07_real_catalog_244_dast_readiness_sequential_and_independent` (`201 vs 200` في الكتالوج الحي).
  - `tests/test_phase733_sequential_integration.py`: 7 اختبارات تعتمد على `_make_sqlite_db()` تفشل على SQLite بسبب عمود `ARRAY` الخاص بـ PostgreSQL؛ والأخرى بها انحرافات سابقة في `test_06` (`egress_network` مقابل `lab_network`)، `test_08` (`timeout_seconds`: `10 == 15`)، و`test_11` (نقص `planning_metrics` في `fake_plan`).

---

## 6) ترتيب التنفيذ المقترح

1. **المرحلة 2b** (فجوة الـ 11m 48s + `partial_success` / `b008` / `helpers/` / `global-matchers` / المنافذ والمضيفين الثابتة) + توثيقها + نقطة تحقق يدوي على `http://juice-shop:3000`.
2. **المرحلة 3** (حفظ وتغذية `OpenAPI/Swagger` و`Wapiti` ← `DAST` + إزالة تكرار `Mirror Origins` + مراجعة `auth_vars_readiness` + أولوية الدفعات) + توثيقها + نقطة تحقق يدوي.
3. **المرحلة 4** (إصلاح `LDAP Injection` والنتائج الكاذبة في `core/injection_verifier.py`) + توثيقها + اختبار شامل ضد `skyway-trave.onrender.com` و`juice-shop`.

---

## 7) نص جاهز للنسخ في نافذة المحادثة الجديدة (Starter Prompt)

```text
اقرأ ملف خطة التنفيذ الكاملة: d:\yemenscan1\docs\EXECUTION_PLAN_STAGE2B_STAGE3_STAGE4.md
وملف التوثيق السابق: d:\yemenscan1\docs\DEVELOPMENT_LOG_PHASE1_2_LOCAL_TARGET_AND_NUCLEI_LATENCY.md

التزم بجميع المبادئ الهندسية الحاكمة في الخطة (أعلى تغطية شاملة ودقة ممكنة وليس السرعة على حساب التغطية، عدم إضعاف أي بوابة أمان أو SSRF أو Tamper Safety، توثيق كل مرحلة في ملف مستقل تحت docs/، واستخدام PowerShell 5.1 و `python -m pytest`).

ابدأ الآن بتنفيذ **المرحلة 2b** فقط بالكامل (المهمة 2b.1 إزالة فجوة الـ 11m 48s عبر تمرير `verified_stat_map`، والمهمة 2b.2 معالجة الـ 596 قالباً غير المثبتة في `b008`/`b009` و`helpers/` و`global-matchers` والمنافذ/المضيفين الثابتة وتقليل timeouts الهدف أحادي الخيط)، ثم شغّل الاختبارات، وأعد تشغيل `yemenscan_prod-worker-1` بعد التحقق من خلوّه، ووثّق النتيجة في `docs/DEVELOPMENT_LOG_PHASE2B_PARTIAL_SUCCESS_AND_BINDMOUNT.md`، وتوقف لأقوم بالاختبار اليدوي على `http://juice-shop:3000` قبل المرحلة 3.
```
