# سجل التطوير والتوثيق الهندسي — المرحلة 4 (`القضاء على النتائج الكاذبة في التحقق النشط من الحقن`)

**التاريخ:** 2026-12-22  
**المشروع:** YemScan (Attack Surface & Vulnerability Scanning Platform)  
**المرجع السابق:** [DEVELOPMENT_LOG_PHASE3_MAX_COVERAGE_AND_DAST.md](file:///d:/yemenscan1/docs/DEVELOPMENT_LOG_PHASE3_MAX_COVERAGE_AND_DAST.md)  
**خطة التنفيذ:** [EXECUTION_PLAN_STAGE2B_STAGE3_STAGE4.md](file:///d:/yemenscan1/docs/EXECUTION_PLAN_STAGE2B_STAGE3_STAGE4.md)  
**الجلسات المرجعية:** `scans/scan_20261217_154820_1e2be1_skyway-trave.onrender.com` و`scans/scan_20261221_195857_7f61c1_skyway-trave.onrender.com`

---

## 0) المبادئ الهندسية الحاكمة المحفوظة (بدون أي تنازل)

- **أعلى تغطية وأدق نتائج ممكنة (`Zero False Negatives`):** القضاء الصارم على النتائج الكاذبة دون إسقاط أي ثغرة حقيقية (SQLi، OpenLDAP/AD LDAPi، DOM XSS، CRLF، LFI، Command Injection، SSTI، Blind Time-Based، وكشف المعلومات مثل `/.git/config`).
- **بوابات الأمان المحفوظة بالكامل:**
  - `SSRF Protection` (`is_safe_host_or_ip` و`validate_redirect_hop`) في جميع شواهد التحكم المباشرة الجديدة بما فيها شواهد `HTTP 500` وفحوص الفارق المنطقي لـ `LDAP`.
  - `Egress Isolation` وحظر `-lfa` / `-allow-local-file-access`.
  - `Tamper Safety` وعدم إضعاف أي فحص سلامة.
  - **النشر الذري في قاعدة البيانات (`Atomic DB Publication`)**: لم يتغيّر مسار `AttemptResultPublisher.publish_atomic`.
- **التوافق الكامل مع Python 3.11 (داخل Docker) وWindows PowerShell 5.1.**

---

## 1) التحليل الجنائي للسبب الجذري (من الجلسات المرجعية لـ `skyway-trave.onrender.com`)

أظهر فحص مخرجات `wapiti_findings.json` و`unified_vulnerabilities.json` و`triage_suppressed.json` في الجلستين `scan_20261217_154820_1e2be1_skyway-trave.onrender.com` و`scan_20261221_195857_7f61c1_skyway-trave.onrender.com` السببين الجذريين التاليين:

1. **النتيجة الكاذبة 1 (`WAP-LDAP_INJ-B786`):**
   - الطلب: `GET /api/v1/flights?id=%2A%29%29%00nosuchvalue`
   - الاستجابة الفعلية: `HTTP 500 application/json` تحتوي:
     `{"error":"SQL syntax or execution error","query":"SELECT * FROM flights WHERE id = *))\u0000nosuchvalue","detail":"the query contains a null character","traceback":"... sqlite3.ProgrammingError: the query contains a null character"}`
   - في جلسة المرحلة 3 (`scan_20261221_195857_7f61c1`)، أُكّدت هذه النتيجة خطأً داخل `unified_vulnerabilities.json` بالوسم:
     `verification_status: "confirmed_error_proof"`, `verification_evidence: "Python Traceback"`.
   - **الأسباب الجذرية في `core/injection_verifier.py`:**
     - `has_real_engine_error(corpus)` لم تكن مقيّدة بعائلة الثغرة (`cov_family`)، فاعتبرت `Python Traceback` و`SQL Database Error` إثباتاً لثغرة **LDAP Injection**.
     - `is_real_database_error()` في `core/waf_false_positive_filter.py` كانت تغطي `sqlite3.operationalerror` دون `sqlite3.programmingerror`.
     - قاعدة `if attack_status >= 500 and 200 <= clean_status < 500:` كانت تؤكد أي `HTTP 500` بشكل أعمى (`confirmed_http500_anomaly`) دون اختبار شواهد تحكم محايدة (نوع خاطئ / `null-byte` بريء) ودون اشتراط إثبات خاص بـ LDAP.

2. **النتيجة الكاذبة 2 (`WAP-LDAP_INJ-DB44`):**
   - الطلب: `GET /.git/config?%2A%29%29%00nosuchvalue`
   - الاستجابة الفعلية: `HTTP 200 text/plain; charset=utf-8` تُعيد ملف إعداد Git الثابت `[core] repositoryformatversion = 0 ...`.
   - في `scan_20261221_153450_4a2e2d` (عند الإيقاف/الإنهاء بدون فحص شبكي `allow_network_probes=False`) مرّت كـ `candidate_offline_finalization` لأنها لم تُحرس كملف ثابت غير تنفيذي قبل بوابة الشبكة. وفي `scan_20261221_195857_7f61c1` استُبعدت فقط عبر `canary_dom_invariance_proof` بعد فحوص شبكية إضافية دون تصنيفها صراحةً كمورد ثابت غير تنفيذي.
   - في الوقت نفسه، يجب أن تبقى ثغرة كشف `/.git/config` الحقيقية (`git-config` / `Git Configuration - Detect`, `coverage_family: "exposed_configuration"` أو `information_disclosure`) سليمة **100%**.

---

## 2) التعديلات المعمارية المنفّذة

### 2.1 [waf_false_positive_filter.py](file:///d:/yemenscan1/core/waf_false_positive_filter.py)
- إضافة `r"sqlite3\.programmingerror"` إلى `REAL_DB_ERROR_PATTERNS` بجانب `r"sqlite3\.operationalerror"` لاعتبار أخطاء SQLite البرمجية (بما فيها رفض المحارف الصفرية `null character`) أخطاء قاعدة بيانات SQL حقيقية في كل خط المعالجة.

### 2.2 [injection_verifier.py](file:///d:/yemenscan1/core/injection_verifier.py)
1. **وسم أنماط أخطاء المحركات بالعائلة وتقييد `has_real_engine_error(text, expected_family=None)`:**
   - تحويل `REAL_ENGINE_ERROR_PATTERNS` إلى ثلاثيات `(regex, label, family)` تغطي: `sql_injection`، `ldap_injection`، `file_inclusion`، `command_execution`، `ssti`، `xml_external_entity`، و`runtime_generic`.
   - إضافة `_ALLOWED_ERROR_FAMILIES` بحيث يُمنع منعاً باتاً تأكيد `ldap_injection` من أي خطأ SQL/SQLite/PostgreSQL/MySQL/Oracle/MSSQL أو من `Traceback` عام لـ Python/Java/PHP.
   - إضافة أنماط LDAP دقيقة (`javax.naming.*`، `openldap`، `ldap_search()`/`ldap_bind()`، `ldap: error code \d+`، `invalid dn syntax`، `bad search filter`، `the distinguished name has an invalid syntax`، `the search filter is invalid`).
   - إضافة `_resolve_injection_family(finding)` لمعالجة نتائج Nuclei التي تحمل `coverage_family="safe_signature_based_checks"` (مثل `Error based SQL Injection`) وتمرير العائلة الصحيحة إلى جميع استدعاءات `has_real_engine_error(..., expected_family=cov_family or None)` في `corpus` و`benign_body` و`double_body` و`attack_body`.
   - الإبقاء على التوافق الخلفي الكامل عند `expected_family=None`.
2. **كاشف التناقض بين العائلات (`cross_family_error_contradiction`):**
   - إضافة `detect_cross_family_error_contradiction(expected_family, text)` و`_CROSS_FAMILY_CONTRADICTION_MAP`.
   - إذا ادّعت النتيجة عائلة مثل `ldap_injection` (أو `ssti`/`command_execution`) وأظهرت الاستجابة المخزّنة أو المباشرة خطأ محرك قاعدة بيانات صريحاً (مع تفضيل التسمية المحددة مثل `SQLite Database Error` ورصد رفض `Null-Byte`) دون أي مؤشر ينتمي للعائلة المدّعاة، تُستبعد النتيجة فوراً تحت `rule_gate="cross_family_error_contradiction"` بسبب عربي واضح ودقيق.
   - يعمل الكاشف في الوضعين **المتصل (`allow_network_probes=True`)** و**غير المتصل (`allow_network_probes=False`)**.
3. **تشديد قاعدة `HTTP 500` العمياء (`generic_http500_input_error`):**
   - إضافة `_build_param_probe_url()` و`_build_http500_control_urls()` لإرسال شواهد تحكم محايدة عبر نفس `probe_fn`/`probe_cache`:
     - شاهد نوع خاطئ بريء (`ys_type_ctrl_abcXYZ`).
     - شاهد محرف صفري بريء (`ys_null%00canary` بصيغة خام `raw_percent_encoded=True` لمنع الترميز المزدوج إلى `%2500`) عندما تحتوي الحمولة أو السياق على `%00` / `\x00` / `\u0000`.
   - إذا أعاد الشاهد البريء أو أي شاهد تحكم نفس `HTTP 500` (أو خطأ `>= 400` ببنية مطابقة `>= 0.92`)، تُستبعد النتيجة تحت `rule_gate="generic_http500_input_error"`.
   - بالنسبة لـ `ldap_injection` تحديداً: لا تُؤكَّد أبداً من `HTTP 500` عام دون توقيع محرك LDAP حقيقي أو نجاح الفارق المنطقي الخاص بـ LDAP (`_verify_ldap_boolean_differential`: `*(objectClass=*)` مقابل `*(objectClass=nonexistent)`).
4. **حارس الموارد الثابتة غير التنفيذية (`static_non_executable_resource_guard`):**
   - كشف ملفات VCS والإعدادات (`/.git/`, `/.svn/`, `/.hg/`, `/.bzr/`, `.env`, `.env.*`, `.htaccess`, `robots.txt`, `security.txt`, إلخ)، والأصول الثابتة (`.css`, `.map`, الصور، الخطوط، الوسائط)، وملفات السكربت/النصوص الثابتة (`.js`, `text/plain`) التي لا يؤدي إرفاق `query string` إليها إلى تنفيذ استعلام خلفي.
   - يعمل الحارس **قبل** بوابة الشبكة (يعمل أيضاً offline) و**بعد** فحص التطابق المباشر (`is_dom_invariant`) لأي مسار ثابت غير مميّز بالامتداد.
   - يستثني الحارس صراحةً حالات `CRLF` المثبتة (`confirmed_crlf`) و`DOM XSS` المثبتة واستجابات `>= 500`؛ كما أن نتائج غير الحقن (`Information Disclosure` / `Exposed Configuration`) لا تدخل `verify_single_injection_finding` إطلاقاً وتبقى محفوظة **100%**.

### 2.3 [stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)
- داخل `unify_and_save_vulnerabilities()` (دون المساس بالنشر الذري في قاعدة البيانات):
  - حساب `injection_suppressed_by_gate` لتجميع عدد المستبعدات حسب كل `rule_gate`.
  - توسيع الملخص العربي `summary_ar` ليعرض البوابات الفعلية وأعدادها (تناقض محرك الخطأ بين العائلات، خطأ HTTP 500 عام في معالجة المدخلات، مورد ثابت غير تنفيذي، نقاط إعادة توجيه 301/308، تطابق بنية DOM، إلخ).
  - حفظ `"suppressed_false_positives"` و`"injection_suppressed_by_gate"` في `triage_suppressed.json` مع الإبقاء التام على جميع المفاتيح السابقة (`suppressed_count`, `suppressed_items`, `waf_suppressed_items`, `injection_suppressed_items`, إلخ).

---

## 3) جدول المقارنة — قبل / بعد لحالات `skyway-trave.onrender.com`

| الحالة / الرابط | قبل المرحلة 4 | بعد المرحلة 4 | `rule_gate` / `verification_status` |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/flights?id=%2A%29%29%00nosuchvalue` (`LDAP Injection` — استجابة `500` + `sqlite3.ProgrammingError: the query contains a null character`) | **مؤكدة خطأً (False Positive)** كـ `CRITICAL LDAP Injection` (`confirmed_error_proof / Python Traceback`) | **مستبعدة بدقة** (online وoffline) مع سبب عربي يوضح أنها `SQLite Database Error` (رفض `Null-Byte`) وليست LDAP | `rule_gate="cross_family_error_contradiction"` |
| `GET /api/v1/flights?id=%2A%29%29%00nosuchvalue` (`LDAP Injection` — استجابة `500` عامة بلا نص خطأ محرك) | **مؤكدة خطأً** عبر قاعدة `HTTP 500` العمياء (`confirmed_http500_anomaly`) | **مستبعدة بدقة** عبر شاهد `ys_null%00canary` الخام / اشتراط توقيع LDAP أو فارق `objectClass` | `rule_gate="generic_http500_input_error"` |
| `GET /.git/config?%2A%29%29%00nosuchvalue` (`LDAP Injection` — `200 text/plain`) | كانت تمرّ offline كـ `candidate_offline_finalization` أو تُصنّف كـ `DOM Invariance` فقط | **مستبعدة مباشرةً** (online وoffline) كمورد ثابت غير تنفيذي | `rule_gate="static_non_executable_resource_guard"` |
| `GET /.git/config` (`Git Configuration - Detect` / `Information Disclosure`, `MEDIUM`) | محفوظة | **محفوظة 100% دون أي تأثر** | لم تدخل حارس الحقن (غير حقنية) |
| `GET /api/v1/flights?id=1'` (`Error based SQL Injection` — `coverage_family="safe_signature_based_checks"`) | مؤكدة (`SQL Database Error`) | **محفوظة ومؤكدة 100%** بدقة أدق (`SQLite Database Error`) | `confirmed_error_proof` |
| `GET /brochures?file=.../etc/passwd` (`LFI`) و`GET /search` / `GET /support` (`DOM XSS`) | مؤكدة | **محفوظة ومؤكدة 100%** | `confirmed_error_proof` / `confirmed_dom_xss` |

---

## 4) الضوابط الإيجابية (`Positive Controls`) — ضمان عدم وجود `False Negatives`

| نوع الثغرة الحقيقية | الدليل / السيناريو المختبَر | النتيجة بعد المرحلة 4 |
| :--- | :--- | :--- |
| **OpenLDAP / Active Directory / JNDI LDAP Injection** | `OpenLDAP: Invalid DN syntax`، `The distinguished name has an invalid syntax`، `javax.naming.NameNotFoundException`، `Bad search filter`، `ldap_search()` | مؤكدة `confirmed_error_proof` |
| **LDAP Boolean Differential** | `*(objectClass=*)` يُعيد سجلات دليل مقابل `*(objectClass=nonexistent)` بلا نتائج (حتى لو أعاد `%2A%29%29%00` حالة `500`) | مؤكدة `confirmed_ldap_boolean_differential` |
| **SQL Injection (Error-Based)** | `sqlite3.OperationalError`، `sqlite3.ProgrammingError`، `pg_query()`، `You have an error in your SQL syntax`، ونتائج Nuclei (`safe_signature_based_checks`) | مؤكدة `confirmed_error_proof` |
| **SQL Injection (HTTP 500 Anomaly)** | `id=1'` يُعيد `500` بينما الشواهد المحايدة (`ys_type_ctrl_abcXYZ`) تُعيد `200` | مؤكدة `confirmed_http500_anomaly` |
| **DOM / Reflected XSS** | `<script>alert(1)</script>` منعكس غير مُرمّز في الـ DOM | مؤكدة `confirmed_dom_xss` |
| **CRLF Injection** | ترويسة `Set-Cookie: wapiti=1` محقونة فعلياً | مؤكدة `confirmed_crlf` |
| **Blind Time-Based SQLi** | `timesql` على `200 OK` بنفس الـ DOM | محفوظة `candidate_time_based` |
| **LFI / Command Execution** | `root:x:0:0:root:` (حتى مع `text/plain`) و`uid=33(www-data) gid=33(www-data)` | مؤكدة `confirmed_error_proof` |
| **Information Disclosure / Exposed Config** | `Git Configuration - Detect` على `/.git/config` | محفوظة 100% دون أي مساس |
| **مرشّح غامض في وضع Offline** | `/api/items?id=...` (`200 text/html` بدون خطأ أو دليل ثابت) مع `allow_network_probes=False` | محفوظ `candidate_offline_finalization` (صفر طلبات شبكية) |

---

## 5) نتائج الاختبارات الآلية والتحقق من Docker

### 5.1 الاختبارات الآلية (`python -m pytest`)
| حزمة الاختبارات | النتيجة | ملاحظات |
| :--- | :---: | :--- |
| [test_stage4_false_positive_fixes.py](file:///d:/yemenscan1/tests/test_stage4_false_positive_fixes.py) | **`15 / 15` passed** (`5.17s`) | يغطي إعادة إنتاج حالتي `skyway-trave.onrender.com` (online/offline/live-only)، وتقييد `has_real_engine_error`، وكاشف التناقض بين العائلات، وشاهد `ys_null%00canary` الخام، وشرط الفارق المنطقي لـ LDAP، وحارس الموارد الثابتة، وشفافية `triage_suppressed.json`، وجميع الضوابط الإيجابية |
| `test_four_layer_verification.py` + `test_waf_circuit_breaker.py` + `test_terminal_state_and_cancel_publication.py` + `test_stage3_max_coverage_and_dast.py` + `test_task02_f08_f11_corrective.py` | **`71 / 72` passed** (`7m 07s`) | نجاح كامل لجميع اختبارات التحقق رباعي الطبقات، وWAF، والحالات النهائية والنشر الذري، والمرحلة 3. الإخفاق الوحيد غير المرتبط بتعديلات المرحلة 4 هو `test_f08_07_real_celery_prefork_soft_timeout_integration` الذي انتهى بـ `TimeLimitExceeded(12)` داخل حاوية prefork تجريبية معزولة (`tests/_celery_f08_worker.py` لا يستورد `injection_verifier.py` أو `waf_false_positive_filter.py` أصلاً — تعثر في مهلة `12s` الثابتة أثناء تشغيل الحاوية على Windows bind-mount؛ حتى عند إعادة تشغيله منفرداً استغرق `35.92s` وتوقف بنفس `TimeLimitExceeded(12)`). |

### 5.2 التحقق وإعادة التشغيل الآمن في Docker (Python 3.11)
1. **التحقق قبل إعادة التشغيل:**  
   `docker exec yemenscan_prod-worker-1 celery -A core.celery_app inspect active --timeout 5`  
   ← `celery@8a749df650b0: OK -> - empty -` (خلوّ تام من أي فحص نشط).
2. **إعادة تشغيل العامل والتحقق:**  
   `docker restart yemenscan_prod-worker-1`  
   - `celery -A core.celery_app inspect ping --timeout 10` ← `celery@8a749df650b0: OK / pong (1 node online)`.
   - اختبار الدخان داخل الحاوية (Python 3.11):  
     `WORKER_STAGE4_SMOKE_OK ldap_lbl=OpenLDAP Engine Error cross_family_error_contradiction static_non_executable_resource_guard True`
3. **سلامة خدمة الويب والحاويات:**  
   - `yemenscan_prod-web-1`: `Up 5 hours` واستجابت `http://localhost:8000/` بـ `WEB_STATUS=200`.
   - `yemenscan_prod-db-1`: `healthy` | `yemenscan_prod-redis-1`: `healthy`.

---

## 6) نقطة التوقف للاختبار اليدوي النهائي الشامل

النظام جاهز الآن لإجراء الاختبار اليدوي النهائي الشامل على الهدفين:
1. **`https://skyway-trave.onrender.com`:**
   - التأكد من **اختفاء** حالتَي `LDAP Injection` الكاذبتين (`/api/v1/flights` و`/.git/config`) من `unified_vulnerabilities.json` وواجهة النتائج.
   - التأكد من **ظهورهما** في `triage_suppressed.json` تحت `injection_suppressed_by_gate` (`cross_family_error_contradiction` و`static_non_executable_resource_guard`) وبأسبابهما العربية الدقيقة داخل `summary_ar` و`suppressed_false_positives`.
   - التأكد من **بقاء** جميع الثغرات الحقيقية (`Error based SQL Injection`، `Git Configuration - Detect` على `/.git/config`، `LFI`، `DOM XSS`، `Exposed JSON Configuration Files`).
2. **`http://juice-shop:3000`:**
   - التأكد من استمرار اكتشاف جميع الثغرات الحقيقية دون أي `False Negatives` أو تراجع في `Stage Timeline` أو التوحيد والنشر الذري.
