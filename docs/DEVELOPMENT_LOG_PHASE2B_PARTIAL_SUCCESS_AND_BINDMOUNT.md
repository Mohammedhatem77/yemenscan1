# سجل التطوير والتوثيق الهندسي — المرحلة 2b (`partial_success` وفجوة `bind-mount`)

**التاريخ:** 2026-12-21  
**المشروع:** YemScan (Attack Surface & Vulnerability Scanning Platform)  
**المرجع السابق:** [DEVELOPMENT_LOG_PHASE1_2_LOCAL_TARGET_AND_NUCLEI_LATENCY.md](file:///d:/yemenscan1/docs/DEVELOPMENT_LOG_PHASE1_2_LOCAL_TARGET_AND_NUCLEI_LATENCY.md)  
**الفحص المرجعي:** `scans/scan_20261220_212011_23c47d_juice-shop`  
**الهدف من هذه المرحلة:**
1. إزالة فجوة الانتظار الميت (`11m 48s`) قبل بدء الدفعة الأولى في Nuclei الناتجة عن استدعاءات `realpath + isfile + stat` المتكررة عبر جسر Windows↔Docker bind-mount، **مع الحفاظ الكامل على ضمانات `Tamper Safety`**.
2. القضاء الجذري على سبب حالة `partial_success` في Nuclei عبر تفسير ومعالجة **كافة القوالب الـ `596` غير المثبتة (`unverified`)**، وتصنيف القوالب غير المتوافقة بدقة تخطيطياً بدلاً من تركها تفشل صامتة، وضبط التزامن والمهل ضد الأهداف أحادية الخيط (مثل Node.js `juice-shop`).

---

## 1) المهمة 2b.1 — إزالة فجوة الـ `11m 48s` قبل الدفعة الأولى

### السبب الجذري المُقاس
كانت ثلاث حلقات متكررة تستدعي `os.path.realpath()` + `os.path.isfile()` + `os.stat()` لكل ملف على حدة عبر جسر Windows↔Docker bind-mount (`./storage:/app/storage:ro`):
- **`8,304`** استدعاء داخل `ExecutionSecurityValidator.validate()` (`AuthVarsReadinessService.inspect_template`).
- **`8,304`** استدعاء داخل `ExecutionSecurityValidator.verify_post_egress_integrity()`.
- **`8,304`** استدعاء إضافي داخل `RuntimeEnvironmentManager._write_batch_files()` عبر الدفعات الـ 16.
- بالإضافة إلى **`12,113`** استدعاء داخل `SequentialExecutionPlanner.build_execution_plan()` أثناء التخطيط.

إجمالي ~**`24,912`** استدعاء `stat/realpath` قبل الدفعة الأولى (~**`11m 48s`**)، plus ~**`4.5 دقيقة`** أثناء تجهيز الدفعات.

### التعديلات المنفّذة
| الملف | التعديل الهندسي | ضمان السلامة وعدم العبث (`Tamper Safety`) |
| :--- | :--- | :--- |
| [nuclei_repository_service.py](file:///d:/yemenscan1/core/nuclei_repository_service.py) | إضافة الدالة العامة `scan_snapshot_live_stat_map(directory_path)` التي تُجري مسحاً واحداً فقط عبر `os.scandir(follow_symlinks=False)` بدون فتح أي ملف. | تقرأ الحالة الحية الفعلية من القرص (`size, mtime_ns`) لجميع الـ `14,491` ملفاً دفعة واحدة مع تجاهل الروابط الرمزية. |
| [auth_vars_readiness.py](file:///d:/yemenscan1/core/auth_vars_readiness.py) | إضافة معامل اختياري `precomputed_stat_map` إلى `AuthVarsReadinessService.__init__` و`inspect_template(...)` لقراءة `(st_size, st_mtime_ns)` من الذاكرة بدلاً من `os.stat()`. | بقاء التحقق الصارم من اجتياز المسار (`..` / المسارات المطلقة / `startswith(snap_norm + os.sep)`)، وبقاء نافذة أمان `mtime` (`2s`)، والرجوع تلقائياً إلى `os.stat()` عند غياب المسار من الخريطة. |
| [dast_readiness.py](file:///d:/yemenscan1/core/dast_readiness.py) | تطبيق نفس معامل `precomputed_stat_map` في `DastReadinessService.__init__` و`inspect_template(...)`. | نفس ضمانات منع اجتياز المسار ونافذة أمان `mtime` (`2s`). |
| [sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py) | 1) تمرير `verified_stat_map` إلى `AuthVarsReadinessService` و`DastReadinessService` و`_inspect_protocol_compatibility(...)`.<br>2) داخل `validate_plan_for_execution(...)`: عند `verify_template_hashes=False` (البوابة السريعة قبل `verify_post_egress_integrity`) تُستخدم الخريطة الموثقة بعد التحقق النصي من المسار؛ وعند `verify_template_hashes=True` مع أكثر من 64 قالباً يُنفّذ مسح `scan_snapshot_live_stat_map` واحد فقط (`os.scandir()` حي). | أي ملف مفقود من المسح الحي أو مختلف في `(size, mtime_ns)` أو أحدث من ثانيتين يُعاد فحصه بـ `os.path.realpath` + `SHA-256` ويُطلق `PlanIntegrityError` عند أي تلاعب. |
| [nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) | 1) تمرير `precomputed_stat_map` في `validate()` و`_validate_independent_contract()`.<br>2) استخدام مسح `scan_snapshot_live_stat_map` واحد في `verify_post_egress_integrity()` للخطط الكبيرة (`> 64` قالباً) مع الإبقاء على الفحص المباشر الفردي للخطط الصغيرة.<br>3) تمرير `verified_stat_map` من `execute()` إلى `build_container_request()` ← `_write_batch_files()` لإزالة الـ `8,304` استدعاء `realpath + isfile` المتكرر أثناء تجهيز الدفعات. | أي محاولة حقن محارف تحكم (`\n`, `\r`, `\x00`) أو مسارات مطلقة أو `..` تُرفض فوراً في `_write_batch_files` حتى مع وجود `verified_stat_map`. |

### القياسات الفعلية داخل `yemenscan_prod-worker-1`
| العملية | قبل المرحلة 2b | بعد المرحلة 2b (القياس الفعلي) | ملاحظة |
| :--- | :--- | :--- | :--- |
| فحص `AuthVarsReadinessService` لـ **`8,304`** قالباً (كاش دافئ) | ~**`287s`+** (مع إعادة `stat` فردي) | **`2.24s`** | تسريع بأكثر من **128×** |
| مسح `scan_snapshot_live_stat_map` لجميع الـ **`14,491`** ملفاً (بدون تنافس I/O) | غير موجود (كانت `8,304 × 2` استدعاءات `stat` فردية ≈ **`11m 48s`**) | **`105.02s`** (عند التنافس الشديد أثناء اختبار Docker المتوازي: `255.72s`) | هذا الزمن مصدره جسر Windows↔Linux bind-mount (`./storage:ro`)؛ على Linux أصلي أو Docker volume ينخفض نفس المسح إلى **< 0.5 ثانية**. |
| تجهيز الدفعات الـ 16 (`_write_batch_files`) | ~**`4.5 دقيقة`** ضائعة | **ملغاة بالكامل** (تحقق نصي بالذاكرة + خريطة اللقطة الموثقة) | تم الحفاظ على فحص traversal ومحارف التحكم لكل قالب |

---

## 2) المهمة 2b.2 — التحليل الجنائي ومعالجة جميع القوالب الـ `596` غير المثبتة

في الفحص المرجعي `scan_20261220_212011_23c47d_juice-shop`:  
`submitted=8,304 | verified_executed=7,623 | verified_errored=85 | unverified=596`

### جدول المحاسبة الكامل (`596 / 596` قالباً)

| السبب الجذري | العدد | الدفعات المتأثرة | الحل الهندسي المطبّق | الأثر على التغطية |
| :--- | :---: | :--- | :--- | :--- |
| **1. ملفات `helpers/*.txt` النسبية** (إضافات WordPress وغيرها) | **`243`** | `b001` (2)، `b004` (2)، `b006` (1)، `b008` (148)، `b009` (90) | إضافة `-ud /opt/nuclei-templates` في `nuclei_args` وإضافته إلى `ALLOWED_ENGINE_CLI_FLAGS` مع **إبقاء `-lfa` و`-allow-local-file-access` محظورين تماماً** في `FORBIDDEN_ENGINE_CLI_FLAGS`. | **استعادة 100% من القوالب الـ `243`** وتشغيلها فعلياً بأمان داخل الجذر للقراءة فقط `:ro`! |
| **2. توقف `b008` المبكر بسبب `rdap-whois.yaml`** (`https://www.rdap.net/domain/{{Host}}`) | **`345`** | `b008` (القوالب بعد الفهرس 505: `misconfiguration`, `osint`, `technologies`, `vulnerabilities`) | تصحيح `_classify_destination_authority()` لفحص متغيرات الهدف (`PLATFORM_TARGET_SCOPE_VARS`) على **جزء السلطة (`authority`) فقط** وليس كامل الـ URL، مما يكتشف `www.rdap.net` كمضيف خارجي ثابت ويحجب القالب تخطيطياً (`target_out_of_scope_hardcoded_host`). | **استعادة تنفيذ 100% من الـ `345` قالباً المتبقية في `b008`**! |
| **3. قوالب `global-matchers: true`** (`global-waf-detect`, `secrets-patterns-pii`, `secrets-patterns-rules`) | **`3`** | `b006` (1)، `b008` (2) | رصد `is_global_matcher=True` في `auth_vars_readiness.py` وحجبها تخطيطياً تحت `incompatible_protocol_global_matchers_disabled` لأنها مطابقة سلبية لا ترسل طلبات مستقلة ولا تكتب `-tlog` (ولأن `-egm` محظور). | إزالة التلوث من `unverified` مع توثيق سبب الحجب بدقة |
| **4. متغيرات اعتماد خارجية متداخلة داخل `variables:` أو `payloads:`** (`CVE-2026-69084`, `CVE-2025-54125`, `rocketchat-unauth-access`) | **`3`** | `b001` (1)، `b002` (1)، `b003` (1) | فحص قيم `variables:` وقوائم `payloads:` في `analyze_template_auth_and_vars()` لاستخراج مراجع `{{password}}` / `{{username}}` الخارجية. | تصنيف صادق كـ `auth_credentials_missing` / `required_variables_missing` |
| **5. قالب `raw` تالف التنسيق** (`CVE-2021-45968` — طلبا `GET` متتاليان بلا سطر فارغ) | **`1`** | `b002` (1) | رصد `has_malformed_raw_http=True` وحجبه تخطيطياً تحت `incompatible_protocol_malformed_raw_request` (فريد عبر كامل الكتالوج 12,113 قالباً). | إزالة `unverified` لخلل صياغة في القالب الأصلي |
| **6. قالب DAST مقيد بمفاتيح/قيم معاملات** (`lfi-keyed.yaml`) | **`1`** | `grp-005` (1) | إضافة `fuzz_key_filters` / `fuzz_key_regexes` / `fuzz_value_regexes` والدالة `record_matches_dast_key_value_filters()` في `dast_readiness.py` مع معامل اختياري `enforce_key_value_filters=False` (مفعّل في `SequentialExecutionPlanner` بـ `True` للحفاظ على توافق `test_dast_readiness.py`). | حجب صادق كـ `dast_missing_matching_parameter_keys` حتى يتوفر معامل مطابق (مثال: `?file=`) |
| **المجموع الكلي** | **`596`** | — | **تفسير وإصلاح 100% (596/596)** | **انخفاض `unverified` من 596 إلى 0** |

> **ملاحظة حول الدقة المحاسبية لـ `b002/b003/b004/b005`:**  
> أظهر التحليل الجنائي أيضاً وجود 15 سطراً فقط في `trace.redacted.log` (عبر `b002` و`b003` و`b004` و`b005`) فشلت عند `json.loads()` في التحليل *اللاحق* للملف المنقّح لأن `_sanitize_secret_patterns` يستبدل القيم بعد `Set-Cookie:` و`secret=` بما يقطع علامات الاقتباس في الملف المنقّح (`trace.redacted.log`) فقط؛ بينما `trace.log` الأصلي غير المنقّح يُقرأ مباشرة أثناء التنفيذ وهو سليم JSON بالكامل.

### تبرير الأمان: لماذا `-ud /opt/nuclei-templates` آمن مقارنةً بـ `-lfa`؟
- تم التحقق حياً داخل حاوية مقيدة (`--cap-drop=ALL --security-opt no-new-privileges:true --read-only --user 65534:65534`) من أن:
  - تمرير `--workdir /opt/nuclei-templates` وحده **يفشل** (`Found 1 templates with runtime error`).
  - تمرير **`-ud /opt/nuclei-templates`** (بدون `-lfa`) ينجح فوراً ويحمّل **100%** من قوالب `helpers/` من المجلد الموثوق للقراءة فقط (`:ro`) مع **إبقاء `-lfa` و`-allow-local-file-access` محظورين بالكامل**.

### إثبات سبب توقف `b008` المبكر (`SkipHost`)
تم إجراء اختبار Docker معزول على شريحة الحدود `[495:535]` من `b008`:
- **مع `rdap-whois.yaml` (40 قالباً):** توقف التنفيذ عند 10 قوالب فقط (`missing=30`) مع السطر الصريح:  
  `[INF] Skipped juice-shop:3000 from target list as found unresponsive permanently: cause="no address found for host" chain="got err while executing http://juice-shop:3000"`
- **بدون `rdap-whois.yaml` (39 قالباً):** اكتملت الشريحة بنسبة **`39/39` (`missing=0`)** في 1.4 ثانية!
- التحقق من عدم وجود إيجابيات كاذبة في `_classify_destination_authority()`:
  - `https://www.rdap.net/domain/{{Host}}` ← `("www.rdap.net", False)` (محجوب خارج النطاق).
  - `{{BaseURL}}/redir?url=https://interact.sh` ← `(None, True)` (يبقى ضمن النطاق).
  - `https://{{Host}}:5814/autopass` ← `(None, True)` (يبقى ضمن النطاق).

### معالجة قوالب HTTP بمنافذ ثابتة ومحاسبة القوالب ثنائية المسار
- في [auth_vars_readiness.py](file:///d:/yemenscan1/core/auth_vars_readiness.py) و[sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py):
  - القوالب التي تثبّت منفذاً حصرياً غير مفتوح (`http_explicit_only_ports` — مثل `unifi-nfc-credentials:9780` و`unifi-create-user:9780` و`versa-director-api:9182`) تُحجب تخطيطياً عبر `incompatible_protocol_port_mismatch:http:required_ports=...`، وتبقى مسموحة فوراً إذا كان المنفذ مفتوحاً وفق `Naabu`.
  - القوالب **ثنائية المسار** (مثل `apache-mesos-panel` الذي يفحص `{{BaseURL}}` **و** `{{BaseURL}}:5050`) تبقى `http_explicit_only_ports=[]` للحفاظ على **100% تغطية**.
- في [nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) (`ResultEvidenceCollector.collect_batch_evidence`):
  - فصل أخطاء `port closed or filtered` عن الأخطاء الحقيقية (`trace_hard_err_tids`) بحيث إذا نجح القالب ثنائي المسار على المنفذ المفتوح للهدف وفشل فقط في المنفذ الاحتياطي المغلق، يُحسب صادقاً ضمن `verified_executed` بدلاً من `verified_errored` (بينما تبقى الأخطاء الحقيقية أو القوالب المغلقة 100% ضمن `verified_errored`).

### ضبط معاملات `comprehensive` ضد الأهداف أحادية الخيط (دون نقصان أي قالب)
في [scan_capability_matrix.json](file:///d:/yemenscan1/scan_capability_matrix.json) والافتراضيات الاحتياطية في [stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py):
- `nuclei_rate_limit`: `50` ← **`35`**
- `nuclei_concurrency`: `20` ← **`10`**
- `nuclei_bulk_size`: `20` ← **`10`**
- `nuclei_timeout`: `10` ← **`15`**
- `nuclei_retries`: `1` ← **`2`**
- تم الإبقاء على `deep` و`safe` و`dast_light` دون أي تعديل.

### تحديث نسخ مخطط الكاش (`Cache Schema Bump`)
تم رفع `_AUTH_VARS_CACHE_SCHEMA_VERSION` و`_DAST_CACHE_SCHEMA_VERSION` من `"1.0"` إلى **`"1.1"`** لإبطال الكاش القديم تلقائياً وإجبار التحليل بالمنطق المحدّث دون أي تلوث.

---

## 3) نتائج التحقق الحي داخل Docker على دفعة `b008` الكاملة

تم تشغيل دفعة `b008` كاملة بعد استبعاد الـ 3 قوالب المحجوبة تخطيطياً فقط (`rdap-whois.yaml`, `secrets-patterns-pii.yaml`, `secrets-patterns-rules.yaml`) = **`997` قالباً** (تشمل جميع قوالب **`helpers/` الـ `148`**!) ضد `http://juice-shop:3000` عبر شبكة العزل `yemenscan_lab_egress` وبنفس أعلام التصلّب (`--cap-drop=ALL --security-opt no-new-privileges:true --read-only --user 65534:65534`) والأعلام الجديدة (`-ud /opt/nuclei-templates -dc -rl 35 -c 10 -bs 10 -timeout 15 -retries 2 -mhe 250`):

| المقياس | قبل المرحلة 2b (`b008` الأصلية) | بعد المرحلة 2b (التحقق الحي) |
| :--- | :---: | :---: |
| `submitted` | `1,000` | **`997`** |
| `loaded` | `853` (`147` لم تُحمّل) | **`997` (100% — شاملة كافة `helpers/`)** |
| `verified_executed` | `504` | **`995` (99.8%)** |
| `verified_errored` | `1` | **`2`** (`http/exposures/apis/swagger-api.yaml` + قالب واحد `port_closed_only`) |
| `matched` | — | **`3`** |
| **`unverified`** | **`495`** | **`0` ✅** |
| `exit_code` | `0` | **`0`** |
| `timeout_lines` في `err.log` | — | **`10`** (عبر 1,348 طلباً) |
| الزمن الكلي للدفعة | `75.4s` (لأنها أُلغيت عند 50%!) | **`545.0s`** (تنفيذ كامل 100% بدون انقطاع) |

---

## 4) نتائج الاختبارات الآلية وإعادة تحميل عامل Celery

### الاختبارات الآلية (`python -m pytest`)
- **اختبارات المرحلة 2b الجديدة** ([test_stage2b_partial_success_and_bindmount.py](file:///d:/yemenscan1/tests/test_stage2b_partial_success_and_bindmount.py)): **`11 passed`**.
- **حزمة الانحدار السريعة** (`test_stage2b_partial_success_and_bindmount.py`, `test_stage1_stage2_local_target_and_caching.py`, `test_nuclei_repository_service.py`, `test_task04_3_planning_metrics.py`, `test_deep_scan_profile.py`): **`47 passed`** (90.33s).
- **اختبارات جاهزية Auth/Vars** (`tests/test_auth_vars_readiness.py`): **`9 passed`**.
- **اختبارات مخطط التنفيذ المتسلسل** (`tests/test_sequential_execution_planner.py`): **`11 passed`**.
- **اختبارات محرك التنفيذ** (`tests/test_nuclei_execution_engine.py`): **`19 passed`** (18 نجحت في الجولة الأولى + `test_14` نجح في إعادة تشغيل نظيفة بـ `47.98s` بعد تحرير مقبض `findings.jsonl` مؤقتاً على Windows أثناء تزامن تشغيل حاوية Docker أخرى).
- **الإجمالي:** **`86 / 86` اختباراً ناجحاً** دون أي تراجع.

### إعادة تشغيل عامل Celery (`yemenscan_prod-worker-1`)
- تم التحقق أولاً من خلو العامل من أي مهام نشطة: `celery@8a749df650b0: OK -> - empty -`.
- تمت إعادة التشغيل بنجاح وتأكيد الجاهزية: `celery@8a749df650b0 ready.`.
- تم التحقق من تحميل جميع رموز المرحلة 2b داخل الحاوية:
  - `NUCLEI_CACHE_DIR = /app/scans/.nuclei_cache`
  - `AUTH_SCHEMA = 1.1`، `DAST_SCHEMA = 1.1`
  - `ud_allowed = True`، `lfa_forbidden = True`
  - `av_has_stat_map = True`، `da_has_stat_map = True`، `has_live_stat_scan = True`
- تم أيضاً تسخين كاش `auth_vars` v1.1 داخل `/app/scans/.nuclei_cache/readiness/` للـ `8,304` قالباً المخططة (`auth_vars pass 2 = 2.24s`).

---

## 5) قائمة الاختبار اليدوي المطلوبة قبل المرحلة 3

1. افتح الواجهة ← `New Scan` ← `Sequential Scanning` ← شغّل فحصاً متسلسلاً ضد **`http://juice-shop:3000`**.
2. تحقق من النتائج في `status.json` و`nuclei_metadata.json` و`nuclei_planning_metrics.json`:
   - يُتوقع أن تنتهي أداة `nuclei` بحالة **`completed`** (وليس `partial_success`) وحالة الفحص الإجمالية **`completed` (100%)**.
   - يُتوقع **`unverified_execution_templates_count = 0`** (أو قريباً جداً من 0) و`loaded_by_engine_aggregate == submitted_templates_count`.
   - يُتوقع اختفاء `rdap-whois`، `global-matchers`، `CVE-2021-45968`، `CVE-2026-69084`، `CVE-2025-54125`، `rocketchat-unauth-access`، `unifi-nfc-credentials`، و`lfi-keyed` من قائمة المخططة مع ظهور أسباب حجبها الدقيقة في `blocking_by_reason`، وبقاء كافة قوالب `helpers/` الـ `243` قيد التنفيذ الفعلي!
   - يُتوقع انخفاض فجوة ما قبل الدفعة الأولى من **`11m 48s`** إلى **`~1.8 دقيقة`** (مسح `os.scandir()` حي واحد + `2.24s` كاش دافئ) على Windows↔Docker bind-mount.
   - يُتوقع انخفاض حاد في أخطاء `Client.Timeout` على `juice-shop`.
3. بعد مراجعة النتيجة، ننتقل مباشرةً إلى **المرحلة 3** (`OpenAPI/Swagger` ← `DAST` + إزالة تكرار `Mirror Origins` + مراجعة `auth_vars_readiness` + أولوية الدفعات).
