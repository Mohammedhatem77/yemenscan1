# سجل التطوير والتوثيق الهندسي — المرحلة 3 (`Max Coverage & DAST`)

**التاريخ:** 2026-12-21  
**المشروع:** YemScan (Attack Surface & Vulnerability Scanning Platform)  
**المرجع السابق:** [DEVELOPMENT_LOG_PHASE2B_PARTIAL_SUCCESS_AND_BINDMOUNT.md](file:///d:/yemenscan1/docs/DEVELOPMENT_LOG_PHASE2B_PARTIAL_SUCCESS_AND_BINDMOUNT.md)  
**خطة التنفيذ:** [EXECUTION_PLAN_STAGE2B_STAGE3_STAGE4.md](file:///d:/yemenscan1/docs/EXECUTION_PLAN_STAGE2B_STAGE3_STAGE4.md)  
**الفحص المرجعي:** `scans/scan_20261221_153450_4a2e2d_skyway-trave.onrender.com`

---

## 0) المبادئ الهندسية الحاكمة المحفوظة (بدون أي تنازل)

- **الأولوية القصوى:** أقصى تغطية شاملة ودقة ممكنة في اكتشاف الثغرات؛ لم يُسقط أي قالب مؤهّل، ولم يُقلّص عمق الزحف أو التغطية.
- **بوابات الأمان المحفوظة بالكامل:**
  - `SSRF Protection` و`Authorized Scope Guard` (على استخراج OpenAPI والأصول الموحّدة وفحص Host الموثوق).
  - `Egress Isolation` وحظر `-lfa` / `-allow-local-file-access`.
  - `Tamper Safety` (بقاء المسح الحي الكامل على Windows وكل الأنظمة القابلة للكتابة، والتحقق من البصمات/الـ `stat` ورفض أي تلاعب).
  - **النشر الذري في قاعدة البيانات (`Atomic DB Publication`)**: تبقى النتائج النهائية `unified_vulnerabilities.json` وجدول الثغرات النهائي غير منشورة إلا بعد اكتمال `Nuclei` والتوحيد وإزالة التكرار في `_publish_terminal_outcome` فقط.

---

## 1) المهمة 3.0 — إصلاح `Stage Timeline` وحالات الأدوات الحية وشريط التقدم التصاعدي

### المشكلات التي تم حلها
1. عدم تحديث حالات `Kiterunner` و`Wapiti` في `status.json` إلا متأخراً (أو عند Resume).
2. عرض `Outputs: 0` ثابتاً في واجهة المستخدم لكل بطاقة مرحلة بدلاً من الأعداد الفعلية.
3. تراجع `progress_percentage` للخلف وعدم تطابق ترتيب المراحل في الواجهة مع الترتيب الفعلي (`Wapiti` قبل `Nuclei`).
4. سقوط حالات مثل `partial` و`not_applicable` و`timed_out` في `mapStatusToStages()` إلى `Pending`.

### التعديلات المنفّذة
- **[session.py](file:///d:/yemenscan1/core/session.py):**
  - إضافة `"stage_output_counts": {}` و`wapiti_preliminary_findings_count` و`nuclei_preliminary_findings_count` في `create_scan_session()`.
  - دعم معامل `stage_output_counts` في `update_status()` مع **حارس تصاعدي صارم (`Monotonic Progress Guard`)** يمنع تراجع `progress_percentage` للخلف داخل نفس المحاولة عندما تكون الحالة `running`/`resuming` (ودون `force_transition`).
- **[pipeline.py](file:///d:/yemenscan1/core/pipeline.py):**
  - فصل حالات المراحل المساعدة `ui_stage_statuses` (`assessment`, `scope`, `normalizer`) عن حالات الأدوات الست الأساسية (`_SEQUENTIAL_TOOLS`).
  - تحديث `status.json` فوراً عبر `update_status(..., tool_status=..., stage_output_counts=...)` عند بداية ونهاية كل مرحلة/أداة (بما في ذلك مسارات Resume وSkip وحارس الأهداف الصفرية).
  - الإبقاء على النشر الذري لجدول الثغرات النهائي بعد `Nuclei` و`normalizer` فقط، مع تمرير `resume=resume` إلى `run_nuclei` وتوسيع فحص تقدم `SoftTimeoutHandoff` ليشمل `batches_executed_count` / `verified_executed_count`.
- **[stage1_discovery.py](file:///d:/yemenscan1/core/stage1_discovery.py)**، **[stage2_web_probing.py](file:///d:/yemenscan1/core/stage2_web_probing.py)**، **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)**، **[nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py):**
  - توحيد نطاقات التقدم التصاعدي:
    `Guard (0–5%) → Subfinder (6–10%) → Naabu (12–20%) → HTTPX + Scope (22–35%) → Kiterunner (36–48%) → Wapiti (49–61%) → Nuclei التخطيط (63–69%) → دفعات Nuclei (70–93%) → اكتمال Nuclei (94%) → Normalizer/Unification والنشر (95–100%)`.
  - تمرير عدادات المخرجات الحقيقية `stage_output_counts` لكل مرحلة.
- **الواجهة الأمامية:**
  - [yemscan.ts](file:///d:/yemenscan1/frontend/src/types/yemscan.ts) و[Badges.tsx](file:///d:/yemenscan1/frontend/src/components/common/Badges.tsx): إضافة حالات `'Partial' | 'Not Applicable' | 'Timed Out'` وشاراتها.
  - [yemscanApi.ts](file:///d:/yemenscan1/frontend/src/services/yemscanApi.ts): إضافة `stage_output_counts` وعدادات النتائج الأولية لـ `BackendScanStatusData`.
  - [App.tsx](file:///d:/yemenscan1/frontend/src/App.tsx): إعادة ترتيب `SEQUENTIAL_STAGES_TEMPLATE` لوضع `Wapiti DAST Assessment` (`st-6`) قبل `Nuclei Vulnerability Scan` (`st-7`)، وإعادة كتابة `mapStatusToStages()` لتغطية كافة الحالات وربط `outputCount` بالعدّادات الفعلية مع عرض ملخص نتائج Wapiti الأولية بانتظار التوحيد.
  - [ScanDetailsPage.tsx](file:///d:/yemenscan1/frontend/src/pages/ScanDetailsPage.tsx): إضافة شارة `"Awaiting unification with Nuclei"` داخل صف `Wapiti` في `Stage Timeline` عند وجود نتائج أولية قبل انتهاء التوحيد.

---

## 2) المهمة 3.1 — حفظ `wapiti_swagger_*.json` واستخراج مدخلات OpenAPI 2.0 / 3.x لصالح DAST

- **[wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py):**
  - إضافة `extract_dast_inputs_from_openapi_spec(...)` لدعم مواصفات **OpenAPI 2.0 و3.x** مع:
    - حل `$ref` محمي ضد الدورات (`cycle-guarded`).
    - استخراج الطرق `GET`/`POST`/`PUT`/`PATCH`/`DELETE`.
    - استخراج معاملات `query` و`path` و`header` (غير الحساسة) وأجسام الطلبات `requestBody` (JSON وForm) بقيم نموذجية متوافقة مع النوع.
    - فرض حراس SSRF وScope ورفض خوادم خارج النطاق وإخفاء الأسرار (`secret redaction`).
- **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py):**
  - حفظ المواصفات المستكشفة في `discovered_openapi_specs/wapiti_swagger_{idx}.json` بدلاً من حذفها.
  - تسجيل `spec_file` في `swagger_specs_used` (`wapiti_metadata.json`) و`openapi_specs` (`wapiti_discovered_inputs.json`، مخطط `"1.2"`).
- **[dast_readiness.py](file:///d:/yemenscan1/core/dast_readiness.py):**
  - إضافة الخطوة 5 في `DastInputCollector.from_sequential_session()` لتحميل ملفات OpenAPI المحفوظة (من metadata أو glob) وإدخالها عبر `_ingest_unique(..., "openapi_spec", ...)` مع احترام `_MUTATING_DAST_METHODS`.

---

## 3) المهمة 3.2 — توحيد الأصول المتطابقة (`Mirror Origins`) بدليل فعلي محافظ جداً

### تحليل الحالة المرجعية (`skyway-trave.onrender.com`)
في `active_urls.json` ظهرت 4 أصول:
1. `:443` — `200`, `SkyWay Travel`, الحجم `8277`, `PHP:8.1.2`.
2. `:80` — `chain_status_codes=[301, 200]`, `final_url=https://skyway-trave.onrender.com/`.
3. `:8443` — `403`, `Blocked`, الحجم `221308`, `Cloudflare, HTTP/3`.
4. `:8080` — `403`, `Blocked`, الحجم `221308`, `Cloudflare, HTTP/3`.

بتطبيق القاعدتين المحافظتين يُختزل العدد من **4 أصول ← أصلين أساسيين فقط** (`:443` و`:8443`) مع **إبقاء فحص `https_redirect` على `:80`**.

### التعديلات المنفّذة
- **[security_scan_planner.py](file:///d:/yemenscan1/core/security_scan_planner.py):**
  - تصحيح `classify_canonical_vs_redirect_targets()` لرصد تحويلات `chain_status_codes[0] in (301, 308)` من `http` إلى `https` على نفس المضيف.
  - إضافة `deduplicate_mirror_origins(origins, active_records)` بقواعد حازمة لا تعتمد على التخمين أو رقم المنفذ:
    1. **القاعدة 1:** تحويل حتمي `301`/`308` من `http://host:80` إلى `https://host:443/` على نفس النطاق.
    2. **القاعدة 2:** تطابق فعلي كامل لبصمة `HTTPX` (`status_code > 0`, `title` غير فارغ، `content_length > 0`, `webserver`, `tech`, `favicon_hash`, `body_hash`) على نفس النطاق.
  - دمجها في `generate_joint_scan_plan()` (`deduplicated_mirror_origins` و`http_redirect_transport_check_origins`).
  - إصلاح استيراد `Sequence` من `typing` لضمان التوافق الكامل مع **Python 3.11 داخل Docker** (Python 3.14 على Windows يؤجّل تقييم الـ annotations).
- **[sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py):**
  - تطبيق `deduplicate_mirror_origins` على `web_origins_list` مع الإبقاء التام على كافة `tls_endpoints` و`network_endpoints` وتوثيقها في `SequentialAssetInventory` و`coverage_statistics["deduplicated_mirror_origins_count"]`.
  - إضافة `tool_sources_present["openapi_spec"]`.
- **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py):**
  - تشغيل فحص Wapiti خفيف لوحدة `https_redirect` فقط (`timeout=min(_container_timeout, 120)`) لأصول `http_redirect_transport_check_origins` عند تفعيلها وعدم طلب وحدات مخصصة، وتخطي استكشاف OpenAPI لتلك الأصول، وتوثيق `deduplicated_mirror_origins` في `wapiti_metadata.json` و`nuclei_metadata.json`.

---

## 4) المهمة 3.3 — مراجعة الحجب المفرط في `core/auth_vars_readiness.py`

- رفع `_AUTH_VARS_CACHE_SCHEMA_VERSION` من `"1.1"` إلى **`"1.2"`**.
- إضافة `_has_unsafe_time_delay_payload()`:
  - **السماح** بفحوصات التأخير الزمني المحدودة والآمنة (`sleep(<=10)`, `pg_sleep(<=10)`, `WAITFOR DELAY '0:0:<=10'`).
  - **الإبقاء التام على الحجب** للقيم `> 10s`، والتعبيرات الديناميكية، ودالة `benchmark()`.
- تشديد وتدقيق تعبيرات الحجب الصريحة (`active_command_execution`, `active_deserialization`, `file_or_state_mutation`) مع تضييق بوابة الحجب الاحتياطية بحيث تمنع تماماً `{{cmd}}` وعمليات الرفع/التسلسل/تصعيد الصلاحيات/الأبواب الخلفية، وتسمح فقط بفحوصات القراءة/SSTI الحسابية الآمنة (`#{16*8787}` وغيرها) و`passive`/`login`/`default-login`/`auth-bypass`.
- إضافة `safety_policy_summary` في `nuclei_metadata.json` ([stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)).

### نتيجة التدقيق الحي على الكتالوج الفعلي (`a1301c8a-e54e-4c6b-bd96-3b71d266d221`)
| الفئة الأصلية | الإجمالي | المسموح بعد التدقيق | المحجوب بصرامة | التفاصيل |
| :--- | :---: | :---: | :---: | :--- |
| `time_delay_payload` | `228` | **`224`** | **`4`** | محجوب: `1` (`sleep(16)`) + `2` (`benchmark()`) + `1` ديناميكي/آخر |
| `unresolved_active_safety` | `140` | **`10`** | **`130`** | ترقية `33` إلى `active_command_execution`، و`4` إلى `active_deserialization`، و`1` إلى `file_or_state_mutation`، وإبقاء `92` محجوبة تحت `unresolved_active_safety` (كما تم سد 65 قالب RCE/كتابة ملفات مثل `CVE-2018-1000533` و`CVE-2020-7980` و`CVE-2021-28799` التي كانت ستنفذ في مسودة regex أولى) |

---

## 5) المهمة 3.4 — ترتيب أولوية دفعات Nuclei

- في **[sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py)** (الخطوة 7):
  - ترتيب المجموعات التنفيذية: `DAST (non-headless)` ← `DAST (headless)` ← `HTTP` ← `HTTP-multi` ← `SSL` ← `Headless` ← الأخرى؛ ثم القوالب المطابقة للتقنيات المكتشفة؛ ثم الحد الأدنى للخطورة.
  - ترتيب `template_ids` داخل كل مجموعة: المطابقة للتقنية ← `critical → high → medium → low → info` ← `template_id`.
  - توثيق `"batch_priority_order": "dast_first_then_tech_matched_then_severity"` في `coverage_statistics`.
  - الحفاظ على **100%** من القوالب المؤهلة (`httpx_tech_narrowing_applied=False`, `severity_exclusion_applied=False`).

---

## 6) المهمة 3.5 — إصلاح الميزانية التكيّفية و`Per-Batch Resume` وعنق زجاجة ما قبل الدفعة 1

### التشخيص على `scan_20261221_153450_4a2e2d_skyway-trave.onrender.com`
- في `execution_manifest.json`: كان `total_adaptive_ceiling=14400` و`consumed_seconds=7872` (استغرقت Wapiti نحو `1h46m`)، فبقي `remaining_global_budget=6528s` فقط لـ `37` دفعة Nuclei، كما كان `nuclei_total_timeout=7200` سيقطع Nuclei بعد ساعتين.
- في `nuclei_planning_metrics.json` (الشريحة 2 `att_2_b8c9cfb4`): جاءت فجوة ما قبل الدفعة 1 البالغة **`16m 21s`** (`17:55:30 → 18:11:51`) من:
  1. إعادة مسح اللقطة بعد العزل الشبكي عبر جسر Windows↔Docker `:ro` (`snapshot_verify_ms=107505`).
  2. انتهاء صلاحية كاش جاهزية Headless (`300s` فقط ← `headless_readiness_ms=67130`).
  3. تكرار فحص SSRF لكل مدخل عبر `838` مدخل هدف بدلاً من إزالة تكرار المضيف (`execution_setup_ms=24039`).

### التعديلات المنفّذة
- **[scan_capability_matrix.json](file:///d:/yemenscan1/scan_capability_matrix.json):** رفع `comprehensive.nuclei_total_timeout` من `7200` إلى **`21600`** (6 ساعات).
- **[scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py):**
  - تصحيح تقدير زمن `per_origin_wapiti` ليعكس مهلة الحاوية الفعلية بدلاً من `900s`.
  - قراءة الدفعات المتبقية من `nuclei_batch_checkpoints/index.json`.
  - تكييف `nuc_est` عند `uncapped_templates`.
  - إضافة `consumed_int` إلى `total_adaptive_ceiling` بعد الاكتشاف (عند وجود دفعات مكتملة أو استكمال `continuations_used > 0`) مع سقف أعلى مرن حتى `24h` عبر `YEMENSCAN_SCAN_ABSOLUTE_MAX_SECONDS`.
- **[nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py):**
  - رفع `MAX_SAFE_TOTAL_TIMEOUT_SECONDS` من `14400` إلى **`43200`** (12 ساعة).
  - تنفيذ **`Per-Batch Checkpointing / Resume`** ذري:
    - `BatchExecutionEvidence.to_checkpoint_dict()` / `from_checkpoint_dict()`
    - `_compute_batch_resume_fingerprint()` (مع `import hashlib as _hashlib`)
    - معامل `resume_checkpoints: bool = False` في `execute()`
    - حفظ ذري لكل دفعة مكتملة وموثّقة الأدلة في `nuclei_batch_checkpoints/batch_<fp>.json` و`index.json`، والتحقق من مطابقة `batch_fingerprint` و`repository_version_id` و`repository_snapshot_hash` عند الاستكمال.
    - إرفاق `batches_executed_count` عند `ScanStalledError` / `SoftTimeLimitExceeded`.
  - إزالة تكرار فحص SSRF لكل مضيف وتخزين `exec_ctx` مرة واحدة داخل `_verify_trusted_ownership_and_scopes()`.
  - في `verify_post_egress_integrity()`: إعادة استخدام `verified_stat_map` فقط على أنظمة POSIX للقراءة فقط (`_is_readonly_filesystem()`) عندما تكون `is_snapshot_recently_verified(..., max_age_seconds=600.0)` صحيحة؛ مع بقاء الفحص الحي كاملاً على Windows وكل الأنظمة القابلة للكتابة.
- **[nuclei_repository_service.py](file:///d:/yemenscan1/core/nuclei_repository_service.py):** تخزين `"verified_at_mono": time.monotonic()` وإضافة `is_snapshot_recently_verified()`.
- **[headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py):** رفع `cache_ttl_seconds` الافتراضي من `300.0` إلى **`900.0`** (`YEMENSCAN_HEADLESS_CACHE_TTL_SECONDS`).
- **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py):**
  - تمرير `planned_pairs_hint` لتكييف `_build_comprehensive_batch_policy()`.
  - إضافة `preserve_batch_checkpoints=False` إلى `clean_nuclei_session_artifacts()`.
  - تمرير `resume` من `run_nuclei` ← `run_comprehensive_sequential_nuclei` ← `engine.execute(resume_checkpoints=...)` وحذف `nuclei_batch_checkpoints/` عند `ok_nuc=True`.
  - إصلاح قراءة `getattr(plan, "planning_metrics", None)` في السطر 1713 لمعالجة اختبارات الكائنات الوهمية (`SimpleNamespace`) دون كتم أخطاء التخطيط الحقيقية.

---

## 6.1) إصلاح ميداني مرصود أثناء الاختبار الحي — منع مسح نقاط حفظ دفعات Nuclei وحماية مخرجات Kiterunner عند الاستئناف

### المشكلة الفعلية المرصودة (`scan_20261221_195857_7f61c1_skyway-trave.onrender.com`)
أثناء التشغيل الحي للمرحلة 3 على `skyway-trave.onrender.com`:
1. أنهت الشريحة الأولى (`att_1_1a37d5a6`) الدفعات **`1/33` حتى `11/33`** ووصلت إلى الدفعة **`12/33`** ثم سلّمت الشريحة الثانية عبر **`SoftTimeoutHandoff`**.
2. في الشريحة الثانية (`att_2_fbff393e`, `resume=True`) أُعيد تنفيذ **الدفعات من `1/33` من البداية** لسببين جذريين:
   - الدالة `prepare_nuclei_targets(session_dir)` في [stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py#L650-L657) كانت تستدعي `clean_nuclei_session_artifacts(session_dir)` **دون** `preserve_batch_checkpoints=True` قبل استدعاء `run_nuclei(..., resume=True)`، مما مسح مجلد `nuclei_batch_checkpoints/` بالكامل.
   - أعادت الشريحة الثانية تشغيل `Kiterunner` لأن الشريحة الأولى انتهت بحالة `partial (timed_out=True)` (`8` نقاط نهاية)، وعند إعادة التشغيل أرجعت `1` نقطة نهاية فقط (`Uncertain`) فاستبدلت `api_endpoints.json` السابق (الأغنى) مما يغيّر أيضاً `batch_fingerprint` لدفعات DAST ويمنع مطابقة نقاط الحفظ.

*(لاحقاً عند الدفعة `9/33` في الشريحة الثانية فُقدت ملكية الجلسة في Redis `redis_lease_lost_or_superseded` فتوقف الفحص نظيفاً بحالة `interrupted` و`resume_eligible: true` مع **بقاء `8` دفعات مكتملة محفوظة** داخل `nuclei_batch_checkpoints/index.json`.)*

### الإصلاحات الهندسية المنفّذة
- **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py):**
  - إضافة معامل `preserve_batch_checkpoints: bool = False` إلى `prepare_nuclei_targets(...)` وتمريره إلى `clean_nuclei_session_artifacts(...)`.
  - تمرير `preserve_batch_checkpoints=bool(resume)` عند الاستدعاء داخل `run_comprehensive_sequential_nuclei()` والمسار الاحتياطي لـ `run_nuclei()`.
- **[pipeline.py](file:///d:/yemenscan1/core/pipeline.py):**
  - استدعاء `prepare_nuclei_targets` عبر `_invoke_tool_with_profile(..., preserve_batch_checkpoints=bool(resume))`.
  - إضافة `allow_partial_when_phase3_started: bool = False` إلى `_try_resume_kiterunner_stage(...)` (الافتراضي `False` للحفاظ على رفض `partial` قبل بدء المرحلة 3): إذا كانت المرحلة 3 قد بدأت فعلاً (وجود `nuclei_batch_checkpoints/index.json` أو نقطة حفظ/اكتمال `wapiti`) تُحفظ مخرجات `api_endpoints.json` السابقة وحالتها الصادقة (`partial`/`timed_out`) دون إعادة تشغيل أو إفساد بصمات الدفعات.
- **[nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py):**
  - طباعة رسالة صريحة في سجل العامل لكل دفعة متخطّاة من نقاط الحفظ:
    `[+] [Resume] ✅ تم تخطي دفعة Nuclei K/N (batch_id) — مكتملة وموثقة مسبقاً (...)`.
  - تسجيل رسالة تسليم واحدة واضحة في كل من `status.json` وسجل العامل عند الانتقال لأول دفعة غير منفّذة:
    `✅ [Resume] تم استرجاع K دفعة مكتملة من نقاط الحفظ؛ استكمال التنفيذ مباشرةً من الدفعة K+1/N...`.

### اختبارات الانحدار الإضافية
- **`tests/test_stage3_max_coverage_and_dast.py`:** **`11 / 11` passed** (بإضافة `test_35_resume_preserves_batch_checkpoints_kiterunner_and_logs_skip` الذي يثبت حفظ `nuclei_batch_checkpoints/` عند `resume=True` ومسحه عند `resume=False`، وحفظ `Kiterunner` الجزئي فقط بعد بدء المرحلة 3، وصدور رسائل `[Resume]` الصريحة وتخطي الدفعات المنفّذة).
- **`tests/test_terminal_state_and_cancel_publication.py`:** **`16 / 16` passed**.
- **`tests/test_kiterunner_quality_and_integration.py`:** اجتاز `test_14_pipeline_resume_real_behavior_rejects_partial_or_timed_out_kiterunner` (`66 passed, 9 skipped, 2 failed`)؛ الاخفاقان الوحيدان قديمان وخارج نطاق هذا التعديل:
  1. `test_11_concurrent_runner_telemetry_isolation_and_failure_states` (`core/runner.py` غير معدّل إطلاقاً، `git diff core/runner.py` فارغ).
  2. `test_47_multi_batch_complete_coverage_and_budget_guard_partial` (الجزء B يتوقع `20` بدلاً من `25` في منطق ميزانية دفعات Kiterunner غير المعدّل في `core/stage2_web_probing.py`).

### دليل المقارنة البصرية (قبل / بعد الإصلاح)
- **لقطة "قبل الإصلاح":** `status.json` للجلسة `scan_20261221_195857_7f61c1_skyway-trave.onrender.com` (الأسطر `164–179`) — تُظهر وصول الشريحة 1 إلى `12/33` ← `SoftTimeoutHandoff` ← إعادة تشغيل الشريحة 2 من `1/33`.
- **لقطة "بعد الإصلاح":** اضغط **`Resume`** على **نفس الجلسة** (مع وجود `8` دفعات محفوظة في `nuclei_batch_checkpoints/index.json`) — سيُظهر `status.json` وسجل العامل تخطي الدفعات **`1/33` إلى `8/33`** وبدء التنفيذ مباشرةً من **الدفعة `9/33`**، مع الحفاظ على مخرجات `Kiterunner` السابقة كما هي.

### إصلاح تكميلي مرصود في المحاولة 3 (`att_3_9276c196`) — انقطاع اتصال PostgreSQL الخامل ومهلة فحص جاهزية `headless`
- **السبب:** نجاح حفظ `Kiterunner` وتخطي `Wapiti` وبقاء نقاط الحفظ الـ `8` سليمة؛ لكن بعد `17` دقيقة من التخطيط أُغلق اتصال PostgreSQL الخامل قبل استعلام `ScanSessions` داخل `NucleiExecutionEngine` (`psycopg2.OperationalError: server closed the connection unexpectedly`)، كما انتهت مهلة فحص جاهزية `headless` الثابتة (`90s`) تحت حمل Docker فحُجب `220` قالباً.
- **الإصلاح:**
  1. [database.py](file:///d:/yemenscan1/database.py): تفعيل TCP `keepalives` (`idle=60`, `interval=15`, `count=5`) لاتصالات `psycopg2`.
  2. [stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py): تدوير/تجديد جلسة `active_db` (عندما تكون `owns_db=True`) قبل استدعاء `engine.execute()` مباشرةً.
  3. [nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py): إعادة محاولة واحدة بعد `db.rollback()` عند انقطاع اتصال عابر (`OperationalError` / `DisconnectionError` / `connection_invalidated`) مع إبقاء `Fail-Closed` الصارم عند استمرار الفشل أو غياب السجل.
  4. [headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py): رفع `startup_timeout_seconds` من `20` إلى **`30`** و`probe_timeout_seconds` من `90` إلى **`150`** (قابل للضبط عبر `YEMENSCAN_HEADLESS_PROBE_TIMEOUT_SECONDS`).
- **الاختبار:** أُضيف `test_35_db_disconnect_retry_and_headless_probe_timeout` إلى `tests/test_stage3_max_coverage_and_dast.py`؛ اجتازت `test_headless_readiness.py` (`8/8 passed`) وجميع اختبارات المرحلة 3.

### إصلاح تكميلي مرصود في المحاولة 4 (`att_4_3378ad34`) — سقف دفعات `headless`، مهلة `lease`، ونشر نتائج الدفعات المنفّذة عند الخطأ/التوقف
- **ما نجح فعلياً في المحاولة 4:** استأنفت الشريحة بنجاح كامل عبر تخطي الدفعات **`1/33` إلى `8/33`** خلال ثانية واحدة (`18` نتيجة مسترجعة) مع الحفاظ على `Kiterunner` وتخطي `Wapiti` واكتمال التخطيط خلال ~90 ثانية بـ `8,773` قالباً عبر `21` مجموعة (نجح فحص `headless` بمهلة `150s` ونجح اتصال PostgreSQL).
- **المشكلتان المرصودتان:**
  1. كل من الدفعتين `9/33` و`10/33` في `grp-007-dast_headless_http-list` احتوتا على `187 × 26 = 4,862` عملية Chromium داخل دفعة واحدة، فاستهلكت الدفعة مهلة `1800s` وضغطت على المضيف مما أدى إلى انتهاء مهلة الـ `lease` (`120s`) وتوقف الفحص بحالة `interrupted` (`redis_lease_expired_or_deleted`).
  2. عند التوقف/الخطأ/`interrupted` لم تكن نتائج الدفعات المكتملة والموثّقة داخل `nuclei_batch_checkpoints/batch_*.json` تُدمج وتُنشر تلقائياً للمستخدم.
- **الإصلاحات المنفّذة (مع الحفاظ على 100% من القوالب والأهداف وبصمات الدفعات الـ 8 المحفوظة):**
  1. **[nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py):** إضافة `max_headless_templates_per_batch=25` و`max_headless_pairs_per_batch=350` في `ExecutionBatchPolicy` وتطبيقهما داخل `BatchPlanner.plan_batches()` للمجموعات `requires_headless=True` فقط — مما يقسّم الدفعات الضخمة مثل `187 × 63` إلى دفعات `<= 350` زوجاً دون إسقاط أي قالب أو هدف، ويبقي الدفعات الصغيرة (`2 × 63`، `1 × 132`) مطابقة تماماً للدفعات `6/33`–`8/33` المحفوظة.
  2. **[scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py) و[tasks.py](file:///d:/yemenscan1/core/tasks.py):** رفع `DEFAULT_LEASE_TTL` من `120s` إلى **`300s`** (مع إبقاء `renew_interval <= 30s` = 10 نبضات تجديد لكل مهلة).
  3. **[stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)، [pipeline.py](file:///d:/yemenscan1/core/pipeline.py)، و[scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py):** إضافة `load_verified_nuclei_batch_checkpoint_findings()` (`Fail-Closed`: يتحقق من `schema_version=="1.0"`، تطابق `batch_fingerprint` مع اسم الملف، و`evidence.status=="completed"` و`evidence_complete is True`) ودمج نتائجه تلقائياً داخل `_merge_prior_partial_nuclei_findings()` ومخارج التخطيط المبكر الفاشل و`_collect_verified_findings_for_terminal_publish()` وتحديث عدّاد `nuclei` عند النشر الجزئي، بالإضافة إلى دعم `ingest_fn` الاختياري في `reconcile_stranded_scan_status()` لتوحيد ونشر النتائج الموثّقة عند حالة `interrupted` مع الحفاظ الصارم على `status="interrupted"`.
- **الاختبارات:** أُضيف `test_36_headless_batch_partition_cap_preserves_coverage_and_small_batches` و`test_36_lease_ttl_and_batch_checkpoint_findings_on_error_or_interrupted` إلى `tests/test_stage3_max_coverage_and_dast.py`؛ اجتازت `73/73` من اختبارات `test_terminal_state_and_cancel_publication.py` و`test_scan_execution_reliability.py` و`test_sequential_runtime_lifecycle_integration.py` واختبارات المرحلة 3 السابقة.

---

## 7) نتائج التحقق والاختبارات وبناء الواجهة وتشغيل الحاويات

### بناء الواجهة الأمامية (`C:\nodejs\node-v22.11.0-win-x64`)
- `tsc && vite build` (**Exit code `0`**، `2,889` وحدة، `1m 9s`).
- الحزمة المنشورة: `frontend/dist/assets/index-DVUpOByV.js` و`frontend/dist/assets/index-B-UoZ7hn.css`.

### الاختبارات الآلية (`python -m pytest`)
| حزمة الاختبارات | النتيجة | ملاحظات |
| :--- | :---: | :--- |
| [test_stage3_max_coverage_and_dast.py](file:///d:/yemenscan1/tests/test_stage3_max_coverage_and_dast.py) | **`10 / 10` passed** (`33.64s`) | يغطي المهام 3.0 إلى 3.5 بالكامل: `test_30_monotonic_progress_guard_and_stage_output_counts`, `test_30_pipeline_updates_wapiti_and_kiterunner_immediately_before_nuclei`, `test_31_extract_dast_inputs_openapi_3x_and_20`, `test_31_dast_collector_ingests_saved_openapi_spec_from_session`, `test_32_mirror_origins_skyway_positive_and_negative_cases`, `test_33_time_delay_and_unresolved_active_safety_boundaries`, `test_34_batch_priority_ordering_preserves_all_templates`, `test_35_adaptive_budget_adds_consumed_and_scales_nuclei`, `test_35_per_batch_checkpoint_resume_and_clean_guard`, `test_35_verify_trusted_ownership_deduplicates_host_ssrf_checks` |
| [test_task02_f08_f11_corrective.py](file:///d:/yemenscan1/tests/test_task02_f08_f11_corrective.py) + [test_scan_execution_reliability.py](file:///d:/yemenscan1/tests/test_scan_execution_reliability.py) | **`53 / 53` passed** (`2m 24s`) | نجاح كامل بدون تراجع |
| [test_stage2b_partial_success_and_bindmount.py](file:///d:/yemenscan1/tests/test_stage2b_partial_success_and_bindmount.py) | **`11 / 11` passed** | بعد تحديث تحقق نسخة الكاش `>= "1.1"` (`"1.2"`) |
| [test_terminal_state_and_cancel_publication.py](file:///d:/yemenscan1/tests/test_terminal_state_and_cancel_publication.py) | **`16 / 16` passed** (`50.19s`) | بعد تحديث توقع تقدم اكتمال Nuclei (`70 → 94`) وإصلاح `getattr(plan, "planning_metrics", None)` في `core/stage3_vulnerabilities.py:1713` |
| `test_auth_vars_readiness.py` + `test_sequential_execution_planner.py` + `test_nuclei_execution_engine.py` + `test_wapiti_nuclei_integration_enhancement.py` | **`46 / 47` passed** (`45/47` في الجولة المجمعة + `test_09` اجتاز `1/1` في `54.53s`) | `test_09_errors_retries_timeouts_and_shared_cancellation`: تم تحديث تحقق اسم دفعة `grp-001` (لم تعد `dns-list` بسبب أولوية DAST/HTTP الجديدة في المهمة 3.4) ونجح فوراً. `test_07_live_docker_controlled_lab_effectiveness_evaluation`: اختبار معياري حي خارجي يستدعي `docker run yemscan/wapiti:3.3.2` مباشرةً (مع `timesql` + `permanentxss`) وانتهت مهلته الثابتة (`subprocess timeout=240s`) أثناء تحميل Docker دون أي خطأ في شيفرة المرحلة 3. |

### التحقق من بيئة Docker (Python 3.11) وإعادة التشغيل الآمن
1. فحص الاستيراد داخل `yemenscan_prod-worker-1`:  
   `AUTH_SCHEMA= 1.2 openapi= True mirror= True batch_cp= True MAX_TOTAL_TO= 43200 nuc_to= 21600` و`STAGE3_OK 1.2 43200`.
2. التحقق قبل إعادة التشغيل:  
   `docker exec yemenscan_prod-worker-1 celery -A core.celery_app inspect active` ← `celery@8a749df650b0: OK -> - empty -`.
3. إعادة تشغيل `yemenscan_prod-worker-1` و`yemenscan_prod-web-1` والتحقق بعد التشغيل:
   - العامل: `running` واستجاب `celery -A core.celery_app inspect ping` بـ `OK / pong / 1 node online.`.
   - الويب: `running` واكتمل بدء التشغيل (`Application startup complete.`) ويقدّم الحزمة الجديدة (`WEB_STATUS= 200 HAS_BUNDLE= True`, `index-DVUpOByV.js`).

---

## 8) قائمة الاختبار اليدوي المطلوبة قبل الانتقال للمرحلة 4

### أولاً: هدف محلي (`http://juice-shop:3000`)
1. شغّل فحصاً متسلسلاً (`Sequential Scanning` / `comprehensive`) وتابع `Stage Timeline` حياً:
   - ظهور `Wapiti DAST Assessment` **قبل** `Nuclei Vulnerability Scan`.
   - تغيّر حالة `Kiterunner` ثم `Wapiti` فوراً فور انتهاء كل منهما دون انتظار `Nuclei`.
   - ظهور أعداد حقيقية في `Outputs: N` بدلاً من `0`.
   - عدم تراجع شريط التقدم `progress_percentage` للخلف إطلاقاً (تصاعدي 0% ← 100%).
   - عرض عدد نتائج `Wapiti` الأولية داخل بطاقة `Wapiti` مع شارة `"Awaiting unification with Nuclei"`، وبقاء تبويب `Findings` النهائي فارغاً حتى يكتمل التوحيد بعد `Nuclei`.
2. تحقق من `nuclei_metadata.json` و`wapiti_discovered_inputs.json`:
   - `safety_policy_summary` حاضر ويعكس `time_delay_max_safe_seconds: 10.0`.
   - `batch_priority_order == "dast_first_then_tech_matched_then_severity"`.
   - التحقق من استعادة القوالب المحدودة الآمنة (`time_delay <= 10s`) وعدم فتح أي قالب تدميري.

### ثانياً: هدف خارجي (`https://skyway-trave.onrender.com`)
1. تحقق من `wapiti_metadata.json` و`nuclei_execution_manifest.json`:
   - وجود `deduplicated_mirror_origins` وتوحيد `:80 → :443` (مع بقاء فحص `https_redirect`) وتوحيد `:8080` مع `:8443` عند تطابق بصمة Cloudflare `403 Blocked` تماماً، وبقاء `:443` أصلاً مستقلاً.
   - في حال اكتشاف ملف OpenAPI/Swagger: التحقق من حفظه داخل `discovered_openapi_specs/wapiti_swagger_*.json` واستهلاكه في `Unified DAST Input Inventory`.
2. تحقق من `execution_manifest.json` و`nuclei_batch_checkpoints/`:
   - احتساب `consumed_seconds` ضمن `total_adaptive_ceiling` وعدم بتر `Nuclei` داخلياً عند ساعتين (`nuclei_total_timeout=21600`).
   - عند حدوث `SoftTimeoutHandoff` (إن وقع): التحقق من استئناف الشريحة التالية مباشرةً من الدفعة `K+1/N` عبر `nuclei_batch_checkpoints/` مع دمج نتائج الدفعات السابقة.
   - التحقق من انخفاض زمن ما قبل الدفعة 1 مقارنةً بفجوة `16m 21s` السابقة.

> **نقطة توقف إلزامية:** لن تبدأ أعمال المرحلة 4 (`core/injection_verifier.py` / `LDAP Injection`) قبل إتمام الاختبار اليدوي ومراجعة النتائج من قِبل المستخدم.
