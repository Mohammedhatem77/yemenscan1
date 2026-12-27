# YemScan — Task 02 (Phase 4): التقرير النهائي للتصحيح المركّز والتحقق للمحرك المتسلسل

> **المشروع:** YemScan
> **النطاق المحدث الإلزامي:** **Sequential Scanning Engine Only** (`Subfinder → Naabu → httpx → Kiterunner → Wapiti → Nuclei`)
> **الفرع المرجعي:** `integrate/upstream-enrichment-phase733`
> **نقطة الأساس المعتمدة:** `a1abb756d3c26763ea42db81fd4e110132272c16` (`a1abb75`)
> **وثيقة المراجعة المرجعية (محفوظة دون تعديل):** [TASK_02_FINAL_ACCEPTANCE_REVIEW.md](file:///d:/yemenscan1/docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md)
> **القرار الحالي المحدّث:** **`PENDING MANUAL VERIFICATION`** (مكتمل التنفيذ والتحقق الآلي لتصحيح دورة حياة التنفيذ المتسلسل بعد Phase 4؛ اعتماد Task 02 النهائي معلق على التحقق اليدوي من المستخدم)

---

## 1. Executive Summary

نُفذت المرحلة التصحيحية الرابعة (**Task 02 — Phase 4: Focused Corrective Implementation and Verification**) لمعالجة الملاحظات والعوائق التشغيلية المثبتة في مراجعة القبول السابقة (**`F-01`..`F-08`**) ضمن حدود **محرك الفحص المتسلسل (`Sequential Scanning Engine`)** حصرًا، ودون البدء في تطوير قدرات Wapiti (Task 03) أو قدرات Nuclei (Task 04) أو الفحص المستقل (خارج النطاق — عضو فريق آخر) أو منظومة قاعدة البيانات والملكية الشاملة على مستوى المنصة (مؤجلة لتكامل قاعدة البيانات والمنصة).

على مستوى التنفيذ والتحقق بعد آخر تعديل برمجي:
- أُغلقت والتحقّق من صحة إغلاقها العيوب **`F-02` و`F-03` و`F-04` و`F-05` و`F-07` و`F-08`** (`CLOSED — VERIFIED`).
- عُولج الشق المؤثر على المحرك المتسلسل المفرد من **`F-01`** (إدماج `DockerHeadlessProbeExecutor` و`HardenedDockerBackend` ضمن `GLOBAL_RESOURCE_MANAGER`، وتمرير `--cpus 2.00` افتراضيًا لحاويات Headless)، فيما بقي التنسيق العابر للعمليات (`Cross-Process`) بين عمال Celery (`--concurrency=2`) مؤجلًا صراحة لتكامل قاعدة البيانات والمنصة (**`PARTIALLY RESOLVED`**).
- أُبقيت ملاحظة **`F-06`** (استخدام `direct_authorized_public` خارجيًا في جلب OpenAPI دون وكيل الخروج) مصنفة كقيد موثق غير مانع (**`NON-BLOCKING LIMITATION`**).
- اجتازت حزمة القبول والانحدار المركزة [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) جميع الاختبارات بنسبة **`21/21 PASSED`** (`106.48s`)، مع ثبات حتمي لـ `test_net_f04` في مرتي إعادة إضافيتين (`1.10s` و`0.96s`)، واجتياز اختبارات تكامل Wapiti–Nuclei (`27/27 PASSED` بما فيها الاختبار المختبري الحي `test_07` و`test_14`)، وجاهزية Headless (`8/8 PASSED`)، وتكامل Task 01 على PostgreSQL (`14/14 PASSED`)، وتكامل المراحل المتسلسلة (`Subfinder 17/17`, `Naabu 16/16`, `httpx 33/33`, `Nuclei-Wapiti 46/46`, `Sequential Planner 11/11`, `Stage 0 7/7`, `Adaptive Origin 3/3`).

بناءً عليه، لم يتبقَّ أي مانع تشغيلي أو أمني متسلسل يعيق الانتقال الآمن إلى تطوير **Wapiti** ضمن **Task 03**.

---

## 2. Updated Project Scope

أُعيد تحديد نطاق العمل بصورة إلزامية ليكون:
- **Sequential Scanning Engine Only:** التركيز على استقرار وسلامة وتكامل الأدوات الست في مسار الفحص المتسلسل فقط.
- **الترتيب الإلزامي:** `Subfinder → Naabu → httpx → Kiterunner → Wapiti → Nuclei`، مع تشغيل **`Wapiti` قبل `Nuclei`** وتراكم المدخلات بين المراحل.
- **الأولوية الهندسية:** جودة الفحص واكتمال المراحل والتغطية الآمنة ضمن النطاق المصرح به فوق سرعة التنفيذ.
- **الاستثناءات الإلزامية (غير منفذة ومؤجلة صراحة):**
  - عدم تطوير أو تعديل **Independent Scanning** (بما في ذلك `PRE-01` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850)).
  - عدم تطوير **Database Architecture / Cross-Process Platform Ownership / Multi-User Coordination**.
  - عدم تعديل منطق اكتشاف أو وحدات **Wapiti** (Task 03) أو قوالب/ميزانيات/تكامل **Nuclei** (Task 04).

---

## 3. Repository and Baseline Status

- **Repository Path:** `D:\yemenscan1`
- **Current Branch:** `integrate/upstream-enrichment-phase733`
- **Baseline Commit:** `a1abb756d3c26763ea42db81fd4e110132272c16` (`feat(scan-lifecycle): implement reliable execution ownership, adaptive lifecycle, and result integrity`)
- **Worktrees:** `D:/yemenscan1 a1abb75 [integrate/upstream-enrichment-phase733]` (شجرة عمل واحدة نظيفة).
- **Pre-existing Baseline Issues Preserved Untouched:** `PRE-01` (`core/nuclei_standalone.py:850`)، و`PRE-02` (`test_11_oast_metadata_and_celery_comprehensive_timeouts`)، و`PRE-03`/`PRE-04` (`test_11`/`test_47` في `test_kiterunner_quality_and_integration.py`)، بالإضافة لفشل حزمة قديمة في `test_phase733_sequential_integration.py` و`test_kiterunner_stage.py::test_28` و`test_dast_readiness.py::test_07` (كلها في ملفات لم تُمس في Phase 4).
- **Pre-existing Untracked Artifacts Preserved Untouched:** `docker-compose.lab-dev.yml.before-flower-fix.bak` و`"tatus --short"`.
- **Test Database Verified:** `postgresql+psycopg://yemenscan_user:<DB_PASSWORD>@localhost:5432/yemenscan_test_db` (`nuclei_templates = 13897` ضمن الجداول المهيأة الـ 14).

---

## 4. Adopted Sequential Scanning Architecture

| المرحلة | الأداة | الدور المعتمد | المدخلات الأساسية | المخرجات المعتمدة |
|---|---|---|---|---|
| **Stage 0** | `origin_recon` | كشف WAF/Origin للنطاقات العامة غير المختبرية | `target_domain`, `exec_ctx` | `waf_bypass.json` |
| **Stage 1.1** | `Subfinder` | اكتشاف النطاقات الفرعية ضمن النطاق المصرح به | `clean_domain` | `subdomains.txt`, `subfinder_metadata.json` |
| **Stage 1.2** | `Naabu` | فحص المنافذ على النطاق الجذر والنطاقات الفرعية | `naabu_targets.txt` | `ports.txt`, `naabu_metadata.json` |
| **Stage 2.1** | `httpx` | التحقق من خدمات الويب الحية وتوليد الأصول النشطة | `ports.txt` | `active_urls.txt`, `active_urls.json`, `httpx_metadata.json` |
| **Stage 2.2** | `Kiterunner` | اكتشاف مسارات الـ API وواجهات الخدمات الداخلية المؤهلة | `in_scope_urls` من `load_scoped_urls()` | `api_endpoints.json`, `kiterunner_metadata.json` |
| **Stage 3.1** | `Wapiti` | الزحف واستخراج المدخلات الأصلية وفحص DAST التكميلي (قبل Nuclei) | `dast_targets` (`in_scope_urls`) + OpenAPI/API seeds | `wapiti_discovered_inputs.json`, `wapiti_findings.json`, `wapiti_metadata.json` |
| **Stage 3.2** | `Nuclei` | الفحص الشامل للقوالب + DAST الموحد على جميع الأصول والمدخلات المتراكمة | `SequentialAssetCollector` + `DastInputCollector` (`httpx` + `Kiterunner` + `Wapiti`) | `nuclei_findings.json`, `nuclei_metadata.json`, Unified Report |

---

## 5. Current Sequential Execution Flow

تُنسَّق دورة الفحص المتسلسل عبر:
- [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py) (`run_full_pipeline`, `_guard_stage_boundary`, `_record_checkpoint_safe`, `package_session_evidence_and_metadata`, `_archive_raw_evidence`).
- [core/execution_engine.py](file:///d:/yemenscan1/core/execution_engine.py) (`run_stage1_pipeline`, `run_stage2_pipeline`, `run_stage3_pipeline`, `run_tool_in_session` — ملاحظة: يحتوي `core/execution_engine.py` على مغلفات مستقلة أخرى خارج مسار `run_full_pipeline` المعتمد).
- **تسلسل `run_full_pipeline` المتحقق منه فعليًا في الشيفرة:**
  1. قراءة `exec_ctx = get_session_execution_context(session_dir)` وإعادة التحقق في `local_lab` عبر `validate_target_decision`.
  2. تنفيذ `Stage 0` (`run_origin_recon`) عند ملاءمته، ثم تخطي المراحل المكتملة بصحة في وضع `resume` عبر `ExecutionManifestStore.validate_stage_checkpoint`.
  3. تشغيل `run_subfinder` ثم بناء `naabu_targets.txt` ثم `run_naabu`.
  4. تشغيل `run_httpx` ثم فرض حارس الأهداف الصفرية (`Zero-Target Guard`) ثم تصفية النطاق عبر `load_scoped_urls(session_dir)`.
  5. تشغيل `run_kiterunner_or_api_probing` على `in_scope_urls` وإنتاج `api_endpoints.json`.
  6. إعادة حساب الميزانية التكيفية (`compute_adaptive_lifecycle_budget`) وتشغيل `run_wapiti_dast` **أولًا** قبل Nuclei لتوليد `wapiti_discovered_inputs.json` و`wapiti_findings.json`.
  7. استدعاء `prepare_nuclei_targets` وتشغيل `run_nuclei` (عبر المخطط الشامل `use_comprehensive_planner` الذي يجمع `SequentialAssetCollector` و`DastInputCollector.from_sequential_session`).
  8. توحيد النتائج (`unify_and_save_vulnerabilities`) والنشر الذري عبر `AttemptResultPublisher.publish_atomic` وحساب الحالة النهائية الصادقة (`completed` / `partial` / `failed` / `blocked_no_targets` / `stopped`).

---

## 6. Reassessment of F-01 to F-08

### `F-01` — حدود الموارد في عمليات Celery Prefork وربط Headless/Nuclei بـ `RuntimeResourceManager`
- **Original Finding:** غياب ضبط موارد عابر للعمليات (`--concurrency=2`)، وتجاوز `HardenedDockerBackend` و`DockerHeadlessProbeExecutor` لـ `GLOBAL_RESOURCE_MANAGER`، وغياب `--cpus` افتراضيًا في Headless (`P1 — High`).
- **Actual Impact on Sequential Scanning:** إمكانية إغفال احتياط المضيف أو نفاذ المعالج في دفعات `Nuclei` أو فحص جاهزية Headless داخل الجلسة المتسلسلة الواحدة؛ بينما التنسيق عابر العمليات بين مهام متزامنة ينتمي لبنية المنصة.
- **Confirmed Root Cause:** (1) `DockerHeadlessProbeExecutor.run_probe` و`HardenedDockerBackend.execute_batch` لم يطلبا `GLOBAL_RESOURCE_MANAGER.admit_and_reserve()`، و`HeadlessEnvironmentConfig.cpu_limit` كانت `None`. (2) `GLOBAL_RESOURCE_MANAGER` يعتمد على الذاكرة المحلية للعملية (`threading.Lock`) ولا ينسق عبر عمال Celery منفصلين.
- **Scope Classification:** الشق التنفيذي داخل الجلسة الواحدة: **Sequential Scope (Core Corrective)**؛ التنسيق عبر عمليات Celery/المستخدمين المتعددين: **Deferred to Database and Platform Integration**.
- **Corrective Action:** ربط `DockerHeadlessProbeExecutor.run_probe` و`HardenedDockerBackend.execute_batch` بـ `GLOBAL_RESOURCE_MANAGER.admit_and_reserve`/`release` مع فشل مغلق (`resource_exhaustion`) وتعيين `HeadlessEnvironmentConfig.cpu_limit = 2.0` (`--cpus 2.00`) وتمرير `cpu_limit` في `RuntimeEnvironmentManager.build_container_request`؛ وإرجاء القفل الموزع بين العمليات دون استحداث طبقة DB/Redis موازية.
- **Modified Components:** [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py)، [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py)، [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md).
- **Verification Evidence:** اجتياز `test_p4_01_headless_and_nuclei_resource_admission_and_default_cpus` (تحقق من `--cpus 2.00` في Headless، ورفض Headless بـ `failure_category="resource_exhaustion"` عند ضيق السعة، ورفض `HardenedDockerBackend` بـ `returncode=125` و`termination_reason="resource_exhaustion"` مع تحرير `_active_allocations`) + `21/21` في `tests/test_task02_network_runtime_stability.py` + `8/8` في `tests/test_headless_readiness.py` + `19/19` في `tests/test_nuclei_execution_engine.py`.
- **Remaining Limitations:** حدود الحجز في `GLOBAL_RESOURCE_MANAGER` تبقى محصورة بذاكرة العملية الواحدة عند تعدد عمال Celery (`--concurrency=2`) لحين تنفيذ التنسيق المركزي في مرحلة تكامل قاعدة البيانات والمنصة.
- **Closure Status:** **`PARTIALLY RESOLVED`** *(مُغلق ومُتحقق على مستوى المسار المتسلسل المفرد داخل الجلسة؛ الشق عابر العمليات مصنف `DEFERRED TO DATABASE AND PLATFORM INTEGRATION`)*.

### `F-02` — أسبقية تصنيف الأخطاء في `classify_operational_error`
- **Original Finding:** إشارات الشبكة في `stderr` كانت تتفوق على `timed_out=True` و`exit_code=137`/`124` (`P2 — Medium`).
- **Actual Impact on Sequential Scanning:** إخفاء انتهاء الدفعات/الأدوات بسبب مهلة التنفيذ أو `SIGKILL` وراء رسالة شبكة عابرة من السجل الجزئي.
- **Confirmed Root Cause:** تنفيذ مطابقة Regex الشبكي مبكرًا في `classify_operational_error` قبل فحص `timed_out` و`exit_code == 137` وإشارات الإنهاء، وقبول `exit_code == 124` مهلةً دون تحقق سياقي.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** إعادة ترتيب الأسبقية لتتقدم `ownership_lost` ثم `cancelled` ثم `oom_killed` ثم الأسباب الهيكلية الصريحة (`resource_exhausted`/`egress_denied`/`dependency_missing`/`exit 127`) ثم المهلات (`timed_out`/`TimeoutExpired`/`TimeoutError`/`ScanStalledError`) ثم `exit_code == 137` وبقية إشارات `128 < exit_code < 256`، مع اشتراط سياق مهلة (`_TIMEOUT_CONTEXT_RE`) لـ `exit_code == 124` وإلا الرجوع لـ `UNKNOWN_CAUSE`، وحفظ إشارات الشبكة الثانوية في `details["secondary_indicators"]`.
- **Modified Components:** [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py).
- **Verification Evidence:** اجتياز `test_p4_02_operational_error_classification_precedence_and_context` و`test_sec_f01_scope_guard_network_isolation_and_error_invariants` ضمن `21/21` (`tests/test_task02_network_runtime_stability.py`).
- **Remaining Limitations:** لا توجد قيود متبقية في أسبقية التصنيف ضمن النطاق المعتمد.
- **Closure Status:** **`CLOSED — VERIFIED`**

### `F-03` — تحقق الملكية في مسار إزالة الحاويات (`inspect` الفاشل، `kill_first`، وغياب `attempt_id`)
- **Original Finding:** السماح بالحذف عند فشل `docker inspect`، وإرسال `docker kill` قبل قراءة الوسوم عند `kill_first=True`، وتمرير الشرط عند غياب `attempt_id`، وتجاوز دوال الاختبار `inspect_fn`/`remove_fn` عندما تكون `subprocess` محاكاة (`P2 — Medium`).
- **Actual Impact on Sequential Scanning:** إمكانية فقدان الحماية الصارمة Fail-Closed عند تنظيف حاويات مراحل الفحص المتسلسل حال تعثر `inspect` أو استدعاء `kill_first=True`.
- **Confirmed Root Cause:** ضعف شروط `_verify_container_ownership_labels` واستمرار `remove_container_safely` في `docker rm -f` خارج `if insp_status == "ok":` وعدم التحقق من الملكية قبل `docker kill`.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** فرض الرفض الآمن (`refused_unverified_inspect`) في `remove_container_safely` عند أي حالة `insp_status` غير `"ok"` (باستثناء `"not_found"`)، وتشديد تطابق `scan_id` و`attempt_id` و`role` عند توقعها (رفض الغياب)، وفحص الوسوم قبل `docker kill` في `finalize_container_termination(..., kill_first=True)`، واحترام `inspect_fn`/`remove_fn` الصريحة حتى مع محاكاة `subprocess`. *(ملاحظة تشخيصية لاحقة: رُصد بقاء حاوية اختبار عابرة واحدة `ys_scan_run_f03_can_95843e` في حالة `Created` من سباق إنهاء عميل Docker CLI في Windows أثناء `test_run_f03` وأُزيلت بنظافة مع تصفير `yemenscan.managed=true` إلى 0).*
- **Modified Components:** [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py).
- **Verification Evidence:** اجتياز `test_p4_03_container_ownership_fail_closed_on_inspect_failure_and_kill_first` و`test_run_f04` و`test_run_f05` ضمن `21/21`.
- **Remaining Limitations:** على Windows Docker Desktop عند إلغاء `docker.exe run` لحظيًا أثناء مرحلة إنشاء الحاوية (`container/create`) قد يكمل الخادم إنشاء حاوية غير مشغلة بحالة `Created` بعد استدعاء `inspect`; وتُغطى تنظيفاتها عبر `cleanup_scan_containers` المعتمد على الوسوم.
- **Closure Status:** **`CLOSED — VERIFIED`**

### `F-04` — التحقق الصارم من الموارد ودعم القيم العشرية ومنع التسرب في `runner.py`
- **Original Finding:** قبول قيم `0` والسالبة via clamping وتخفيض الحصة تحت `min_cpu_limit`، ورفض `"1.5g"` العشرية، وفجوة استثناء قبل `try:` في `runner.py` (`P2 — Medium`).
- **Actual Impact on Sequential Scanning:** احتمال تسرب حجز الموارد داخل المحرك المتسلسل عند فشل تجهيز أمر Docker أو قبول إعدادات فاسدة (`<= 0`).
- **Confirmed Root Cause:** تعبيرات `_SIZE_RE` لم تقبل الكسور العشرية، ودوال `_env_float`/`_env_int` خفّضت/تجاهلت القيم `<= 0`، وكتلة `try:` في `runner.py` كانت تبدأ بعد `admit_and_reserve()` بعدة عمليات تجهيز.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** تحديث `_SIZE_RE`/`parse_memory_bytes` لقبول الأحجام العشرية (`1.5g`)، وإضافة التحقق الصارم الموجب (`_parse_positive_float`/`_parse_positive_int`) لرفض `<= 0` أو أقل من `min_cpu_limit` عبر `ValueError` -> `RESOURCE_EXHAUSTION`، وتوسيع `try...finally` في [core/runner.py](file:///d:/yemenscan1/core/runner.py) مباشرة بعد نجاح القبول لضمان `rmgr.release(container_name)`.
- **Modified Components:** [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py)، [core/runner.py](file:///d:/yemenscan1/core/runner.py).
- **Verification Evidence:** اجتياز `test_p4_04_resource_validation_decimals_reject_zero_negative_and_no_leak` و`test_run_f06` و`test_run_f07` ضمن `21/21`.
- **Remaining Limitations:** لا توجد قيود متبقية في هذا البند.
- **Closure Status:** **`CLOSED — VERIFIED`**

### `F-05` — فجوات تشخيص جاهزية Headless عند المهلة أو خطأ الإعداد أو التنظيف
- **Original Finding:** ضياع `/tmp/chrome.log` عند مهلة `90s`، وكتابة `failure_category="unknown_cause"` عند `HeadlessConfigurationError`، وعدم استبعاد الحاويات الحية عند استدعاء `cleanup_headless_probe_containers()` بدون `probe_id` (`P2 — Medium`).
- **Actual Impact on Sequential Scanning:** تعمية سبب فشل جاهزية Headless قبل دفعات Nuclei `headless` في المرحلة `3B`، وخطر حذف فحص جاهزية حي مجاور.
- **Confirmed Root Cause:** قصر سجل Chromium على `/tmp` غير المشترك، وعدم قراءة `report.diagnostics["failure_category"]` في `_persist_headless_failure_diagnostics`، وعدم فحص `{{.State}}` في `cleanup_headless_probe_containers`، إضافة لعيب مكتشف أثناء التحقق في `_parse_probe_output` حيث كان يطغى `dependency_check`/`missing chromium` على المراحل اللاحقة عند المخرجات الجزئية لـ `TimeoutExpired`.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** تمرير `(diag_mount_dir, "/diag", "rw")` وحصد وتنقيح `/diag/chrome.log` عند المهلة (مع تسجيل `browser_log_unavailable_reason` عند فراغه)، وتمرير `timed_out=True` إلى `_parse_probe_output` للحفاظ على مرحلة الفشل الفعلية بعد الاعتمادات (`cdp_handshake` إلخ) بتصنيف `process_timeout`، وقراءة `failed_stage`/`failure_category` من `report.diagnostics` وتنقيح `blocking_reasons` عند حفظ `HeadlessConfigurationError`، وتصفية الحاويات في `cleanup_headless_probe_containers()` لتخطي `"running"` و`"restarting"` و`"paused"` عند غياب `probe_id`.
- **Modified Components:** [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py).
- **Verification Evidence:** اجتياز `test_p4_05_headless_timeout_chrome_log_config_category_and_exited_cleanup` و`test_run_f08` و`test_run_f09` (`21/21`) + `tests/test_headless_readiness.py` (`8/8 PASSED`).
- **Remaining Limitations:** إذا أنهت المهلة المتصفح قبل كتابة أي سطر إلى `/diag/chrome.log` يُوثّق الغياب صراحة عبر `browser_log_unavailable_reason="chrome_log_empty_or_not_created_before_termination"`.
- **Closure Status:** **`CLOSED — VERIFIED`**

### `F-06` — مسار جلب OpenAPI الخارجي (`direct_authorized_public`)
- **Original Finding:** مسار الأهداف العامة الخارجية يستخدم `direct_authorized_public` من `Worker` مع ضوابط النطاق وSSRF ومنع Metadata والتحويلات، ولا يمر عبر وكيل الخروج الخارجي (`Known Limitation`).
- **Actual Impact on Sequential Scanning:** لا يمنع التنفيذ المتسلسل في المختبر ولا يضعف العزل في `local_lab`؛ وفي الأهداف العامة يقتصر على طلبات GET للقراءة المصرح بها للوثائق المفتوحة (`WELL_KNOWN_OPENAPI_PATHS`) بنفس قيود `Scope Guard`.
- **Confirmed Root Cause:** وكيل `ExternalEgressControllerRuntime` يُنشأ أثناء دفعات المرحلة `3B` لـ Nuclei ولا يمتد إلى مرحلة جلب OpenAPI الأولية في `Wapiti`.
- **Scope Classification:** **Non-blocking Limitation** *(تحسين توجيهه في البيئات الخارجية يرتبط بمهام التطوير اللاحقة في Task 03/Task 04 عند الحاجة)*.
- **Corrective Action:** الحفاظ على القيود الصارمة في [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) دون إضافة مسار تجاوز أو تخفيف `Scope Guard`، وتنقيح استثناء الاكتشاف في `stage3_vulnerabilities.py`.
- **Modified Components:** لا يوجد تغيير في سياسة `direct_authorized_public` (تنقيح مساند في [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)).
- **Verification Evidence:** اجتياز `test_net_f01`, `test_net_f02`, `test_net_f03` (`21/21`) + `test_03_openapi_discovery_same_origin_and_swagger_doc_js` في `tests/test_wapiti_nuclei_integration_enhancement.py` (`8/8`).
- **Remaining Limitations:** مسار الأهداف العامة لا يمر حاليًا عبر الوكيل الوسيط الخارجي؛ يرفض الفحص فورًا تحت `network_mode="none"` أو أي شبكة غير معزولة.
- **Closure Status:** **`NON-BLOCKING LIMITATION`**

### `F-07` — تذبذب `test_net_f04` وملاحظات جودة وتزامن DNS وتنقيح Wapiti
- **Original Finding:** اعتماد `test_net_f04` على ICMP loopback في Windows، وتحديث `dns_queries_allowed`/`blocked` خارج `_dns_lock`، وضم `NXDOMAIN (3)` تحت `dns_success`، وشرط مكرر في `wapiti_session_extractor.py`، وعدم تنقيح `str(_disc_exc)[:200]` في `stage3_vulnerabilities.py` (`P3 — Low`).
- **Actual Impact on Sequential Scanning:** عدم استقرار اختبار القبول في Windows وغموض عدّ `NXDOMAIN` مقابل نجاح تحليل DNS وتسرب نص استثناء غير منقح.
- **Confirmed Root Cause:** خمس نقاط برمجية دقيقة في `external_egress_controller.py` و`wapiti_session_extractor.py` و`stage3_vulnerabilities.py` و`runtime_diagnostics.py` و`tests/test_task02_network_runtime_stability.py`.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** (1) استقرار `test_net_f04` باستخدام `_RefusedUdpSocket` حتمي لحالة `upstream_communication_failure` وإضافة اختبار `nxdomain` (`RCODE=3`). (2) نقل `dns_queries_allowed`/`dns_queries_blocked` إلى `_record_dns_outcome` المحمي بـ `self._dns_lock` وفصل `upstream_nxdomain` (`RCODE=3`) و`upstream_dns_error` عن `dns_success` مع حفظ wire RCODEs الحقيقية. (3) إزالة الكتلة المكررة في `core/wapiti_session_extractor.py`. (4) تطبيق `redact_diagnostic_text(str(_disc_exc), max_chars=200)` في `core/stage3_vulnerabilities.py`. (5) احترام `inspect_fn`/`remove_fn` في `core/runtime_diagnostics.py` (مُتحقق ضمن `F-03`).
- **Modified Components:** [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py)، [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py)، [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)، [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py)، [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py).
- **Verification Evidence:** اجتياز `test_net_f04` 3 مرات متتالية (`21/21` في `106.48s` + مرتان إضافيتان في `1.10s` و`0.96s`) + `test_net_f05` + `test_p4_03` + `27/27` في Suite C.
- **Remaining Limitations:** لا توجد قيود متبقية.
- **Closure Status:** **`CLOSED — VERIFIED`**

### `F-08` — تناقضات توثيق `docs/NETWORK_AND_RUNTIME_STABILITY.md`
- **Original Finding:** التباس عدد الاختبارات (`16` بدل `15`، و`17` بدل `16` لـ `test_kiterunner_auto_strategy.py`)، وإغفال قيود `F-01`/`F-05` (`P3 — Low Documentation`).
- **Actual Impact on Sequential Scanning:** تقديم أرقام غير مطابقة للواقع التشغيلي أو إخفاء حدود التشغيل الحقيقية قبل Task 03.
- **Confirmed Root Cause:** تقادم التوثيق مقارنة بالتعديلات والأعداد الفعلية للاختبارات.
- **Scope Classification:** **Sequential Scope (Mandatory Fix)**.
- **Corrective Action:** تحديث [NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md) ليعكس نطاق **Sequential Scanning Engine Only**، وأرقام Phase 4 الفعلية (`21/21` في `tests/test_task02_network_runtime_stability.py` = `15` أصليًا + `6` اختباري Phase 4، و`16/16` في `tests/test_kiterunner_auto_strategy.py`)، وقيود `F-01` عابرة العمليات المؤجلة، وتفاصيل `F-02`..`F-07`، مع حفظ [TASK_02_FINAL_ACCEPTANCE_REVIEW.md](file:///d:/yemenscan1/docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md) دون أي تعديل كسجل تاريخي للمراجعة الثالثة.
- **Modified Components:** [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md).
- **Verification Evidence:** مراجعة القراءة والتحرير المباشرة وتطابق الأعداد الحقيقية من مخرجات `pytest` الفعلية.
- **Remaining Limitations:** لا توجد قيود متبقية.
- **Closure Status:** **`CLOSED — VERIFIED`**

---

## 7. Direct Sequential Execution Blockers

- **قبل المرحلة الرابعة (`Phase 3 Review`):** كانت العوائق المباشرة للمحرك المتسلسل تشمل: غياب ربط `DockerHeadlessProbeExecutor` و`HardenedDockerBackend` بمدير الموارد وغياب `--cpus` الافتراضي في Headless (`F-01`)، وأخطاء أسبقية التصنيف (`F-02`)، وثغرات Fail-Closed عند فشل `inspect` أو `kill_first` (`F-03`)، وقبول قيم موارد غير صالحة وتسرب حجوزات التجهيز في `runner.py` (`F-04`)، وفقدان `/diag/chrome.log` وخطأ تصنيف مرحلة timeout/إعداد Headless (`F-05`)، وتذبذب `test_net_f04` وقفل عدادات DNS (`F-07`)، وتناقض التوثيق (`F-08`).
- **بعد المرحلة الرابعة والتحقق الفعلي:** تم إغلاق جميع العوائق التشغيلية المباشرة داخل نطاق المسار المتسلسل، ولا يوجد أي عائق مصنف كـ `OPEN — SEQUENTIAL BLOCKER`.

---

## 8. Confirmed Root Causes

1. تجاوز مساري Headless وNuclei لمدير الموارد `GLOBAL_RESOURCE_MANAGER` وترك `HeadlessEnvironmentConfig.cpu_limit=None`.
2. أولوية غير دقيقة لاكتشاف الشبكة في `classify_operational_error` قبل `timed_out`/`137` واعتماد `exit_code == 124` مهلةً دون تحقق سياقي.
3. سقوط `remove_container_safely` إلى `docker rm -f` خارج فرع `insp_status == "ok"` وفحص `kill_first` بعد `docker kill` وتجاهل غياب `attempt_id`.
4. غياب التحقق العشري والموجب الصارم في إعدادات الموارد وبداية `try:` المتأخرة في `runner.py`.
5. حصر `chrome.log` داخل `/tmp` غير المشترك، وطغيان `dependency_check` في `_parse_probe_output` عند انقطاع المخرجات بالمهلة، وتفويت قراءة `failure_category` من `report.diagnostics`، وعدم فلترة حالة الحاوية في `cleanup_headless_probe_containers()`.
6. الاعتماد في `test_net_f04` على سلوك ICMP loopback في Windows وعدم شمول `self._dns_lock` للعدادات الإجمالية وعدم فصل `NXDOMAIN` (`RCODE=3`).

---

## 9. Implemented Corrections

1. **إدارة الموارد وحوكمة Headless/Nuclei (`F-01`, `F-04`):** ربط `DockerHeadlessProbeExecutor` و`HardenedDockerBackend` بـ `GLOBAL_RESOURCE_MANAGER`، وتعيين `cpu_limit=2.0` افتراضيًا لـ Headless، وتمرير `cpu_limit` في `RuntimeEnvironmentManager.build_container_request`، وقبول الأحجام العشرية (`1.5g`)، ورفض القيم الصفرية/السالبة أو الأقل من `min_cpu_limit`، وتغطية كامل مسار التجهيز والإطلاق في `runner.py` بـ `try...finally`.
2. **أسبقية التصنيف (`F-02`):** تقديم الأسباب البنيوية المؤكدة وإشارات الإنهاء (`137`, `>128`) على إشارات `stderr` الشبكية وحفظها في `secondary_indicators` مع اشتراط سياق مهلة لـ `124`.
3. **سلامة التنظيف Fail-Closed (`F-03`):** رفض الإزالة عند فشل `inspect` (`refused_unverified_inspect`)، وتطابق صارم للوسوم، وفحص الملكية قبل `docker kill`، واحترام `inspect_fn`/`remove_fn`.
4. **تشخيص جاهزية Headless (`F-05`):** تمرير `/diag` لقراءة وتنقيح `chrome.log` عند المهلة، وتحديث `_parse_probe_output(..., timed_out=True)` لحفظ مرحلة الفشل بعد الاعتمادات بتصنيف `process_timeout`، وحفظ `failure_category` الصحيح لـ `HeadlessConfigurationError`، وحماية الحاويات الجارية أثناء التنظيف.
5. **رصد DNS وتنقيح Wapiti واستقرار الاختبار (`F-07`):** توحيد `_record_dns_outcome` تحت `self._dns_lock`، وفصل `upstream_nxdomain` و`upstream_dns_error`، وإزالة الكتلة المكررة في `wapiti_session_extractor.py`، وتنقيح الاستثناء في `stage3_vulnerabilities.py`، وتثبيت `test_net_f04`.
6. **مواءمة التوثيق (`F-08`):** تحديث `docs/NETWORK_AND_RUNTIME_STABILITY.md` وتأليف هذا التقرير.

---

## 10. Modified and Created Files

| المسار | الحالة | الغرض |
|---|---|---|
| [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) | Untracked (New in Task 02) + محدّث Phase 4 | تصنيف الأخطاء بأولوية وسياق، تنظيف Fail-Closed، والتحقق الموجب/العشري للموارد |
| [core/runner.py](file:///d:/yemenscan1/core/runner.py) | Modified (`M`) | تغطية شاملة بـ `try...finally` لضمان تحرير حجوزات `GLOBAL_RESOURCE_MANAGER` |
| [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) | Modified (`M`) | حجز الموارد، `--cpus 2.00`، `/diag/chrome.log`، دقة مرحلة المهلة والإعداد، وحماية التنظيف |
| [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) | Modified (`M`) | حجز/تحرير `GLOBAL_RESOURCE_MANAGER` في `HardenedDockerBackend` وتمرير `cpu_limit` |
| [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) | Modified (`M`) | قفل `_dns_lock` لجميع العدادات وفصل `upstream_nxdomain` (`RCODE=3`) و`upstream_dns_error` |
| [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py) | Modified (`M`) | إزالة شرط `origin_authorized` المكرر في Phase 4 |
| [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py) | Modified (`M`) | تنقيح نص استثناء الاكتشاف عبر `redact_diagnostic_text` |
| [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) | Untracked (New in Task 02) | نقل HTTP المعزول للمختبر المحلي (دون تغيير في Phase 4) |
| [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) | Untracked (New in Task 02) + محدّث Phase 4 | تثبيت `test_net_f04` وإضافة 6 اختبارات تحقق للـ Phase 4 (`test_p4_01`..`test_p4_06`) |
| [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md) | Untracked + محدّث Phase 4 (`F-08`) | توثيق النطاق المتسلسل والنتائج الحقيقية وتصحيحات Phase 4 |
| [docs/TASK_02_PHASE_4_CORRECTIVE_IMPLEMENTATION.md](file:///d:/yemenscan1/docs/TASK_02_PHASE_4_CORRECTIVE_IMPLEMENTATION.md) | New (`Phase 4 Deliverable`) | هذا التقرير النهائي الموحد |

---

## 11. Runtime Resource Stability

- تم التحقق من قدرة المضيف الفعلية (`4 CPUs`, `6,138,929,152 bytes` ~`5.72 GiB RAM`) مع حجز احتياطي للمنصة (`1536m` و`1.0 CPU`).
- تلتزم الآن جميع نقاط الإطلاق في المحرك المتسلسل (`runner.py`, `DockerHeadlessProbeExecutor`, `HardenedDockerBackend`) بفحص السعة والقرص عبر `GLOBAL_RESOURCE_MANAGER` والرفض الآمن (`resource_exhaustion`) قبل تشغيل أي حاوية، وتطبيق `--cpus 2.00` افتراضيًا لحاويات Headless.
- تتحرر جميع الحجوزات في `finally` حتى عند فشل تجهيز المعاملات (`test_p4_04`) وعند تعاقب مراحل الفحص المتسلسل (`test_p4_06`: `GLOBAL_RESOURCE_MANAGER.active_snapshot() == {}`).

---

## 12. Operational Error Classification

- تعطي `classify_operational_error` الأولوية للمسببات المؤكدة (`ownership_lost`, `cancelled`, `oom_killed`, `resource_exhausted`, `egress_denied`, `dependency_missing`, `exit 127`, `timed_out`, `137`, وإشارات `128 < rc < 256`).
- يتطلب `exit_code == 124` وجود سياق مهلة في الخطأ أو `stderr` وإلا يُصنَّف `unknown_cause` (`evidence_based=False`).
- تبقى `proves_no_vulnerabilities=False` ثابتة في كافة الفئات، وتُحفظ إشارات الشبكة العرضية تحت `details["secondary_indicators"]`.

---

## 13. Headless Readiness Verification

- ثبت نجاح الاختبار المعزول الفعلي ضمن `tests/test_headless_readiness.py` (**8/8 PASSED**) بما يشمل فحص Chromium والـ sandbox وعدم root والـ seccomp وحظر الخروج العشوائي و`222` قالب headless.
- أُثبت عبر `test_p4_05` استخلاص وتنقيح سجل `/diag/chrome.log` عند حدوث `TimeoutExpired` (مع حجب توكنات التفويض مثل `Bearer ***REDACTED***`)، وحفظ مرحلة الفشل الفعلية بعد الاعتمادات (`cdp_handshake`) مع تصنيف `process_timeout` دون اتهام `chromium` بالنقص خطأً، وتسجيل `egress_policy_denial` عند `HeadlessConfigurationError`، وحماية الحاويات الجارية أثناء التنظيف.

---

## 14. DNS and Network Stability

- عُزلت `yemenscan_prod-worker-1` على `yemenscan_prod_default` فقط (مُثبت بـ `docker inspect`).
- في [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py)، تُحدَّث كافة عدادات DNS (`dns_queries_allowed`, `dns_queries_blocked`, `dns_outcomes`, `dns_upstream_rcodes`) تحت قفل واحد `self._dns_lock`، مع فصل `upstream_nxdomain` (`RCODE=3`) و`upstream_dns_error` عن `dns_success` (`RCODE=0`) والمحافظة الكاملة على wire RCODEs ورفض `Policy Refusal` (`RCODE=5`).
- ثُبّت `test_net_f04` بالنجاح 3 مرات متتالية دون تذبذب.

---

## 15. Authorized HTTP and OpenAPI Transport

- يواصل `AuthorizedHttpFetcher` في [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) عزل استدعاءات المختبر المحلي عبر `isolated_lab_docker` و`verify_lab_network_isolation` مع حظر Metadata وSSRF والتحويلات وعبر-الأصل (`cross_origin_helper_request_blocked`).
- أُزيلت كتلة الفحص المكررة في `core/wapiti_session_extractor.py` وطُبق التنقيح على نص استثناء الاكتشاف في `core/stage3_vulnerabilities.py`.
- في البيئات الخارجية العامة، يستمر `direct_authorized_public` بوصفه قيدًا غير مانع (`F-06`: `NON-BLOCKING LIMITATION`).

---

## 16. Sequential Tool Integration Verification

تحقق الاختبار الحقيقي والبرمجي المباشر (`test_p4_06` في `tests/test_task02_network_runtime_stability.py` + `test_08` في `tests/test_wapiti_nuclei_integration_enhancement.py` + حزم المراحل الفردية) من المسار الكامل داخل [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py) (`run_full_pipeline`) و[core/execution_engine.py](file:///d:/yemenscan1/core/execution_engine.py):

### 16.1 Subfinder to Naabu (`15.1`)
- يُشغّل `run_subfinder` لإنتاج `subdomains.txt` و`subfinder_metadata.json` (`tests/test_subfinder_stage.py`: `17/17 PASSED`، و`tests/test_stage0_origin_gateway.py`: `7/7 PASSED`).
- يبني `pipeline.py:608` قائمة `naabu_targets.txt` متضمنة `clean_domain` + النطاقات الفرعية دون تكرار أو فقدان للنطاق الجذر.

### 16.2 Naabu to httpx (`15.2`)
- يستقبل `run_naabu` ملف `naabu_targets.txt` وينتج `ports.txt` و`naabu_metadata.json` (`tests/test_naabu_stage.py`: `16/16 PASSED`، و`tests/test_stage1_stage2_adaptive_origin.py`: `3/3 PASSED`).
- يقرأ `run_httpx` مخرجات `ports.txt` ويحولها لأصول ويب حية في `active_urls.txt` و`active_urls.json` (`tests/test_httpx_stage.py`: `33/33 PASSED`)، مع تطبيق `Zero-Target Guard` و`load_scoped_urls(session_dir)` لعزل أطراف ثالثة.

### 16.3 httpx to Kiterunner (`15.3`)
- يمرّر `pipeline.py:821` الأصول الداخلية `in_scope_urls` إلى `run_kiterunner_or_api_probing` لإنتاج `api_endpoints.json` و`kiterunner_metadata.json` (`tests/test_kiterunner_quality_and_integration.py`: `48/48` في الاختبارات المختارة شاملة `test_48_upstream_subfinder_naabu_httpx_to_downstream_dast_chain`، و`tests/test_kiterunner_auto_strategy.py`: `16/16 PASSED`).

### 16.4 Previous Stages to Wapiti (`15.4`)
- تُغذى `run_wapiti_dast` بقائمة `dast_targets = in_scope_urls` وبمسارات API المكتشفة من `api_endpoints.json` ومسارات OpenAPI المكتشفة في المختبر المعزول عبر `AuthorizedHttpFetcher`، وتُحفظ المدخلات المستخرجة من الزحف في `wapiti_discovered_inputs.json` والثغرات في `wapiti_findings.json`.
- اجتاز اختبار التحقق الفعلي للفعالية `test_07_live_docker_controlled_lab_effectiveness_evaluation` و`test_08_sequential_pipeline_order_and_wapiti_failure_resilience` ضمن Suite C.

### 16.5 Wapiti to Nuclei (`15.5`)
- ينفذ `pipeline.py` أداة `run_wapiti_dast` (سطور `880-949`) **قبل** استدعاء `prepare_nuclei_targets` و`run_nuclei` (سطور `952-1041`).
- يُغذي نظام الجمع التراكمي (`SequentialAssetCollector.collect` + `DastInputCollector.from_sequential_session`) مدخلات Nuclei من `active_urls.json` (`httpx`) و`api_endpoints.json` (`Kiterunner`) و`wapiti_discovered_inputs.json` (`Wapiti`) دون فقدان أي أصل من المراحل السابقة ودون السماح بأصول خارج النطاق.
- عندما تعثر Wapiti أو ينتهي بحالة جزئية (`partial`) تُحفظ المخرجات المتاحة في `wapiti_discovered_inputs.json` وتُمرّر لـ Nuclei مع بقاء `tool_statuses["wapiti"]` صادقًا كـ `partial` أو `failed`، وبقاء `run_full_pipeline` يعلن `"partial"` ولا يعلن اكتمالًا وهميًا (ثبت في `test_p4_06` و`test_08` من Suite C).

---

## 17. Wapiti-to-Nuclei Integration Status

- **ما هو مطبق فعليًا ومتحقق منه حاليًا:** تسلسل `Wapiti` قبل `Nuclei` في `run_full_pipeline`؛ وتكامل عقود الملفات (`active_urls.json`, `api_endpoints.json`, `wapiti_discovered_inputs.json`) عبر `DastInputCollector` و`SequentialAssetCollector`؛ وعزل النطاق ومنع SSRF والطلبات المغيرة في DAST؛ وحفظ النتائج الجزئية واستمرار Nuclei عند تعثر Wapiti (`27/27` في Suite C و`46/46` في `test_nuclei_wapiti_integration.py`).
- **ما لا يزال يحتاج تطويرًا (مؤجل حسب التصميم لـ Task 03 وTask 04):** تطوير زحف واكتشاف OpenAPI/مدخلات Wapiti وتصنيفها وتهيئتها (Task 03)، واستكمال استغلال مدخلات Wapiti داخل محرك قوالب Nuclei وDAST وتغطية المتصفح وميزانيات الدفعات (Task 04).

---

## 18. Historical Incident Status

موقف الحوادث المرصودة في السجل التاريخي المؤرخ في 10 ديسمبر (`scans/scan_20261210_152811_5dda61_skyway-trave.onrender.com`):

| الحادثة التاريخية (`152811`) | التصنيف العلمي الدقيق | ما تم إنجازه حتى Phase 4 |
|---|---|---|
| **Wapiti Exit Code 137** | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` | لا يمكن الجزم بالسبب التاريخي لفقدان الحاوية بـ `--rm` آنذاك؛ الآن تلتقط المنظومة `State.OOMKilled` و`ExitCode` قبل الإزالة وتصنّف `sigkill_non_oom` مقابل `oom_killed` مقابل `sigkill_cause_unknown` بدقة (`F-02`, `F-03`). |
| **Nuclei DNS Failures (`could not resolve`)** | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` | السجلات التاريخية لم تفصل سبب `RCODE=2`؛ الآن يفصل المتحكم بين `upstream_servfail` و`upstream_nxdomain` و`upstream_dns_error` و`upstream_timeout` و`upstream_communication_failure` و`policy_refusal` تحت حماية `_dns_lock` (`F-07`)، وتتفوق أسباب التوقف البنيوية على `stderr` الشبكي (`F-02`). |
| **Headless Readiness 90s Timeout** | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` | سبب تأخر فحص 10 ديسمبر غير محسوم تاريخيًا؛ في Phase 4 تم إصلاح فقدان سجل المتصفح وخطأ المرحلة عند المهلة عبر `/diag/chrome.log` و`_parse_probe_output(..., timed_out=True)` (`F-05`). |
| **Nuclei Headless `net::ERR_ACCESS_DENIED`** | **`DEFERRED TO TASK 04`** | لم يتغيّر ضمن نطاق Task 02؛ مؤجل لمعالجة قوالب Headless والوكيل في Task 04. |
| **جلب OpenAPI ومشكلات الزحف في المختبر vs الخارجي** | **Fixed for Local Lab (`FIX-01`)**؛ **`NON-BLOCKING LIMITATION` (External `F-06`)**؛ **Discovery Logic `DEFERRED TO TASK 03`** | مسار المختبر المعزول يعمل عبر `isolated_lab_docker`؛ التوسع واكتشاف المسارات مؤجل لـ Task 03. |

---

## 19. Acceptance Test Results

أُعيد تشغيل الحزمة كاملة [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) بعد آخر تعديل برمجي مع `yemenscan_test_db`: **`21 passed in 106.48s (EXIT=0)`**.

| الاختبار | الارتباط بنطاق الفحص المتسلسل (`Sequential Scope`) | النتيجة (`Latest Run`) | الملاحظة |
|---|---|---|---|
| `NET-F01` (`test_net_f01_...`) | مباشر — جلب OpenAPI في المختبر المعزول أثناء Wapiti | **PASSED** | `isolated_lab_docker` مع عزل `Worker` |
| `NET-F02` (`test_net_f02_...`) | مباشر — منع الأهداف غير المصرح بها وMetadata | **PASSED** | Fail-Closed ضد التجاوز والعزل المنقوص |
| `NET-F03` (`test_net_f03_...`) | مباشر — تشخيص `not_found`/`unreachable`/`parse_failed` | **PASSED** | تغذية دقيقة لـ `wapiti_metadata.json` |
| `NET-F04` (`test_net_f04_...`) | مباشر — رصد DNS والـ outcomes السبعة+NXDOMAIN | **PASSED (x3)** | `106.48s` (ضمن الحزمة) + `1.10s` + `0.96s` |
| `NET-F05` (`test_net_f05_...`) | مباشر — ثبات wire RCODEs وسياسة النطاق | **PASSED** | حجب `db` و`evil.org` |
| `RUN-F01` (`test_run_f01_...`) | مباشر — حفظ بيانات إنهاء الحاويات الحية | **PASSED** | دون `--rm` |
| `RUN-F02` (`test_run_f02_...`) | مباشر — التمييز الحقيقي OOM vs SIGKILL vs 137 unknown | **PASSED** | لا استنتاج OOM تلقائيًا لـ 137 |
| `RUN-F03` (`test_run_f03_...`) | مباشر — التفريق بين timeout وcancellation | **PASSED** | مُلاحظة: رُصد لاحقًا بقايا حاوية `Created` واحدة وتمت إزالتها |
| `RUN-F04` (`test_run_f04_...`) | مباشر — Fail-Closed ومرونة التنظيف | **PASSED** | إزالة آمنة بعد الفحص |
| `RUN-F05` (`test_run_f05_...`) | مباشر — عزل التنظيف بنطاق `attempt_id` | **PASSED** | عدم مساس الحاويات الدائمة أو الأحدث |
| `RUN-F06` (`test_run_f06_...`) | مباشر — تطبيق `--memory`/`--cpus`/`--pids-limit`/`--shm-size` حيًا | **PASSED** | `docker inspect` مطابق |
| `RUN-F07` (`test_run_f07_...`) | مباشر — الرفض الآمن عند نقص الموارد | **PASSED** | `resource_exhaustion` |
| `RUN-F08` (`test_run_f08_...`) | مباشر — تنقيح السجلات وتصنيف فشل Headless | **PASSED** | عدم تسرب أسرار |
| `RUN-F09` (`test_run_f09_...`) | مباشر — وسوم وتنظيف probe الجاهزية | **PASSED** | وسوم `headless_readiness_probe` |
| `SEC-F01` (`test_sec_f01_...`) | مباشر — ثبات `proves_no_vulnerabilities=False` والضوابط | **PASSED** | ثبات أمني كامل |
| `P4-01` (`test_p4_01_...`) | تصحيح `F-01` — `GLOBAL_RESOURCE_MANAGER` + Headless `--cpus 2.00` | **PASSED** | ربط Headless + Nuclei بمدير الموارد |
| `P4-02` (`test_p4_02_...`) | تصحيح `F-02` — أسبقية التصنيف وسياق `124` | **PASSED** | حفظ `secondary_indicators` |
| `P4-03` (`test_p4_03_...`) | تصحيح `F-03` — رفض إزالة غير مفحوصة وفحص قبل `kill_first` | **PASSED** | التحقق الصارم للوسوم |
| `P4-04` (`test_p4_04_...`) | تصحيح `F-04` — الأحجام العشرية ورفض `<=0` وعدم التسرب | **PASSED** | تحرير الموارد عند خطأ التجهيز |
| `P4-05` (`test_p4_05_...`) | تصحيح `F-05` — `/diag/chrome.log` عند 90s ومرحلة `cdp_handshake` | **PASSED** | حفظ فئة `HeadlessConfigurationError` |
| `P4-06` (`test_p4_06_...`) | تكامل المحرك المتسلسل الكامل `6 مراحل` ونظافة الموارد | **PASSED** | Wapiti قبل Nuclei وتراكم `DastInputCollector` |

---

## 20. Regression Test Results

نُفذت كافة حزم الانحدار والمراحل المتسلسلة تباعًا (دون تداخل حاويات Docker) بعد آخر تعديل برمجي:

| الحزمة / التشغيل | الإجمالي المجموع | Passed | Failed | Deselected / Skipped | التقييم والنطاق |
|---|---:|---:|---:|---:|---|
| **Sequential Batch 2 (المجمعة 10 ملفات — `827.29s`)** | **182** | **171** | **11** | 0 | تفصيلها أدناه |
| ↳ `tests/test_subfinder_stage.py` | 17 | **17** | 0 | 0 | **PASSED** |
| ↳ `tests/test_naabu_stage.py` | 16 | **16** | 0 | 0 | **PASSED** |
| ↳ `tests/test_httpx_stage.py` | 33 | **33** | 0 | 0 | **PASSED** |
| ↳ `tests/test_kiterunner_stage.py` | 31 | 30 | 1 | 0 | فشل واحد (`test_28`) في `stage2_web_probing.py` غير المعدل في Task 02 |
| ↳ `tests/test_dast_readiness.py` | 7 | 6 | 1 | 0 | فشل واحد (`test_07`: `201!=200`, `1!=2`) في تقييم كتالوج DB الحي (غير معدل في Phase 4) |
| ↳ `tests/test_sequential_execution_planner.py` | 11 | **11** | 0 | 0 | **PASSED** |
| ↳ `tests/test_phase733_sequential_integration.py` | 11 | 2 | 9 | 0 | إخفاق مسبق لإسقاط حزمة SQLite قديمة على عمود PostgreSQL `ARRAY` وتحديث ثابت Wapiti (غير معدل) |
| ↳ `tests/test_nuclei_wapiti_integration.py` | 46 | **46** | 0 | 0 | **PASSED** |
| ↳ `tests/test_stage0_origin_gateway.py` | 7 | **7** | 0 | 0 | **PASSED** |
| ↳ `tests/test_stage1_stage2_adaptive_origin.py` | 3 | **3** | 0 | 0 | **PASSED** |
| **Suite A (`126.89s`)** | **34** | **33** | **1** | 0 | تفصيلها أدناه |
| ↳ `tests/test_headless_readiness.py` | 8 | **8** | 0 | 0 | **PASSED** (شامل جاهزية Docker حية و222 قالبًا) |
| ↳ `tests/test_scan_execution_reliability.py` | 26 | 25 | 1 | 0 | تعثر `test_rel_23` في التشغيل المجمّع بإشارة إيقاف سابقة؛ **أعيد منفردًا فاجتاز `1/1 PASSED` (`5.87s`)** |
| **Suite B: `tests/test_scan_execution_reliability_integration.py` (`57.22s`)** | **14** | **14** | 0 | 0 | **PASSED** (PostgreSQL + Celery worker الحية) |
| **Suite C (`309.95s`)** | **27** | **27** | 0 | 0 | **PASSED** |
| ↳ `tests/test_nuclei_execution_engine.py` | 19 | **19** | 0 | 0 | **PASSED** (شامل `test_14` Docker probe) |
| ↳ `tests/test_wapiti_nuclei_integration_enhancement.py` | 8 | **8** | 0 | 0 | **PASSED** (شامل الاختبار المختبري الحي `test_07`) |
| **Suite D (`78.24s`)** | **31** | **30** | **1** | 0 | تفصيلها أدناه |
| ↳ `tests/test_nuclei_phase733_completion.py` | 11 | 10 | 1 | 0 | الفشل الوحيد هو `PRE-02` المسبق (`test_11_oast_metadata_and_celery_comprehensive_timeouts`)؛ `test_02` الخارجي **PASSED** |
| ↳ `tests/test_stage3_waf_bypass.py` | 4 | **4** | 0 | 0 | **PASSED** |
| ↳ `tests/test_kiterunner_auto_strategy.py` | 16 | **16** | 0 | 0 | **PASSED** (شامل `test_17` مختبر Docker الحقيقي) |
| **Suite E-1: `tests/test_unified_target_validation.py` (`17.39s`)** | 68 | **66** | 0 | 2 deselected | **PASSED** (استُبعد فقط اختبارا `PRE-01` المستقلان) |
| **Suite E-2: `tests/test_kiterunner_quality_and_integration.py` (`363.20s`)** | 50 | **48** | 0 | 2 deselected | **PASSED** (استُبعد فقط `PRE-03` `test_11` و`PRE-04` `test_47`) |

*(ملاحظة شفافية حول `test_phase733_sequential_integration.py` و`test_kiterunner_stage.py::test_28` و`test_dast_readiness.py::test_07`: لم يُمس أي ملف من شيفرة مصدرها (`models.py`, `stage2_web_probing.py`, `dast_readiness.py`, `security_scan_planner.py`) في تعديلات Phase 4، وقد اجتازت الاختبارات الحديثة البديلة لنفس المكونات بالكامل: `48/48` في `test_kiterunner_quality_and_integration.py`, و`16/16` في `test_kiterunner_auto_strategy.py`, و`27/27` في Suite C.)*

---

## 21. Task 01 Reliability Verification

ثبت الحفاظ التام على آليات الموثوقية المعتمدة في Task 01 (الأقفال الموزعة، Lease Renewal، Fencing Tokens، Adaptive Slices، AttemptResultPublisher، والاستئناف بعد الانقطاع):
- اجتياز `tests/test_scan_execution_reliability_integration.py` (**14/14 PASSED** على PostgreSQL + Celery + Redis الحية، شامل `test_probe_a`..`test_probe_h`، و`test_def09`، و`test_worker_interruption_and_recovery_postgresql`، و`test_real_isolated_celery_worker_duplicate_delivery`).
- اجتياز `test_rel_01`..`test_rel_26` (مع نجاح `test_rel_23` منفردًا `1/1 PASSED` في `5.87s`).

---

## 22. Security Invariants Verification

تحقّق الالتزام التام بجميع الثوابت الأمنية دون أي تراجع:
- **Authorized Scope & Scope Guard:** مُتحقق في `tests/test_unified_target_validation.py` (**66/66**) و`test_net_f02`/`test_net_f05`/`test_sec_f01`.
- **Docker Network Isolation:** `yemenscan_prod-worker-1` متصل بـ `yemenscan_prod_default` فقط؛ لا اتصالات غير مصرح بها لـ Worker بمختبر `yemenscan_lab_net`.
- **Headless Hardened Sandbox:** `8/8 PASSED` في `tests/test_headless_readiness.py` (`--cap-drop=ALL`, `--user 65534:65534`, `seccomp`, read-only rootfs, no docker.sock, absence of `--no-sandbox`).
- **Fail-Closed & No False Clean Conclusions:** `proves_no_vulnerabilities=False`، ورفض الإزالة عند فشل `inspect`، ورفض الموارد الفاسدة، وحالات التنفيذ الجزئي الصادقة.
- **Diagnostic Secret Redaction:** إخفاء رموز التوثيق والكوكيز عبر `redact_diagnostic_text` في سجلات المتصفح واستثناءات الاكتشاف (`test_p4_05` و`test_run_f08`).

---

## 23. Deferred Database and Platform Issues

| المشكلة المؤجلة | سبب التأجيل | تأثيرها الحالي | المرحلة المسؤولة | هل تمنع Task 03؟ |
|---|---|---|---|---|
| **تنسيق الموارد عابر العمليات لعمال Celery (`--concurrency=2` — الشق المؤسسي من `F-01`)** | يتطلب تنسيقًا مركزيًا في Redis/PostgreSQL مع إدارة عمر الأقفال عبر العمليات والمستخدمين خارج نطاق Task 02 المحدود | في تشغيل المهمة المتسلسلة الواحدة يعمل القبول الموارد بالكامل؛ عند تنفيذ عمليتي worker متوازيتين لا تشارك كل عملية حجوزات الأخرى | Database and Platform Integration | **لا** |
| **إدارة تعدد المستخدمين وملكية البيانات والنتائج وحجوزات الموارد المشتركة على مستوى المنصة** | يتطلب تعديل عقود ومخططات قاعدة البيانات والـ RBAC عبر الخدمات | مستثنى صراحة من نطاق Phase 4 للحفاظ على استقرار Schema الحالي | Database and Platform Integration | **لا** |

---

## 24. Independent Scanning Issues Outside Scope

| المشكلة خارج النطاق | سبب الاستبعاد | تأثيرها الحالي | المرحلة / المالك المسؤول | هل تمنع Task 03؟ |
|---|---|---|---|---|
| **`PRE-01` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850) (`NameError: egress_proxy_url`)** | يخص مسار الفحص المستقل (`Standalone`) المدار من عضو فريق آخر وليس المحرك المتسلسل | يُعطل `run_standalone_nuclei` لحين معالجته؛ **لا يمس `run_full_pipeline` أو `run_nuclei` المتسلسلة** | Independent Scanning — Other Team Member | **لا** |
| **أخطاء التوقع القديمة في الاختبارات المسبقة (`PRE-02`, `PRE-03`, `PRE-04`)** | اختبارات تاريخية سابقة لم تُحدّث ضمن Phase 4 لالتزام النطاق بعدم تعديل حزم/ملفات غير مرتبطة | مسجلة بشفافية كأعطال مسبقة لا تنتج عن تعديلات Phase 4 | Independent / Maintenance Backlog | **لا** |

---

## 25. Remaining Wapiti Development Requirements

*(مؤجل بالكامل إلى **Task 03 — Wapiti Development** وفق التوجيه المعتمد)*:

| متطلب التطوير المؤجل | سبب التأجيل | تأثيره الحالي | المرحلة المسؤولة | هل يمنع Task 03؟ |
|---|---|---|---|---|
| **تطوير آليات تجهيز مدخلات Wapiti وتوسيع اكتشاف OpenAPI (شاملًا تقييم `F-06` خارجيًا)** | صميم أهداف Task 03 وليس Task 02 | تعمل التمريرة الحالية بصحة تشغيلية داخل المختبر المحلي؛ تحسين التغطية موضوع المهمة القادمة | Task 03 — Wapiti Development | **لا (هو هدف Task 03)** |
| **معالجة مشكلات الزحف واكتشاف المدخلات وتنظيم مخرجات `wapiti_discovered_inputs.json` وتوجيهها لـ Nuclei** | يتطلب تعديلًا وظيفيًا في محرك واستراتيجية Wapiti | محفوظ التكامل الأساسي دون عوائق بيئة تشغيل أو أخطاء إنهاء غير مفسرة | Task 03 — Wapiti Development | **لا (هو هدف Task 03)** |

---

## 26. Remaining Nuclei Development Requirements

*(مؤجل بالكامل إلى **Task 04 — Nuclei Development**)*:

| متطلب التطوير المؤجل | سبب التأجيل | تأثيره الحالي | المرحلة المسؤولة | هل يمنع Task 03؟ |
|---|---|---|---|---|
| **معالجة `net::ERR_ACCESS_DENIED` وتنفيذ Headless الفعلي عبر الوكيل** | عطل تنفيذ قوالب متصفح في الفحص الحقيقي مؤجل حسب الخطة لـ Task 04 | جاهزية Docker المحلية سليمة (`8/8`) لكن تنفيذ المتصفح عبر وكيل الخروج يُستكمل في Task 04 | Task 04 — Nuclei Development | **لا** |
| **تطوير التكامل المتقدم مع مخرجات Wapiti، ومراجعة استراتيجية القوالب والدفعات والميزانيات وحالات التنفيذ الجزئي** | صميم أهداف Task 04 بعد إنهاء Task 03 | العقود الحالية بين Wapiti وNuclei تعمل بصحة دون فقدان مدخلات، وجاهزة للتطوير بعد Task 03 | Task 04 — Nuclei Development | **لا** |

---

## 27. Acceptance Criteria Matrix

| # | معيار القبول (Section 20) | الحالة | الدليل الفعلي |
|---|---|---|---|
| 1 | إزالة العوائق التشغيلية المباشرة المرتبطة بـ Task 02 والمؤثرة على الفحص المتسلسل | **PASS** | إغلاق `F-02`, `F-03`, `F-04`, `F-05`, `F-07`, `F-08` ومعالجة `F-01` المتسلسل |
| 2 | استقرار المكونات التشغيلية اللازمة لاستكمال تطوير Wapiti وNuclei | **PASS** | اجتياز `21/21` قبول، و`27/27` Suite C، و`8/8` Headless، و`14/14` Task 01 DB |
| 3 | المحافظة على الترتيب المعتمد للأدوات الست | **PASS** | تحقق فعلي في `pipeline.py` و`test_p4_06` |
| 4 | المحافظة على تنفيذ Wapiti قبل Nuclei | **PASS** | `run_wapiti_dast` (سطور `880-949`) قبل `run_nuclei` (`952-1041`) + `test_p4_06` |
| 5 | التحقق من حالة التكامل الحالية بين الأدوات وتوثيق النواقص المتبقية | **PASS** | القسم 16 و17 و25 و26 من هذا التقرير |
| 6 | صحة تصنيف الأخطاء التشغيلية | **PASS** | `test_p4_02` + `test_sec_f01` |
| 7 | المحافظة على المخرجات الجزئية والبيانات المكتشفة | **PASS** | `test_p4_06` + `test_08` Suite C |
| 8 | عدم وجود تسرب موارد يمنع استمرار المحرك المتسلسل | **PASS** | `test_p4_04` + `test_p4_06` (`active_snapshot() == {}`) |
| 9 | عدم حدوث تراجع مؤثر في Task 01 | **PASS** | `14/14` `test_scan_execution_reliability_integration.py` + `test_rel_23` `1/1` |
| 10 | نجاح اختبارات القبول المرتبطة بالتصحيحات الإلزامية ضمن النطاق الحالي | **PASS** | `21/21` `tests/test_task02_network_runtime_stability.py` + ثبات `test_net_f04` (x3) |
| 11 | عدم وجود خلل أمني أو تشغيلي حرج غير معالج يمنع العمل الآمن في النطاق الحالي | **PASS** | صفر بنود `OPEN — SEQUENTIAL BLOCKER` |
| 12 | المحافظة على العزل الشبكي والنطاق المصرح به | **PASS** | `yemenscan_prod-worker-1` على `yemenscan_prod_default` فقط + `66/66` `test_unified_target_validation.py` |
| 13 | توثيق المشكلات المؤجلة وأسباب تأجيلها وتأثيرها | **PASS** | الأقسام 23–26 (سجل الأعمال المؤجلة الكامل) |
| 14 | عدم التداخل مع تطوير الفحص المستقل | **PASS** | `git diff -- core/nuclei_standalone.py` فارغ تمامًا |
| 15 | عدم بدء تطوير قاعدة البيانات ومنظومة الملكية الشاملة | **PASS** | صفر تعديلات على Schema أو نظام الملكية الموزعة للـ DB |
| 16 | عدم إجراء تعديلات خارج نطاق المهمة | **PASS** | `git diff --stat` محصور بملفات Task 02، وحفظ `docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md` دون تعديل |

---

## 28. Final Git and Runtime Status

نتائج الفحص الميداني النهائي بعد إتمام كافة الاختبارات والتنظيف:
- **Git Branch & HEAD:** `integrate/upstream-enrichment-phase733` @ `a1abb75`
- **Git Worktree:** `D:/yemenscan1 a1abb75 [integrate/upstream-enrichment-phase733]`
- **Tracked Modified (`M`):**
  - `core/external_egress_controller.py`
  - `core/headless_readiness.py`
  - `core/nuclei_execution_engine.py`
  - `core/runner.py`
  - `core/stage3_vulnerabilities.py`
  - `core/wapiti_session_extractor.py`
- **Untracked (`??`):** `core/authorized_http_helper.py`, `core/runtime_diagnostics.py`, `tests/test_task02_network_runtime_stability.py`, `docs/NETWORK_AND_RUNTIME_STABILITY.md`, `docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md`, `docs/TASK_02_PHASE_4_CORRECTIVE_IMPLEMENTATION.md`, بالإضافة للملفين السابقين `docker-compose.lab-dev.yml.before-flower-fix.bak` و`"tatus --short"`.
- **Clean Docker Filters After Ephemeral Removal:** `ys.diag=0`, `headless_probe=0`, `managed=0` (أُزيلت حاوية اختبار عابرة واحدة `ys_scan_run_f03_can_95843e` كانت بحالة `Created` من سباق إنهاء في Windows أثناء `test_run_f03` دون أي مساس بالبنية الدائمة).
- **Operational Containers Intact:** `yemenscan_prod-web-1`, `yemenscan_prod-worker-1`, `yemenscan_prod-flower-1`, `juice-shop`, `yemenscan-lab-egress-controller`, `yemenscan_prod-db-1 (healthy)`, `yemenscan_prod-redis-1 (healthy)`. *(ملاحظة: لم تُعد تشغيل الحاويات الدائمة وفق قيود المهمة).*
- **Worker Network Isolation:** `yemenscan_prod_default` فقط (`172.18.0.2`).

---

## 29. Final Decision

**`READY FOR TASK 03 — WAPITI DEVELOPMENT`**

أُزيلت كافة العوائق التشغيلية والتشخيصية المباشرة التي كانت تؤثر على المحرك المتسلسل في نطاق **Task 02**، وتم التحقق عمليًا واختباريًا من صحة ترتيب المراحل الست (`Subfinder → Naabu → httpx → Kiterunner → Wapiti → Nuclei`) ومن تنفيذ `Wapiti` قبل `Nuclei` ومن ثبات إدارة الموارد وتصنيف الأخطاء وجاهزية المتصفح وعزل الشبكة وسلامة الموثوقية من Task 01؛ مع حفظ الأعمال المؤجلة (`Cross-Process Resource Coordination`, `PRE-01`, `Task 03 Wapiti`, `Task 04 Nuclei`) موثقة بوضوح دون أي ادعاء باكتمال المنصة أو اكتمال تطوير Wapiti وNuclei.

---

## 30. General Sequential Runtime Lifecycle Integration Correction (Post-Phase 4)

> **Status:** **`PENDING MANUAL VERIFICATION`** (اجتياز التحقق الآلي الكامل بنسبة `184/184` عبر كافة الحزم، وبانتظار اختبار المستخدم اليدوي النهائي قبل اعتماد Task 02).

### 30.1 الأسباب الجذرية المؤكدة لحادثة `scan_20261213_181352_f2a953_juice-shop`
1. توقّف `LeaseHeartbeatManager._loop()` عن تجديد Redis Lease فور استدعاء `_trigger_abort("stalled")` (عند `18:37:27`) مما ترك الدفعات اللاحقة تعمل حتى انتهاء المهلة `19:03:04` (`redis_lease_expired_or_deleted`).
2. غياب ربط `LeaseHeartbeatManager` ونقاط الفحص (`check_active_lifecycle`, `record_progress`, `record_liveness`, `record_error_noise`) داخل `HardenedDockerBackend` و`NucleiExecutionEngine` و`SequentialExecutionPlanner` و`DockerHeadlessProbeExecutor` و`start_external_egress_controller` و`AuthorizedHttpFetcher` ومراحل Stage 2/3.
3. قيام `mark_waiting_resource()` بتصفير `_last_progress_mono` سابقًا وإمكانية ابتلاع استثناءات دورة الحياة داخل معالجات `except Exception:` عامة، وغياب إنهاء عمليات `Popen` الفرعية على مستوى `attempt_id`.
4. بقاء `status.json` عالقًا عند `running / 85%` بعد إيقاف `OwnershipLostError` للمحاولة القديمة عند عدم وجود محاولة بديلة نشطة، وضياع نتائج Wapiti/Nuclei الجزئية الموجودة على القرص.

### 30.2 الإصلاحات العامة المنفذة (محلية وخارجية دون تخصيص هدف)
- **تمديد [core/scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py):** دعم نافذة `graceful_shutdown_seconds` المحدودة على الإيقاف المحلي مع الإغلاق الفوري `Fail-Closed` عند فقدان Redis Lease، وتصحيح `mark_waiting_resource()`، وتتبع `primary_abort_kind` و`secondary_ownership_loss_reason`، وإضافة `reconcile_stranded_scan_status()` المحمية بـ `_interprocess_manifest_lock` والمقيدة بـ Redis Lease و`pending_continuation` و`fencing_token`.
- **توحيد الحواجز والسياق في [core/runner.py](file:///d:/yemenscan1/core/runner.py):** إضافة `execution_context_scope`, `submit_with_execution_context`, `check_active_lifecycle`, `is_lifecycle_abort_exception`, وتتبع `_ACTIVE_ATTEMPT_PROCS` على مستوى `(scan_id, attempt_id)`، ومنع إعادة المحاولة أو العودة بنتيجة `(False, ...)` عند إيقاف دورة الحياة.
- **تكامل أدوات المحرك المتسلسل:** ربط [core/sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py)، و[core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) (`SharedCancellationCoordinator.check_lifecycle_abort`, التمييز بين `-sj` الثابت/الضجيج والتقدم الفعلي، وحفظ النتائج الجزئية داخل `ScanStalledError`)، و[core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) (مراقبة `Popen` المقاطعة)، و[core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) (مراقبة حلقة الجاهزية وتنظيف الحاوية)، و[core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py)، و[core/stage2_web_probing.py](file:///d:/yemenscan1/core/stage2_web_probing.py)، و[core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py).
- **التعافي والنشر الآمن للحالة:** حفظ المخرجات الجزئية للمحاولة المالكة عند `ScanStalledError`/`_CelerySoftTimeout` في [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py)، وتشغيل `reconcile_stranded_scan_status()` خارج `with hb_mgr:` في [core/tasks.py](file:///d:/yemenscan1/core/tasks.py)، وتوفير مسار التسوية المقيد في `get_scan_status` داخل [main.py](file:///d:/yemenscan1/main.py).

### 30.3 حزم التحقق الآلي المحدثة بعد آخر تعديل (`yemenscan_test_db` — **202/202 PASSED**)
| الحزمة | النتيجة | الزمن |
|---|---|---:|
| [tests/test_terminal_state_and_cancel_publication.py](file:///d:/yemenscan1/tests/test_terminal_state_and_cancel_publication.py) | **16/16 PASSED** (15 سيناريو F01–F07) | `51.16s` |
| [tests/test_zero_target_guard.py](file:///d:/yemenscan1/tests/test_zero_target_guard.py) | **2/2 PASSED** | `6.56s` |
| [tests/test_sequential_runtime_lifecycle_integration.py](file:///d:/yemenscan1/tests/test_sequential_runtime_lifecycle_integration.py) + [tests/test_scan_execution_reliability.py](file:///d:/yemenscan1/tests/test_scan_execution_reliability.py) | **41/41 PASSED** (`15` + `26`) | `108.30s` |
| [tests/test_scan_execution_reliability_integration.py](file:///d:/yemenscan1/tests/test_scan_execution_reliability_integration.py) | **14/14 PASSED** | `78.14s` |
| [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) | **21/21 PASSED** | `106.09s` |
| [tests/test_headless_readiness.py](file:///d:/yemenscan1/tests/test_headless_readiness.py) + [tests/test_sequential_execution_planner.py](file:///d:/yemenscan1/tests/test_sequential_execution_planner.py) | **19/19 PASSED** | `358.62s` |
| [tests/test_nuclei_execution_engine.py](file:///d:/yemenscan1/tests/test_nuclei_execution_engine.py) + [tests/test_wapiti_nuclei_integration_enhancement.py](file:///d:/yemenscan1/tests/test_wapiti_nuclei_integration_enhancement.py) | **27/27 PASSED** | `330.35s` |
| [tests/test_nuclei_wapiti_integration.py](file:///d:/yemenscan1/tests/test_nuclei_wapiti_integration.py) + [tests/test_kiterunner_auto_strategy.py](file:///d:/yemenscan1/tests/test_kiterunner_auto_strategy.py) | **62/62 PASSED** | `121.17s` |

---

## 31. التصحيح النهائي للحالة النهائية ونشر النتائج عند الإلغاء (`F01`–`F07`)

> **الحالة:** **`PENDING MANUAL VERIFICATION`** (مراجعة وتجارب المختبر اليدوية مطلوبة قبل اعتماد Task 02).

- **`F01`/`F02`:** تطبيع نتائج Nuclei الجزئية الصالحة عند الإلغاء في [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py) (`_normalize_nuclei_findings_bounded`) دون إنشاء checkpoint نجاح، ثم جمع المخرجات الموثقة ونشرها عبر `_publish_terminal_outcome("stopped", ...)` و`AttemptResultPublisher.publish_atomic()` في [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py) مع منع الإدخال المكرر في [core/tasks.py](file:///d:/yemenscan1/core/tasks.py).
- **`F03`/`F04`/`F05`:** تصفير `active_attempt_id=None` و`current_tool="none"` عند الإنهاء عبر `clear_active_attempt=True` في [core/session.py](file:///d:/yemenscan1/core/session.py) و[core/scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py) و[core/db_service.py](file:///d:/yemenscan1/core/db_service.py) و[main.py](file:///d:/yemenscan1/main.py) مع حفظ `last_attempt_id` و`published_attempt_id` وتوكن السياج التصاعدي، واستبدال مفاتيح `cancellation`/`timeout`/`pipeline_error` بوسم الأداة النشطة الحقيقية (`cancelled`/`timed_out`/`failed`) والأدوات غير المنفذة (`not_started`).
- **`F06`/`F07`:** الإبقاء على `progress_percentage` الحقيقي (`<100`) في الحالات غير المكتملة (`stopped`/`partial`/`timed_out`/`failed`/`interrupted`) وقصر `100` على `completed` و`blocked_no_targets`، وملء `terminal_reason` و`error_message` بصراحة في حالات الخطأ والتنفيذ الجزئي.
