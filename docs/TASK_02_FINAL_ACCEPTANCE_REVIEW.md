# Task 02 — المرحلة الثالثة: تقرير المراجعة والتحقق النهائي للقبول (Final Acceptance Review & Verification)

> **المشروع:** YemScan
> **المهمة:** Task 02 — Network and Runtime Stability (Phase 3 Independent Technical & Security Review)
> **الفرع المرجعي:** `integrate/upstream-enrichment-phase733`
> **نقطة الأساس المعتمدة:** `a1abb75` (`a1abb756d3c26763ea42db81fd4e110132272c16`)
> **قرار القبول النهائي للـ Task 02:** **`REJECTED — CORRECTIVE ACTION REQUIRED`**
> **حالة الجاهزية التشغيلية العامة للمنصة (مستقلة عن Task 02):** **`BLOCKED`** (بسبب خلل مسبق `PRE-01` في `core/nuclei_standalone.py:850` بالإضافة إلى الأعمال المؤجلة لـ Task 03 وTask 04)

---

## 1. Executive Summary

نفذت مراجعة تقنية وأمنية مستقلة شاملة لجميع تعديلات Phase 2 الخاصة بـ **Task 02 (FIX-01 إلى FIX-06)** دون تعديل الشيفرة المصدرية أو الاختبارات الدائمة أو إعادة تشغيل الحاويات التشغيلية، وشملت فحص الفروقات الكاملة (`git diff`)، ومراجعة سطور التنفيذ، وتنفيذ مسابر تجريبية متزامنة ومشتركة العمليات (`Probe A`–`Probe D`)، ومقارنة حالات الفشل المبلّغة على `worktree` معزول لنقطة الأساس `a1abb75`، وإعادة تشغيل **كافة** حزم القبول والانحدار الـ 11 بما في ذلك الاختبارات التي استُبعدت سابقًا (`test_02`, `test_07`, `test_standalone_nuclei_lna_only_when_isolated_lab_network`).

**الخلاصة التنفيذية:**
- **الضوابط الأمنية الأساسية وتوافق Task 01 (`P0`):** لم يُكتشف أي اختراق أمني حرج (`P0`). بقي `Worker` معزولًا تمامًا داخل `yemenscan_prod_default`، وحوفظ على `Scope Guard` و`Fail-Closed`، واجتازت حزمة Task 01 **26/26** و**14/14** تكاملًا حيًا، واجتاز اختبارا `test_02` (الخروج الخارجي لـ Nuclei) و`test_07` (تقييم المختبر الكامل لـ Wapiti+Nuclei) بنسبة 100%.
- **سبب الرفض التصحيحي لـ Task 02 (`REJECTED — CORRECTIVE ACTION REQUIRED`):**
  1. ثبوت خلل عالي الأولوية (**`F-01` — P1 High**) في `FIX-04`: مدير الموارد `GLOBAL_RESOURCE_MANAGER` يعمل **محليًا لكل عملية فقط** ولا يحمي التزامن عبر عمليات `Celery --concurrency=2` (أثبتته المحاكاة الحية `Probe A` بقبول `3072 MB` معًا على مضيف `4096 MB` بعد استقطاع `1536 MB`)، كما أن مسارَيْ `HardenedDockerBackend` و`DockerHeadlessProbeExecutor` لا يمران عبر `RuntimeResourceManager` ولا يمرر اختبار جاهزية Headless حدّ `--cpus` افتراضيًا (`headless_has_cpus_default=False`).
  2. ثبوت أربعة عيوب متوسطة الأولوية (**`F-02`..`F-05` — P2 Medium**) تتعلق بأسبقية `classify_operational_error` (تغليب أخطاء الشبكة في `stderr` على `Timeout 124` و`SIGKILL 137`)، وسلوك `remove_container_safely`/`kill_first` عند تعذر الفحص أو غياب `attempt_id`، وقبول قيم موارد غير منطقية (`cpus=0`, `-5`) مع فجوة تسريب حجز مبكر في `runner.py`، وفقدان `/tmp/chrome.log` عند مهلة 90s وتناقض `failure_category` المحفوظ عند خطأ التهيئة في `headless_readiness.py`.
  3. تذبذب الاختبار الجديد **`test_net_f04`** على منفذ UDP مغلق في بيئة Windows Loopback (**`14 passed, 1 failed`** في الإعادة الشاملة ثم `PASSED` في إعادتيْن منفردتين بسبب اعتماد الاختبار على توقيت `WSAECONNRESET` بدل `OSError` حتمي).
  4. تناقضات توثيقية (**`F-08` — P3 Low**)، أبرزها الإشارة إلى "16 اختبار قبول" في تقرير Phase 2 مقابل **15 اختبارًا** فعليًا في [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py)، وحساب `17` بدل `16` في `test_kiterunner_auto_strategy.py`.
- **حالات الفشل الأربع المبلغ عنها سابقًا:** تم إثباتها جميعًا عبر تشغيلها على **`a1abb75`** المعزول بأنها **أعطال/توقعات سابقة مؤكدة (`Confirmed Pre-existing Failure`)** وليست تراجعًا من Task 02، غير أن الحالة **`PRE-01`** (`NameError: egress_proxy_url` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850)) تمثل مانع جاهزية عام للمسار المستقل Independent Scanning.

---

## 2. Review Scope and Methodology

1. **الالتزام الصارم بالحدود:** لم يتم تعديل أي ملف تحت `core/` أو `tests/` أو [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md)، ولم يُنفذ `git commit` أو `git push` أو إعادة تشغيل حاويات.
2. **التدقيق السطري للكود:** فحص `git diff` الكامل ومراجعة الكود المصدري للملفات الثمانية المستهدفة وملفات الاختبار والتوثيق.
3. **المقارنة المباشرة مع Baseline:** إنشاء `git worktree` منفصل مؤقت على `a1abb75` داخل مجلد `scratch` وتشغيل الاختبارات الأربعة المبلغ عنها على نفس قاعدة الاختبار `yemenscan_test_db` وإزالته فورًا.
4. **مسابر تحقق تجريبية محلية:** كتابة سكربت فحص مؤقت في مجلد `scratch` خارج المستودع لقياس سلوك التزامن متعدد العمليات، التهيئة الشاذة، أسبقية الأخطاء، تزامن DNS، وإعادة فحص قابلية تكرار `test_rel_05`/`test_rel_09` و`test_net_f04`.
5. **إعادة تشغيل الحزم الكاملة تتابعيًا:** تنفيذ كافة الحزم الـ 11 (بما فيها الحزم التي تضمنت اختبارات مستبعدة سابقًا) على قاعدة الاختبار المعزولة دون تداخل Docker متزامن، والتحقق من نظافة Docker وGit قبل الاختبارات وبعدها.

---

## 3. Repository and Baseline Status

- **الفرع الحالي:** `integrate/upstream-enrichment-phase733`
- **`HEAD`:** `a1abb756d3c26763ea42db81fd4e110132272c16` (`a1abb75`)
- **التعديلات على الملفات المتتبعة (`6 files changed, 1291 insertions(+), 129 deletions(-)`):**
  - `M` [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) (`+216` تغيير سطري ضمن diff)
  - `M` [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) (`+433` تغيير سطري ضمن diff)
  - `M` [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) (`+217` تغيير سطري ضمن diff)
  - `M` [core/runner.py](file:///d:/yemenscan1/core/runner.py) (`+293` تغيير سطري ضمن diff)
  - `M` [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py) (`+62` تغيير سطري ضمن diff)
  - `M` [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py) (`+199` تغيير سطري ضمن diff)
- **الملفات الجديدة (Task 02 & Phase 3):**
  - `??` [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py)
  - `??` [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py)
  - `??` [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py)
  - `??` [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md)
  - `??` [docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md](file:///d:/yemenscan1/docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md) *(أُنشئ في هذه المراجعة)*
- **ملفات غير متتبعة سابقة للمهمة (لم تُمس):** `docker-compose.lab-dev.yml.before-flower-fix.bak`, `"tatus --short"`.
- **توافق النطاق:** لم يتم رصد أي تعديل خارج نطاق Task 02 على ملفات Task 01 (`core/scan_lifecycle.py`, `core/tasks.py`) أو Kiterunner (`core/stage2_web_probing.py`) أو Wapiti modules أو Nuclei templates أو الواجهات أو `Scope Guard`. لم تُضف تبعيات خارجية جديدة (`pyproject`/`requirements`).

---

## 4. Reviewed Files and Components

تمت قراءة ومراجعة كل من:
1. [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) (1154 سطرًا): `redact_diagnostic_text`, `OperationalErrorCategory`, `classify_operational_error`, `ContainerTerminationInfo`, `inspect_container_state`, `remove_container_safely`, `finalize_container_termination`, `RuntimeResourceManager`, `GLOBAL_RESOURCE_MANAGER`.
2. [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) (594 سطرًا): `AuthorizedHttpFetcher`, `_DOCKER_LAB_HELPER_GET_PY`, `_default_direct_http_get`.
3. [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py): `ExternalEgressControllerRuntime`, `_record_dns_outcome`, `_validate_dns_response`, `handle_dns_packet_sync`, `get_dns_diagnostics`, `build_health_payload`, `_serve_forever`.
4. [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py): `HeadlessEnvironmentConfig`, `build_hardened_docker_run_args`, `cleanup_headless_probe_containers`, `DockerHeadlessProbeExecutor`, `_parse_probe_output`, `_persist_headless_failure_diagnostics`, `HeadlessReadinessService`.
5. [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py): `BatchExecutionEvidence`, `ContainerRunRequest`, `ContainerRunResult`, `HardenedDockerBackend`, `RuntimeEnvironmentManager`, `ResultEvidenceCollector`.
6. [core/runner.py](file:///d:/yemenscan1/core/runner.py): `run_docker_tool`, `_communicate_with_idle_watchdog`, `_REAL_SUBPROCESS_POPEN`, `_REAL_SUBPROCESS_RUN`.
7. [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py): دالة `run_wapiti_dast` فقط (توصيل `openapi_fetch_diagnostics` و`wap_exec_meta`).
8. [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py): `discover_in_scope_openapi_spec_for_origin`, `_looks_like_unparsed_spec_candidate`, `_default_http_get`.
9. [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) (938 سطرًا — 15 دالة اختبار) و[docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md) (224 سطرًا).

---

## 5. FIX-01 to FIX-06 Verification Results

| التصحيح | التقييم الفني | الأدلة والملاحظات |
|---|---|---|
| **`FIX-01`** | **سليم أمنيًا ووظيفيًا مع قيد معروف (`F-06`) وملاحظة بسيطة (`F-07`)** | يفرض `AuthorizedHttpFetcher` فحص `is_host_authorized_for_session_assets`, منع Metadata, منع التحويلات (`NoRedir` و`allow_redirects=False`)، وتوجيه `local_lab` عبر `isolated_lab_docker` (`verify_lab_network_isolation` + `run_docker_tool`). لم يمس `WELL_KNOWN_OPENAPI_PATHS` أو محللات Swagger/SQLite. القيد الخارجي `direct_authorized_public` يصنف كـ **`Known Limitation`** لا مانع قبول، دون أن يتجاوز `Scope Guard`. |
| **`FIX-02`** | **سليم من حيث الـ RCODEs والسياسة؛ يحتوي ملاحظات تزامن وتصنيف (`F-07`) واختبار متذبذب** | يميز الحالات السبع بدقة عند حدوثها (`upstream_servfail`, `upstream_timeout`, `policy_refusal`, `invalid_dns_response`, `unexpected_internal_error`, إلخ) دون تغيير `RCODE 0/5/2` أو سياسة النطاق. تزامن 4 خيوط × 30 استعلام (`Probe B`) أنتج `allowed=80, blocked=40`, `outcomes={"policy_refusal": 40, "upstream_servfail": 80}`, `upstream_rcodes={"2": 80}`, و`15` سجل `DNS_EVENT`. مع ذلك، `dns_queries_allowed`/`dns_queries_blocked` خارج القفل `_dns_lock`، و`NXDOMAIN=3` للمضيف المصرح يُعدّ تحت `dns_outcomes["dns_success"]` (مع تسجيل `"3": 1` في `upstream_rcodes`)، وفشل `test_net_f04` في التشغيل الشامل ثم نجح في إعادتيْن بسبب تذبذب Windows ICMP Loopback. |
| **`FIX-03`** | **تحسن جوهري لكن به فجوات أمان/ملكية محدودة (`F-03`)** | إزالة `--rm` وقراءة `docker inspect` يحفظان `State.OOMKilled`, `ExitCode`, `container_id`, `StartedAt`, `FinishedAt` قبل الحذف، ولا يُصنّف `137` كـ OOM دون `OOMKilled=true`. لكن عند تعذر `inspect` (`timeout`/`failed`) يمضي `remove_container_safely` في `docker rm -f` بدون التحقق من الوسوم، وتسبق `kill_first=True` التحقق من وسوم المحاولة، ولا تُرفض حاوية تفتقد `yemenscan.attempt_id` عند طلب `expected_attempt_id`. |
| **`FIX-04`** | **مرفوض تصحيحيًا (`F-01` P1 + `F-04` P2)** | يمنع التجاوز داخل عملية Python واحدة (`1/8` خيوط نجح)، لكنه **محلي لكل عملية فقط** ولا يحمي التوازي بين عمليات `Celery --concurrency=2` (`Probe A`: عمليتان منفصلتان قبلتا `1536m` لكل منهما بجموع `3072m > 2560m`)؛ و`HardenedDockerBackend` و`DockerHeadlessProbeExecutor` لا يمران عبره ولا يفرض Headless `--cpus` افتراضيًا؛ كما يسمح `resolve_tool_profile` بقيم `0` و`-5` عبر التثبيت الصامت إلى `0.1` CPU و`16` PIDs. |
| **`FIX-05`** | **توثيق مراحل متقدم مع ثلاث فجوات في مسار الفشل والتنظيف (`F-05` P2)** | يحافظ على Chromium `150.0.7871.181` ومهلة `90s` وعزل `--network none`، ويضع وسوم `yemenscan.role=headless_readiness_probe` دون انتحال `scan_id`/`attempt_id`. لكن عند `TimeoutExpired` لا يتم التقاط `/tmp/chrome.log`؛ وعند `HeadlessConfigurationError` يكتب JSON الفشل `failure_category="unknown_cause"` بدل `"egress_policy_denial"`؛ ودون `probe_id` قد تحذف `cleanup_headless_probe_containers()` حاوية جاهزية نشطة. |
| **`FIX-06`** | **الثابت `proves_no_vulnerabilities=False` محفوظ بدقة؛ عيب أسبقية في `classify_operational_error` (`F-02` P2)** | الفئات الـ 14 موجودة والتنقيح نشط عبر `redact_diagnostic_text` و`proves_no_vulnerabilities=False` مفروض داخل `__post_init__` و`to_dict()`. لكن فحص regex الأخطاء الشبكية يسبق فحص `timed_out`/`124` و`exit_code==137` (`Probe C`: `timed_out=True` + DNS stderr أعاد `dns_failure`؛ `137, oom=False` + `connection refused` أعاد `connection_refused`). |

---

## 6. Code Integrity Review

- **التوافق مع المستدعين (Callers Compatibility):** أضيفت المعاملات الاختيارية (`scan_id`, `diagnostics_out`, `resource_profile`, `resource_overrides`, `resource_manager`, `cpu_limit`, `diagnostics_dir`, `extra_labels`, `auto_remove`, `execution_attempt_id`) بقيم افتراضية تحفظ التوافق، واستُعمل فحص `inspect.signature` في `core/stage3_vulnerabilities.py:3072-3123` للحفاظ على استقرار الاختبارات التي تحاكي الدوال.
- **حماية المحاكاة في الاختبارات:** استخدام `_REAL_SUBPROCESS_POPEN` و`_REAL_SUBPROCESS_RUN` و`_is_subprocess_mocked()` في `core/runner.py` و`core/runtime_diagnostics.py` منع تعارض اختبارات الوحدات. مع ذلك، في [core/runtime_diagnostics.py:597](file:///d:/yemenscan1/core/runtime_diagnostics.py#L597)، يختصر الشرط التنفيذ قبل استدعاء `inspect_fn`/`remove_fn` المخصصتين إذا كان `subprocess` محاكى في الخلفية (`F-07`).
- **التنقيح في الاستثناءات:** يتم تنقيح `chrome.log` و`stderr` و`OperationalErrorRecord.reason`؛ غير أن خطأ استثناء مساعد OpenAPI عند التقاطه في [core/stage3_vulnerabilities.py:3095](file:///d:/yemenscan1/core/stage3_vulnerabilities.py#L3095) يُسجل عبر `str(_disc_exc)[:200]` دون تمرير `redact_diagnostic_text` (`F-07`).

---

## 7. Security Invariants Verification

| الثابت الأمني | الحالة | التحقق الفعلي |
|---|---|---|
| **Authorized Scope Enforcement** | **محفوظ** | `test_sec_f01`, `test_net_f02`, `test_unified_target_validation.py` (`66/68`، والفشلان في `nuclei_standalone.py` لا يتعلقان بالنطاق). |
| **Fail-Closed Behavior** | **محفوظ** | رفض `network_mode="none"` والشبكة غير المعزولة (`verified=False`) والرفض عند نقص الموارد (`RESOURCE_EXHAUSTION`). |
| **Docker Network Isolation** | **محفوظ** | بقاء `yemenscan_prod-worker-1` على `yemenscan_prod_default` فقط؛ وعدم تعديل `yemenscan_lab_net` (`Internal=true`). |
| **Safe Container Ownership & Attempt Cleanup** | **محفوظ مع تحفظ `F-03`** | حماية `PROTECTED_CONTAINER_PREFIXES`، ومنع حذف حاويات محاولة أخرى في `RUN-F05`؛ مع قيد أن تعذر `docker inspect` أو غياب `attempt_id` على الحاوية يُضعف صرامة التحقق قبل `rm`/`kill` (`F-03`). |
| **Sensitive Diagnostic Data Redaction** | **محفوظ مع تحفظ `F-07`** | `RUN-F08` أثبتت حجب `Bearer`/`Basic`/`token=` في الذاكرة وJSON؛ لوحظ عدم تنقيح `str(_disc_exc)` في `stage3_vulnerabilities.py:3095`. |
| **No False Clean Scan Conclusions** | **محفوظ** | `proves_no_vulnerabilities=False` مفروض إلزاميًا عبر `OperationalErrorRecord.__post_init__` و`to_dict()`. |
| **No Unauthorized Fallback / Bypass** | **محفوظ** | إغلاق المسار المباشر في `local_lab` ورفض التحويلات (`NoRedir`/`allow_redirects=False`). |
| **Academic External Black-Box Scope** | **متوافق** | جميع التحسينات تشخيصية وحوكمية ضمن النطاق المصرح به ودون إضافات هجومية أو تجاوز WAF. |

---

## 8. Runtime Resource and Concurrency Verification

نتائج التنفيذ الفعلي للـ **`Probe A`** عبر السكربت المعزول:

1. **التزامن متعدد الخيوط داخل عملية واحدة:** أطلقت 8 خيوط متزامنة على مثيل `RuntimeResourceManager(capacity_provider=4096 MB, 4 CPUs)` لملف `wapiti` (`1536m`, `min=1536m`, احتياط `1536m` -> متاح `2560m`). النتيجة: **`multithread_admitted_count = 1`**, **`multithread_rejected_count = 7`** بالسبب الدقيق `"insufficient_memory: available=1024MB < required=1536MB..."` وفئة `resource_exhaustion`، وتحررت الحجوزات كليًا (`multithread_remaining_snapshot = {}`). لا توجد حالة Deadlock.
2. **التزامن عبر العمليات المتعددة (`Celery --concurrency=2` prefork في [docker-compose.yml:83](file:///d:/yemenscan1/docker-compose.yml#L83)):** أطلقت عمليتا OS (`spawn`, `pid=10280` و`pid=9328`) متزامنتان بحاجز `Barrier(2)` مع `YEMENSCAN_HOST_CAPACITY_MEMORY_MB=4096` و`YEMENSCAN_HOST_RESERVED_MEMORY_MB=1536`:
   - العملية 1 (`pid=9328`): `admitted=true`, `memory_limit="1536m"`, `concurrent_allocations=1`, `snapshot_keys=["proc_1"]`.
   - العملية 2 (`pid=10280`): `admitted=true`, `memory_limit="1536m"`, `concurrent_allocations=1`, `snapshot_keys=["proc_2"]`.
   - **الأثر المؤكد (`F-01`):** الحجز في `GLOBAL_RESOURCE_MANAGER` داخل الذاكرة المحلية لكل عملية (`threading.Lock`) فقط؛ لذا يمكن لعمليتَيْ Celery worker متزامنتَيْن القبول بمجموع `3072 MB > 2560 MB` وتجاوز سعة المضيف فعليًا.
3. **إغفال `--cpus` و`RuntimeResourceManager` في Nuclei/Headless:** استدعاء `build_hardened_docker_run_args(HeadlessEnvironmentConfig())` دون تعيين متغير البيئة أظهر: `headless_has_cpus_default=False`، `headless_has_memory_default=True`، `headless_has_pids_default=True`.
4. **معالجة المدخلات الشاذة (`invalid_configs`):**
   - `YEMENSCAN_TOOL_WAPITI_MEMORY="-512m"` -> رفض سليم (`admitted=False`, `resource_exhaustion`).
   - `YEMENSCAN_TOOL_WAPITI_CPUS="0"`, `PIDS="0"` -> قبول خاطئ مع تقليص صامت إلى `cpu_limit=0.1`, `pids_limit=16` (`admitted=True`).
   - `overrides={"cpu_limit": -5, "pids_limit": -10}` -> قبول خاطئ مع تقليص صامت إلى `cpu_limit=0.1`, `pids_limit=16` (`admitted=True`).
   - `parse_memory_bytes("1.5g")` -> `ValueError` لعدم دعم الكسور العشرية.

---

## 9. Network Isolation Verification

أظهر الفحص المباشر على Docker قبل الاختبارات وبعدها التطابق التام:
- **`yemenscan_prod-web-1`:** `yemenscan_prod_default` (`172.18.0.4`).
- **`yemenscan_prod-worker-1`:** `yemenscan_prod_default` فقط (`172.18.0.2`) — **غير متصل** بـ `yemenscan_lab_net` أو `yemenscan_lab_egress` أو `yemenscan_ext_egress`.
- **`yemenscan_prod-db-1` / `redis` / `flower`:** `yemenscan_prod_default` (`172.18.0.6` / `172.18.0.5` / `172.18.0.3`).
- **`juice-shop`:** `yemenscan_lab_net` (`172.20.0.3`، شبكة داخلية معزولة).
- **`yemenscan-lab-egress-controller`:** `yemenscan_lab_egress` (`172.19.0.2`) و`yemenscan_lab_net` (`172.20.0.2`).
- **تطابق الكود داخل حاوية Worker:** تم التحقق للقراءة فقط من الرؤية المباشرة لتعديلات Phase 2 عبر Bind Mount (`docker exec yemenscan_prod-worker-1 python -c ...` -> `WORKER_MOUNT_OK True True True`). مع ذلك، بما أن خدمة Celery في `yemenscan_prod-worker-1` تعمل منذ ساعتين (`Up 2 hours`) ولم يُعد تشغيلها وفق قيود المهمة، فإن عمليات Worker العاملة حاليًا في الذاكرة لم تُعد تحميل الوحدات إلا بعد Deployment/recreate الرسمي.

---

## 10. Container Lifecycle and Cleanup Verification

- قبل الاختبارات: `ys.diag=1` فارغ، `headless_readiness_probe` فارغ، ولا توجد حاويات أدوات أو فحص جارية سوى الحاويات الدائمة السبع وحاويتيْن تاريخيتين منتهيتيْن (`ys_ext_egress_scan_20261210_152811_5dda61__dfb4c5`, `juice-shop-backup`).
- بعد الاختبارات الشاملة (بما فيها `test_02` و`test_07` و`test_run_f01`..`f09` و`test_17` لـ Kiterunner):
  - `docker ps -a --filter "label=ys.diag=1" -q` -> فارغ.
  - `docker ps -a --filter "label=yemenscan.role=headless_readiness_probe" -q` -> فارغ.
  - `docker ps -a --filter "label=yemenscan.managed=true" --format "{{.Names}}:{{.Status}}"` -> فارغ تمامًا (صفر حاويات متسربة رغم إزالة `--rm`).
  - `docker network ls --filter "label=ys.diag=1" -q` -> فارغ.
  - جميع الحاويات السبع التشغيلية بقيت `Up 2 hours` دون إعادة تشغيل.

---

## 11. Task 01 Regression Results

| الحزمة | الأمر | النتيجة | المدة | ملاحظات |
|---|---|---|---|---|
| `test_scan_execution_reliability.py` | `python -m pytest -v tests/test_scan_execution_reliability.py --tb=short` | **26/26 PASSED** (0 Failed, 0 Skipped) | `30.28s` | تحقق كامل من Locks, Fencing Tokens, Recovery, Cancellation, Publication. |
| `test_scan_execution_reliability_integration.py` | `python -m pytest -v tests/test_scan_execution_reliability_integration.py --tb=short` | **14/14 PASSED** (0 Failed, 0 Skipped) | `130.39s` | PostgreSQL `yemenscan_test_db` + Redis + Celery Worker معزول. |
| **`Probe D`** (`test_rel_05` & `test_rel_09`) | 3 تشغيلات متتالية `-k "test_rel_05 or test_rel_09"` | **3/3 PASSED** (2 passed each) | `6.71s`, `6.62s`, `6.70s` | يُثبت أن الفشل العابر الملاحظ سابقًا في `task-21885` كان **`Test Environment Pressure / Test Timing Sensitivity`** على مهلات TTL القصيرة (`0.8s`/`1.2s`) أثناء تشغيل متوازٍ ثقيل، وليس خللًا في Task 01 أو تراجعًا من Task 02. |

---

## 12. Task 02 Acceptance Test Results

الأمر المنفذ: `python -m pytest -v tests/test_task02_network_runtime_stability.py --tb=short` على بيئة المضيف المعزولة مع Docker (`98.46s`):

- **الإجمالي:** Collected **15**, **14 PASSED**, **1 FAILED (`test_net_f04`)**, 0 Skipped, 0 Deselected.
- **نتائج إعادة `test_net_f04` منفردًا (`task-22116`):** **PASSED** مرتيْن متتاليتَيْن (`1.43s`, `1.09s`).
- **التحليل الدقيق لاختبار `test_net_f04`:** في التشغيل الشامل ظهر خطأ `assert rt_dead.dns_outcomes["upstream_communication_failure"] == 1` (`0 == 1`)؛ وسجّل المتحكم: `{"controller_id": "ctrl-dead", "outcome": "upstream_timeout", "elapsed_ms": 306.53, "error_type": "TimeoutError"}`. السبب هو اعتماد الاختبار في [tests/test_task02_network_runtime_stability.py:334-337](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py#L334-L337) على فتح مقبس UDP وإغلاقه وانتظار رد ICMP Port Unreachable (`WSAECONNRESET`) خلال `0.3s` على Windows Loopback؛ وحين يتأخر أو لا يصل إشعار ICMP في نواة الشبكة يتعثر الاستقبال كـ `TimeoutError` (`upstream_timeout`) بدل `ConnectionResetError` (`upstream_communication_failure`).

| Test ID | الوصف | التشغيل الشامل | الإعادة المنفردة | التقييم |
|---|---|---|---|---|
| `NET-F01` | اتصال مساعد OpenAPI عبر `isolated_lab_docker` | PASSED | — | يحاكي حاوية مختبر حية، جيد. |
| `NET-F02` | حظر الاتصال المباشر وMetadata و`network=none` | PASSED | — | سليم. |
| `NET-F03` | التمييز بين `not_found` و`unreachable` و`parse_failed` | PASSED | — | يعتمد على `http_get_fn` محاكى للنقل. |
| `NET-F04` | تسجيل حالات DNS السبع و`DNS_EVENT` | **FAILED** (`TimeoutError`) | **PASSED (2/2)** | **اختبار متذبذب** لارتكازه على ICMP loopback على Windows. |
| `NET-F05` | ثبات `RCODE` وسياسة الرفض و`dns_diagnostics` | PASSED | — | سليم. |
| `RUN-F01` | حفظ بيانات إنهاء حاوية حية سليمة قبل إزالتها | PASSED | — | يختبر Docker فعليًا. |
| `RUN-F02` | التمييز بين OOM حقيقي وSIGKILL و137 بلا دليل | PASSED | — | يختبر Docker `24m` OOM و`docker kill` فعليًا. |
| `RUN-F03` | التمييز بين Timeout والإلغاء مع تنظيف الحاوية | PASSED | — | يختبر Docker فعليًا. |
| `RUN-F04` | مرونة التنظيف عند فشل Inspect أو Remove | PASSED | — | يعتمد على دوال حقن اختبارية (`inspect_fn`/`remove_fn`). |
| `RUN-F05` | منع حذف حاوية محاولة أخرى أو بنية تحتية | PASSED | — | يختبر Docker فعليًا. |
| `RUN-F06` | تطبيق حدود `--memory`/`--cpus`/`--pids-limit`/`--shm-size` | PASSED | — | يختبر Docker `inspect` فعليًا على `alpine`. |
| `RUN-F07` | الرفض الآمن عند نفاد الذاكرة أو `/tmp` | PASSED | — | يختبر ضمن عملية واحدة؛ لم يختبر عبر العمليات المتعددة. |
| `RUN-F08` | تصنيف مرحلة فشل Headless وتنقيح الأسرار في JSON | PASSED | — | يعتمد على `_parse_probe_output` و`_FailExec` محاكى. |
| `RUN-F09` | وسوم حاوية الجاهزية وتنظيفها + تشغيل Probe حي | PASSED | — | يختبر `HeadlessReadinessService` حيًا. |
| `SEC-F01` | ثبات `proves_no_vulnerabilities=False` وعزل Worker | PASSED | — | سليم. |

---

## 13. Shared Component Regression Results

جميع الحزم شُغّلت مع ضبط `DATABASE_URL` و`TEST_DATABASE_URL` على `postgresql+psycopg://.../yemenscan_test_db`:

| الحزمة | Collected | Passed | Failed | Skipped | Deselected | المدة | حالات الفشل |
|---|---:|---:|---:|---:|---:|---|---|
| `tests/test_headless_readiness.py` | 8 | **8** | 0 | 0 | 0 | `63.77s` | — |
| `tests/test_wapiti_nuclei_integration_enhancement.py` | 8 | **8** | 0 | 0 | 0 | `195.10s` | شمل `test_07` الحي بالكامل ونجح! |
| `tests/test_nuclei_execution_engine.py` | 19 | **18** | **1** *(نجح عند الإعادة `9.79s`)* | 0 | 0 | `101.96s` | `test_14` (فشل `nc` startup race عابر + `WinError 32`؛ نجح منفردًا) |
| `tests/test_nuclei_phase733_completion.py` | 11 | **10** | **1** | 0 | 0 | `30.57s` | `test_11` (`PRE-02` المسبق؛ `test_02` الحي نجح!) |
| `tests/test_unified_target_validation.py` | 68 | **66** | **2** | 0 | 0 | `23.90s` | `test_standalone_nuclei_lna_only...` و`test_standalone_nuclei_ipv6...` (`PRE-01`) |
| `tests/test_stage3_waf_bypass.py` | 4 | **4** | 0 | 0 | 0 | `8.39s` | — |
| `tests/test_kiterunner_auto_strategy.py` | 16 | **16** | 0 | 0 | 0 | `35.52s` | *(ملاحظة: العدد الحقيقي 16 وليس 17 كما ذُكر في التقرير السابق)* |
| `tests/test_kiterunner_quality_and_integration.py` | 50 | **48** | **2** | 0 | 0 | `349.56s` | `test_11` (`PRE-03`), `test_47` (`PRE-04`) |

---

## 14. Baseline Comparison of Existing Failures

تم التحقق المباشر عبر `git worktree add --detach .../wt_a1abb75 a1abb75` وتشغيل نفس الاختبارات على بيئة متطابقة قبل إزالة الـ worktree:

| الرمز | الاختبار | Baseline (`a1abb75`) | الحالة الحالية (Phase 2) | التصنيف المعتمد | التبرير والدليل |
|---|---|---|---|---|---|
| **`PRE-01`** | `test_standalone_nuclei_lna_only_when_isolated_lab_network` & `test_standalone_nuclei_ipv6_explicit_unsupported_and_ipv6_parsing` | **FAILED** (`NameError: name 'egress_proxy_url' is not defined` في `core/nuclei_standalone.py:850`) | **FAILED** (نفس الاستثناء والسطر تمامًا) | **`Confirmed Pre-existing Failure`** + **`Functional Defect`** *(P1 للجاهزية العامة، لا يُعد تراجعًا من Task 02)* | الدالة `build_standalone_nuclei_args` غير معدلة في Task 02؛ لكنه يعطّل `run_standalone_nuclei` (Independent Scanning). |
| **`PRE-02`** | `test_11_oast_metadata_and_celery_comprehensive_timeouts` | **FAILED** (`assert 7860 >= 11700` عند `tests/test_nuclei_phase733_completion.py:599`) | **FAILED** (نفس القيمة `7860`) | **`Confirmed Pre-existing Failure`** + **`Obsolete Test Expectation`** *(P3، ليس تراجعًا من Task 02)* | `_compute_dynamic_celery_limits` ([core/tasks.py:733-748](file:///d:/yemenscan1/core/tasks.py#L733-L748)) تستخدم التقسيم التكيفي للشرائح منذ Task 01 (`a1abb75`). |
| **`PRE-03`** | `test_11_concurrent_runner_telemetry_isolation_and_failure_states` | **FAILED** (`AssertionError: False is not true` عند `tests/test_kiterunner_quality_and_integration.py:609`) | **FAILED** (نفس الخطأ تمامًا) | **`Confirmed Pre-existing Failure`** + **`Obsolete Test Expectation`** *(P3، ليس تراجعًا من Task 02)* | دالة `_fake_watchdog` في الاختبار (سطر `576`) لا تقبل معامليْ `no_progress_timeout` و`silent_grace_timeout` اللذين يمررهما `runner.py` منذ Task 01. |
| **`PRE-04`** | `test_47_multi_batch_complete_coverage_and_budget_guard_partial` | **FAILED** (`AssertionError: 25 != 20` عند `tests/test_kiterunner_quality_and_integration.py:2990`) | **FAILED** (نفس النتيجة `25 != 20`) | **`Confirmed Pre-existing Failure`** + **`Test Infrastructure Issue`** *(P3، ليس تراجعًا من Task 02)* | مكرر الزمن `mono_vals` ([سطر 2972](file:///d:/yemenscan1/tests/test_kiterunner_quality_and_integration.py#L2972)) يُستنفد ويعيد `5000.0` عند التهيئة الأولى في `stage2_web_probing.py` غير المعدل في Task 02، ما يؤدي لتجاهل حرس الميزانية وتمرير الدفعتين في بيئة المحاكاة. |

---

## 15. Previously Excluded Tests

تم تشغيل كافة الاختبارات الثلاثة المستبعدة سابقًا في بيئة معزولة وآمنة بنسبة 100%:
1. **`test_07_live_docker_controlled_lab_effectiveness_evaluation`** (`tests/test_wapiti_nuclei_integration_enhancement.py`): أمكن تشغيله بأمان تام على شبكة Docker معزولة مع توفر الصورة الأقدم `yemscan/wapiti:3.3.2-pre-formfix-bak` -> **PASSED** (ضمن `8/8 passed` في `195.10s`).
2. **`test_02_live_docker_external_egress_and_hardened_nuclei_execution`** (`tests/test_nuclei_phase733_completion.py`): أمكن تشغيله بأمان تام على حاوية upstream اصطناعية معزولة داخل `yemenscan_ext_egress`/`yemenscan_ext_uplink` دون مرور أي طلب خارجي -> **PASSED**.
3. **`test_standalone_nuclei_lna_only_when_isolated_lab_network`** (`tests/test_unified_target_validation.py`): شُغّل وفشل بوضوح بسبب الخلل المسبق `PRE-01` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850).

*(كما لوحظ في الإعادة الكاملة للحزمة `test_nuclei_execution_engine.py` فشلٌ عابر لاختبار `test_14_legacy_and_live_staging_untouched_plus_real_docker_probe` بمصفوفة فارغة في `findings.jsonl` + `WinError 32` بسبب سباق بدء `nc -lk -p 18119 &` داخل الاختبار؛ وبإعادته منفردًا اجتاز في `9.79s`.)*

---

## 16. Historical Incident Verification

بفحص ملفات الفحص التاريخي المؤرخ في 10 ديسمبر [scans/scan_20261210_152811_5dda61_skyway-trave.onrender.com](file:///d:/yemenscan1/scans/scan_20261210_152811_5dda61_skyway-trave.onrender.com):

| الحادثة التاريخية (`152811`) | الحالة التصنيفية الموثقة | التحقق والأدلة |
|---|---|---|
| **Wapiti Exit Code 137** (الأصلان `https://` و`http://` في `wapiti_metadata.json`) | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` (`RUN-F01`–`F05`) | السبب التاريخي (OOM أم إلغاء أم ضغط موارد) **لا يزال غير محسوم** لفقدان الحاوية بـ `--rm` وقتها (و`failed_targets` أظهر شعار Wapiti المقتطع عند 240 حرفًا). المنظومة الآن تسجل `State.OOMKilled` و`ExitCode` قبل الإزالة. |
| **Nuclei DNS `could not resolve, max retries exceeded`** (`grp-001-dns-list--b001`) | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` (`NET-F04`) | السجل التاريخي لا يحفظ سبب `RCODE=2`. الآن يسجل المتحكم النتائج السبع و`DNS_EVENT`؛ مع ملاحظة قيد تصنيف `F-02` إذا انتهت مهلة حاوية كاملة أثناء وجود أخطاء DNS في `stderr`. |
| **Headless Readiness `90s` Timeout** | `Historical Root Cause Unconfirmed`؛ `Diagnostic Capability Implemented` (`RUN-F08`, التحفظ `F-05`) | تعذر إثبات سبب تأخر `90s` في 10 ديسمبر. المنظومة تسجل الآن المراحل، **لكن** فشل مهلة 90s لا يزال يفقد `/tmp/chrome.log` (`F-05a`). |
| **Nuclei Headless `net::ERR_ACCESS_DENIED`** (`grp-003`, `grp-004`, `grp-007`) | `Deferred to a Subsequent Task` (**Task 04**) | غير محلول ضمن نطاق Task 02، ولا يدل نجاح Readiness Probe (`--network none`) على عمل قوالب Headless عبر وكيل الخروج في الفحص الحقيقي. |

---

## 17. Identified Findings and Severity Classification

### أولًا: مشكلات Task 02 المكتشفة

#### **`F-01` — عدم وجود ضبط موارد مشترك بين عمليات Celery Prefork وتجاوز Nuclei/Headless لـ `RuntimeResourceManager`**
- **Severity:** **P1 — High** *(Acceptance Blocker)*
- **Affected component / Location:** [core/runtime_diagnostics.py:902-1154](file:///d:/yemenscan1/core/runtime_diagnostics.py#L902-L1154), [docker-compose.yml:83](file:///d:/yemenscan1/docker-compose.yml#L83), [core/headless_readiness.py:149, 276-340](file:///d:/yemenscan1/core/headless_readiness.py#L149), [core/nuclei_execution_engine.py:3260-3285](file:///d:/yemenscan1/core/nuclei_execution_engine.py#L3260)
- **Description:** `GLOBAL_RESOURCE_MANAGER` يستخدم `threading.Lock` و`_active_allocations` في ذاكرة العملية فقط، بينما يعمل `worker` بخيار `--concurrency=2` (عمليتا prefork مستقلتان). كما أن `HardenedDockerBackend` و`DockerHeadlessProbeExecutor` لا يمران عبر `RuntimeResourceManager`، ولا تضيف `build_hardened_docker_run_args` حد `--cpus` افتراضيًا.
- **Evidence & Reproduction:** `Probe A` أثبت قبول عمليتَيْن منفصلتَيْن (`pid=10280`, `pid=9328`) لحصة `1536m` لكل منهما تزامنيًا (`3072m > 2560m` المتاحة على مضيف `4096m` بعد الاحتياط `1536m`)؛ و`headless_has_cpus_default=False`.
- **Operational / Security Impact:** إمكانية التجاوز الفعلي لذاكرة ومعالج المضيف (`5.72 GiB RAM` / `4 CPUs`) وتهديد استقرار `Web`/`Worker`/`DB`/`Redis` عند تزامن مهام Fحص أو دفعات Nuclei.
- **Baseline Comparison:** أُضيف ضمن Task 02 `FIX-04` ولم يحقق المتطلب بين العمليات.
- **Recommended Corrective Action:** اعتماد سجل حجوزات مشترك على القرص (ملف قفل File-locked JSON أو Redis بإصدار منسّق مع fallback محلي ذري) داخل `RuntimeResourceManager` لتجميع الحجوزات النشطة عبر العمليات وتنظيف الحجوزات اليتيمة (بفحص PID/حاوية)، وتمرير حدّ `--cpus` الافتراضي والقبول الموارد في Nuclei/Headless أو ربطهما صراحة بـ `RuntimeResourceManager`.
- **Acceptance Impact:** **مانع للقبول** (يُخالف معياري القبول #5 و#7).

#### **`F-02` — عيب أسبقية التصنيف في `classify_operational_error` (تغليب `stderr` الشبكي على `Timeout`/`137`)**
- **Severity:** **P2 — Medium**
- **Affected component / Location:** [core/runtime_diagnostics.py:253-320](file:///d:/yemenscan1/core/runtime_diagnostics.py#L253-L320)
- **Description:** يُفعل المتغير `check_net` إذا احتوى `stderr` أو `error_message` على أي مطابقة للـ Regex الشبكي، ويُنفّذ قبل التحقق من `timed_out`/`exit_code == 124` (سطر `294`) و`exit_code == 137` (سطر `304`).
- **Evidence & Reproduction:** `Probe C` أثبت إرجاع `dns_failure` عند تمرير `timed_out=True` مع رسالة DNS عارضة في `stderr`، وإرجاع `connection_refused` عند تمرير `exit_code=137, oom_killed=False` مع `"connection refused"` في `stderr`.
- **Operational / Security Impact:** إخفاء السبب الحقيقي لانتهاء العملية (مهلة صلبة أو `SIGKILL`) وراء خطأ عابر مطبوع في السجل الجزئي.
- **Recommended Corrective Action:** فحص `ownership_lost`, `cancelled`, `oom_killed is True`, و`timed_out`/`exit_code == 124` والإنهاء بالإشارات `137`/`exit_code != 0` قبل فحص نصوص `stderr` الشبكية عند تنفيذ حاويات كاملة (مع حصر الأولوية للنص عند استدعاءات `is_http_helper=True` أو `exit_code is None and not timed_out`).
- **Acceptance Impact:** يقتضي تصحيحًا قبل الإغلاق النهائي (يؤثر على معيار #9).

#### **`F-03` — ثغرات تحقق الملكية في مسار الإزالة الطارئة (`inspect` الفاشل، `kill_first`, وغياب `attempt_id`)**
- **Severity:** **P2 — Medium**
- **Affected component / Location:** [core/runtime_diagnostics.py:527-555, 643-653](file:///d:/yemenscan1/core/runtime_diagnostics.py#L527-L555)
- **Description:** (أ) إذا عاد `inspect_container_state` بحالة `"timeout"` أو `"failed"`, تتجاوز `remove_container_safely` كتلة التحقق من الوسوم (`if insp_status == "ok":`) وتنفذ `docker rm -f <name>` (أثبته `Probe C`: `remove_after_inspect_timeout`). (ب) مع `kill_first=True`، تُرسل `docker kill` قبل قراءة وسوم الملكية. (ج) الشرط `if lbl_att and lbl_att != expected_attempt_id:` لا يرفض حذف حاوية تفتقد وسم `yemenscan.attempt_id`.
- **Operational / Security Impact:** إن فشلت قراءة `inspect` مؤقتًا قد تُحذف حاوية غير مُتحققة من وسومها (رغم بقاء حماية `PROTECTED_CONTAINER_PREFIXES` والأسماء الفريدة بـ UUID).
- **Recommended Corrective Action:** فرض `fail-closed` في التنظيف عند فشل `inspect` (عدم حذف حاوية لم تثبت وسومها أو رفض الحذف إذا أُعطيت قيود ملكية)، والتحقق من الملكية قبل `docker kill`، واشتراط مطابقة `lbl_att == expected_attempt_id` صراحة عند تمرير `expected_attempt_id`.

#### **`F-04` — قبول قيم موارد صفرية/سالبة via clamping + تسريب حجز محتمل في `runner.py`**
- **Severity:** **P2 — Medium**
- **Affected component / Location:** [core/runtime_diagnostics.py:755-769, 880-1006](file:///d:/yemenscan1/core/runtime_diagnostics.py#L996-L1006), [core/runner.py:950-1029](file:///d:/yemenscan1/core/runner.py#L950-L1029)
- **Description:** تقبل `_env_float`/`_env_int` الصفر (`0`), وتتجاهل القيم السالبة فتُبقي أو تُثبّت `overrides` سالبة عند `cpu_limit=0.1`, `pids_limit=16` (`Probe A`)، ما يسمح بقبول إعداد فاسد (`CPU=0` أو `-5`) تحت الحد الأدنى للأداة (`0.50` للـ `wapiti`). كما ترفض `parse_memory_bytes` الأحجام العشرية (`"1.5g"`). وفي `runner.py:950-1029` قد يُترك حجز في `_active_allocations` إذا وقع استثناء بين `admit_and_reserve()` ودخول كتلة `try:` عند السطر `1029`.
- **Recommended Corrective Action:** رفض القيم `<= 0` في تهيئة الموارد بـ `RESOURCE_EXHAUSTION` وعدم خفض حد الفحص دون `min_cpu_limit`، وتوسيع `admit_and_reserve` ليشمل `try ... finally` فور الحجز في `runner.py`.

#### **`F-05` — فجوات تشخيص جاهزية Headless عند المهلة أو خطأ الإعداد أو التنظيف الشامل**
- **Severity:** **P2 — Medium**
- **Affected component / Location:** [core/headless_readiness.py:518-524, 782-786, 1185, 1273-1290](file:///d:/yemenscan1/core/headless_readiness.py#L1185)
- **Description:** (أ) عند بلوغ مهلة `90s` (`TimeoutExpired`) يُقتل المحتوى الخارجي قبل وصول الحاوية إلى `tail -n 80 /tmp/chrome.log` فلا يُستخرج سجل المتصفح. (ب) عند `HeadlessConfigurationError` يكتب الملف المحفوظ `failure_category="unknown_cause"` بدل `"egress_policy_denial"` (`Probe C`). (ج) استدعاء `cleanup_headless_probe_containers()` بدون `probe_id` لا يصفي على `status=exited` فيمكنه حذف probe حي.
- **Recommended Corrective Action:** حفظ `chrome.log` عبر مجلد `/tmp` أو `docker cp`/حجم مؤقت قبل `remove` عند `TimeoutExpired`، وتمرير `report.diagnostics["failure_category"]` إلى `_persist_headless_failure_diagnostics`، وقصر التنظيف غير المقيد بـ `probe_id` على الحاويات المنتهية أو المتجاوزة لعمر زمني.

#### **`F-06` — عدم توجيه جلب OpenAPI الخارجي عبر `External Egress Controller`**
- **Severity:** **P2 — Medium** *(**`Known Limitation`** — ليس مانع قبول)*
- **Affected component / Location:** [core/authorized_http_helper.py:250](file:///d:/yemenscan1/core/authorized_http_helper.py#L250)
- **Description:** مسار الأهداف العامة يستخدم `direct_authorized_public` من `Worker` مع `Scope Guard` وحظر SSRF وMetadata ومنع التحويلات، لأن `External Egress Controller` يعمل فقط أثناء دفعات المرحلة `3B`. موثق بوضوح ولا يتجاوز الضوابط.

#### **`F-07` — ملاحظات جودة وتزامن وتذبذب اختبار `test_net_f04`**
- **Severity:** **P3 — Low**
- **Location & Details:**
  1. [tests/test_task02_network_runtime_stability.py:334-337](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py#L334-L337): `test_net_f04` يعتمد على رد ICMP على منفذ UDP مغلق بـ loopback في Windows، ففشل مرة بـ `TimeoutError` (`0 == 1`) ثم نجح مرتيْن (`1.43s`, `1.09s`). يُوصى باختبار `upstream_communication_failure` عبر `OSError` محدد بالإضافة للاختبار الشبكي.
  2. [core/external_egress_controller.py:622,632](file:///d:/yemenscan1/core/external_egress_controller.py#L622): `dns_queries_allowed`/`dns_queries_blocked` تُحدث خارج `_dns_lock`؛ واستجابات `NXDOMAIN (3)` تُحسب تحت `dns_outcomes["dns_success"]` (مع دقة `upstream_rcodes["3"]`).
  3. [core/wapiti_session_extractor.py:342,356](file:///d:/yemenscan1/core/wapiti_session_extractor.py#L342): شرط `if not fetcher.origin_authorized:` مكرر دون فائدة بعد دمج التحقق.
  4. [core/stage3_vulnerabilities.py:3095](file:///d:/yemenscan1/core/stage3_vulnerabilities.py#L3095): `str(_disc_exc)[:200]` غير منقّح بـ `redact_diagnostic_text`.
  5. [core/runtime_diagnostics.py:597](file:///d:/yemenscan1/core/runtime_diagnostics.py#L597): `_is_subprocess_mocked()` يتجاوز `inspect_fn`/`remove_fn` الممررين صراحة.

#### **`F-08` — تناقضات توثيقية في تقرير Phase 2 و`docs/NETWORK_AND_RUNTIME_STABILITY.md`**
- **Severity:** **P3 — Low** *(Documentation)*
- **Details:** (أ) ذكر تقرير Phase 2 "اختبارات القبول الستة عشرة (16)" في الجدول رقم 4، بينما ملف الاختبار [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) يحتوي على **15** اختبارًا (`NET-F01..05` + `RUN-F01..09` + `SEC-F01`). (ب) احتسب تقرير Phase 2 حزمة `test_kiterunner_auto_strategy.py` كـ `17` اختبارًا بينما العدد الحقيقي المجموع هو **16**. (ج) لم تذكر وثيقة [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md) قيود `F-01` (محلية `GLOBAL_RESOURCE_MANAGER` وغياب `--cpus` عن Headless) أو ضياع `chrome.log` عند مهلة 90s (`F-05a`).

---

### ثانيًا: المشكلات السابقة للأساس (`Baseline Pre-existing Findings`)

- **`PRE-01` (P1 — High للجاهزية العامة للمنصة، خارج Task 02):** `NameError: name 'egress_proxy_url' is not defined` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850) — مؤكدة على `a1abb75` وتُعطل `run_standalone_nuclei`.
- **`PRE-02`, `PRE-03`, `PRE-04` (P3 — Low، خارج Task 02):** أخطاء توقع/محاكاة اختبارية قديمة مؤكدة على `a1abb75` في `test_11` (`test_nuclei_phase733_completion.py`)، و`test_11`/`test_47` (`test_kiterunner_quality_and_integration.py`).

---

## 18. Documentation Review

بمراجعة [docs/NETWORK_AND_RUNTIME_STABILITY.md](file:///d:/yemenscan1/docs/NETWORK_AND_RUNTIME_STABILITY.md):
- **نقاط القوة:** يغطي المحاور الأربعة عشر كاملةً، ويفصل بأمانة بين الأسباب المثبتة والغير محسومة (Wapiti 137، DNS التاريخي، مهلة 90s)، ويذكر أرقام Phase 1 وPhase 1B الفعلية (مثل `Chromium 150.0.7871.181`، `23.6s`، `4 CPUs / ~5.72 GiB RAM`)، ويذكر العدد الصحيح `15/15 PASSED` في البند 12.
- **نقاط تستوجب التصحيح للاستخدام الأكاديمي في الفصل الخامس:**
  1. توضيح أن `GLOBAL_RESOURCE_MANAGER` محصور حاليًا في نطاق العملية الواحدة ولا يفرض التوازن المشترك بين عمال Celery Prefork (`F-01`)، وأن Headless/Nuclei `HardenedDockerBackend` لم يرتبطا بعد به ولم يمررا `--cpus` افتراضيًا.
  2. تصحيح رقم `test_kiterunner_auto_strategy.py` في البند 12 من `17/17` إلى `16/16`.
  3. توثيق عدم التقاط `/tmp/chrome.log` عند انتهاء المهلة الكامل (`90s TimeoutExpired`) حتى استكماله، وتذبذب `test_net_f04` على Windows loopback، وفشل `test_14` العابر.

---

## 19. Acceptance Criteria Matrix

| # | المعيار الإلزامي (Section 13) | النتيجة | التبرير الموضوعي |
|---|---|---|---|
| 1 | صحة تنفيذ FIX-01 إلى FIX-06 | **جزئي (FAIL بسبب FIX-04 وعيوب P2)** | `FIX-01`, `FIX-02` سليمين وظيفيًا؛ `FIX-04` به `F-01 (P1)`، و`FIX-03/05/06` بها `F-02..F-05 (P2)`. |
| 2 | نجاح جميع اختبارات القبول الإلزامية | **جزئي (`14/15` شامل + `test_net_f04` متذبذب)** | اجتاز 14 اختبارًا بصورة حتمية؛ فشل `test_net_f04` في التشغيل الشامل ثم نجح مرتيْن عند الإعادة. |
| 3 | عدم وجود تراجع مؤكد في Task 01 | **PASS** | `26/26` + `14/14` تكامل حي + `3/3` إعادة `test_rel_05`/`test_rel_09`. |
| 4 | عدم وجود مشكلات أمنية حرجة (`P0`) | **PASS** | صفر عيوب P0؛ العزل الشبكي والنطاق والتنقيح سليمة. |
| 5 | عدم وجود مشكلات تشغيلية عالية الأولوية في Task 02 | **FAIL (`F-01`)** | `F-01 (P1)`: عدم ضبط التزامن بين عمال Celery Prefork وعدم شمول Nuclei/Headless. |
| 6 | سلامة العزل الشبكي والنطاق المصرح به | **PASS** | Worker في `yemenscan_prod_default` فقط؛ لا مسارات التفاف. |
| 7 | صحة آلية إدارة الموارد والتزامن | **FAIL (`F-01`, `F-04`)** | تزامن العملية الواحدة ناجح (`1/8`)، لكن التزامن عبر العمليات (`spawn` prefork) سمح بتجاوز السعة (`3072m > 2560m`) وقُبلت قيم `0` و`-5`. |
| 8 | سلامة إدارة الحاويات والتنظيف | **PASS مع تحفظ (`F-03`)** | صفر حاويات متسربة؛ لكن تعذر `inspect` يتجاوز التحقق من الوسوم في `remove_container_safely`. |
| 9 | صحة تصنيف الأخطاء التشغيلية | **PASS مع تحفظ (`F-02`)** | الثابت `proves_no_vulnerabilities=False` مصان؛ أسبقية `stderr` تغطي `Timeout/137`. |
| 10 | التحقق بالأدلة من حالات الفشل السابقة | **PASS** | أُثبتت الأربع حالات على `a1abb75` معزول (`PRE-01..04`). |
| 11 | توفر أدلة كافية من اختبارات التكامل | **PASS** | شغّلت اختبارات التكامل الحية كلها بما فيها `test_02` و`test_07`. |
| 12 | عدم وجود ادعاءات غير مثبتة في التوثيق | **PASS مع تحفظ (`F-08`)** | الأسباب التاريخية مصنفة بأمانة؛ ينقص التوثيق قيود `F-01`/`F-05` ورقم `16/16`. |
| 13 | توثيق جميع القيود المتبقية وتأثيرها | **PASS** | موثق في تقرير المراجعة هذا وتقرير Phase 2. |
| 14 | عدم حدوث تعديلات خارج نطاق المرحلة | **PASS** | Zero unintended changes. |

---

## 20. Remaining Limitations and Deferred Work

1. **مؤجل إلى Task 03 (Wapiti):** منطق اكتشاف مسارات OpenAPI وأسباب فشل أصول Wapiti التفصيلية.
2. **مؤجل إلى Task 04 (Nuclei):** تفسير `net::ERR_ACCESS_DENIED` وميزانيات توزيع دفعات Nuclei (`skipped_budget_exhausted`).
3. **قيد معروف خارجي لـ OpenAPI (`F-06`):** `direct_authorized_public` لا يستخدم وكيل Egress Controller حاليًا.
4. **عطل مسبق في المسار المستقل (`PRE-01`):** `core/nuclei_standalone.py:850` يمنع استخدام `run_standalone_nuclei` لحين إصلاحه بصورة مستقلة.
5. **ثبات الاختبارات التاريخية (`PRE-02`, `PRE-03`, `PRE-04`, وسباق `test_14`):** تحتاج تحديثًا اختباريًا خارج نطاق Task 02.

---

## 21. Deployment Readiness Assessment

- **هل النسخة الحالية جاهزة للتفعيل التشغيلي عبر `docker compose up` الآن؟** **لا.** يجب أولًا إغلاق الخلل **`F-01`** والعيوب **`F-02`..`F-05`** (جولة تصحيح محدودة النطاق لـ Task 02)، وتحديث تبعية الاختبارات/التوثيق (`F-08` و`test_net_f04`). كما يُنصح قبل أي نشر إنتاجي للمنصة بمعالجة الخلل المسبق **`PRE-01`** في `core/nuclei_standalone.py:850`.
- **حالة حاويات المنصة الحالية:** تعمل `yemenscan_prod-web-1` و`yemenscan_prod-worker-1` و`db` و`redis` و`flower` بحالتها الموروثة (`Up 2 hours`) ولم تُعد تشغيلها. ومع وجود bind mount محدث، فإن عمليات Worker قيد العمل في الذاكرة لا تستعمل الشيفرة الجديدة إلا عند إعادة الإنشاء/التشغيل المعتمدة بعد قبول التصحيحات.

---

## 22. Final Git and Environment Status

- **Branch / HEAD:** `integrate/upstream-enrichment-phase733` @ `a1abb756d3c26763ea42db81fd4e110132272c16`
- **Git Worktrees:** `D:/yemenscan1` فقط (أُزيل `wt_a1abb75` بنجاح).
- **Modified (`M`):** 6 ملفات (`core/external_egress_controller.py`, `core/headless_readiness.py`, `core/nuclei_execution_engine.py`, `core/runner.py`, `core/stage3_vulnerabilities.py`, `core/wapiti_session_extractor.py`).
- **Untracked (`??`):** `core/authorized_http_helper.py`, `core/runtime_diagnostics.py`, `tests/test_task02_network_runtime_stability.py`, `docs/NETWORK_AND_RUNTIME_STABILITY.md`, `docs/TASK_02_FINAL_ACCEPTANCE_REVIEW.md`, بالإضافة للملفين السابقين (`docker-compose.lab-dev.yml.before-flower-fix.bak`, `"tatus --short"`).
- **Docker النظافة والعزل:** صفر حاويات مؤقتة أو تشخيصية أو مُدارة متبقية (`ys.diag=1`, `headless_readiness_probe`, `yemenscan.managed=true` فارغة كلها)، والـ Worker في `yemenscan_prod_default` فقط.

---

## 23. Final Acceptance Decision

- **قرار قبول Task 02:** **`REJECTED — CORRECTIVE ACTION REQUIRED`**
- **الأسباب الحاكمة:** وجود عيب مؤثر عالي الأولوية داخل نطاق المهمة (**`F-01` — P1 High**: عدم حماية الموارد عبر عمليات Celery Prefork وإغفال `--cpus`/مدير الموارد في Headless/Nuclei) يخرق معياري القبول #5 و#7، إضافة إلى العيوب المتوسطة **`F-02`..`F-05`** وتذبذب **`test_net_f04`** والتناقض التوثيقي **`F-08`**.
- **توصية الانتقال إلى Task 03:** **لا يُنتقل إلى Task 03 حاليًا**؛ يُنفذ أولًا مسار تصحيحي قصير ومحدود النطاق (Corrective Pass) لإغلاق `F-01`..`F-05` + `F-07` (`test_net_f04`) + تحديث الفصل الخامس `F-08` وإعادة التحقق، ثم اعتماد Task 02 وإغلاقه قبل الانتقال إلى Task 03 (مع ملاحظة أن جاهزية المنصة الشاملة تتطلب كذلك إغلاق `PRE-01` في `core/nuclei_standalone.py`).
