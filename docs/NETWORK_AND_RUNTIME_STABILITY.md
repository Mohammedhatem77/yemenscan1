# YemScan — استقرار الشبكة وبيئة التشغيل (Task 02: Network & Runtime Stability)

> **المجال:** تطوير وموثوقية الشبكة المعزولة وتشخيص بيئة تنفيذ الحاويات (**Sequential Scanning Engine Only** — الفصل الخامس / Task 02 Phase 4)
> **الترتيب الإلزامي المعتمد:** `Subfinder -> Naabu -> httpx -> Kiterunner -> Wapiti -> Nuclei` (`Wapiti` قبل `Nuclei` وتغذية تراكمية للمراحل اللاحقة)
> **الفرع المرجعي:** `integrate/upstream-enrichment-phase733`
> **نقطة الأساس المعتمدة:** `a1abb75` (`feat(scan-lifecycle): implement reliable execution ownership, adaptive lifecycle, and result integrity`)
> **الحالة:** مكتمل على مستوى تصحيحات الفحص المتسلسل (`Phase 4`) والتحقق والاختبار — **جاهز للانتقال إلى تطوير Wapiti (`READY FOR TASK 03 — WAPITI DEVELOPMENT`)** مع حفظ القيود والأعمال المؤجلة صراحة.

---

## 1. المشكلات السابقة والأدلة التاريخية

كشفت مراجعة الفحص الميداني الخارجي المؤرخ في 10 ديسمبر (`scan_20261210_152811_5dda61`) والفحوصات المختبرية المتتابعة عن خمس فجوات تشغيلية وشبكية متداخلة، دون المساس بصحة سياسات العزل الأساسية نفسها:

1. **فشل تحليل الأسماء المحلية من داخل `Worker` (`NET-01`):** أظهر اختبار تحليل اسم خدمة المختبر (`juice-shop`) من داخل حاوية `Worker` الخطأ `socket.gaierror: [Errno -5] No address associated with hostname`؛ وهو متوقع بسبب عزل `Worker` داخل `yemenscan_prod_default`، لكن مساعد اكتشاف OpenAPI في [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py) كان يستدعي `requests.get` مباشرة من `Worker` ويبتلع الاستثناءات بصمت.
2. **غموض أخطاء DNS في الفحص الخارجي (`NET-02`):** في الفحص `scan_20261210_152811_5dda61`، سجلت الدفعة `grp-001-dns-list--b001` خطأ `could not resolve, max retries exceeded` في 15 قالبًا من أصل 27 رغم خروج الحاوية بالرمز `0` وحالة `completed`. وكانت سجلات `ExternalEgressControllerRuntime` تفتقر إلى التمييز بين سبب إرجاع `RCODE=2 (SERVFAIL)`.
3. **التفاوت بين نجاح الجاهزية وتعثر التنفيذ (`NET-03`):** رغم نجاح فحص جاهزية المتصفح المبدئي (`blocked_pre_execution` ظهر مرة واحدة عند 18:00:07 بمهلة 90s ثم نجح لاحقًا ضمن الجلسة)، سجلت دفعات `headless` (`grp-003`, `grp-004`, `grp-007`) الخطأ `net::ERR_ACCESS_DENIED`، وانتهت دفعتا `grp-006-dast_headless_http-list--b001` و`--b002` بمهلة `1800s` ورمز الخروج `124` (`timed_out`)، ثم حُرمت 17 دفعة (`grp-011-http-list--b003` حتى `grp-020-ssl-list--b001`) بسبب `total_execution_timeout_exceeded` لتسجل النتيجة النهائية `partial_success` (تنفيذ موثق لـ 620 قالبًا من أصل 8576 قالبًا). كما ظهر `Client.Timeout exceeded while awaiting headers` و`context deadline exceeded` في دفعات HTTP.
4. **ضياع أسباب انتهاء حاويات الأدوات (`RUN-01`):** في الفحص نفسه خرجت حاوية `Wapiti` للأصلين `https://skyway-trave.onrender.com` و`http://skyway-trave.onrender.com` بالرمز `137` (`SIGKILL`)، وبسبب تمرير `--rm` لـ `docker run` لم يعد متاحًا التحقق مما إذا كان الإنهاء ناتجًا عن `OOMKilled=true` أم `docker rm -f` أم ضغط موارد، واقتطعت رسالة الخطأ عند 240 حرفًا وهي تحوي شعار الأداة فقط.
5. **غياب حدود الموارد الصريحة وندرة أدلة فشل جاهزية Headless (`RUN-02` و`RUN-03`):** كانت حاويات الأدوات تُطلَق عبر `run_docker_tool` دون تمرير `--memory` أو `--cpus` أو `--pids-limit`، ولم يصدّر فحص جاهزية Headless ملف `/tmp/chrome.log` أو مرحلة الفشل الدقيقة عند تجاوز مهلة `90s`.

---

## 2. نتائج المرحلة الأولى (Phase 1 — Diagnostic Audit)

أكدت المراجعة التشخيصية القرائية (دون تعديل أي شيفرة) الحقائق البنيوية والتشغيلية الآتية:

- **توزيع الشبكات الفعلي:** حاوية `Worker` متصلة بشبكة `yemenscan_prod_default` فقط؛ وخدمة `juice-shop` على `yemenscan_lab_net` (`Internal=true`)؛ ومتحكم الخروج المختبري (`yemenscan-lab-egress-controller`) يربط بين `yemenscan_lab_egress` و`yemenscan_lab_net`؛ بينما الشبكة الخارجية `yemenscan_ext_egress` معرفة كشبكة داخلية (`Internal=true`) وترتبط بها `yemenscan_ext_uplink` للخروج المراقب.
- **طمس سياق OpenAPI المساعد:** تأكد أن `_default_http_get` في [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py) كانت تتصل من داخل `Worker` وأن كتلة `except Exception: continue` كانت تخفي السبب.
- **تجريد سجلات DNS:** تبين أن `handle_dns_packet_sync` في [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) تعيد `SERVFAIL (RCODE=2)` لأي استثناء دون تسجيل سبب مميز أو عداد تفصيلي.
- **حذف الدليل قبل الفحص:** تأكد اعتماد `--rm` في مسار التشغيل (`core/runner.py` و`core/headless_readiness.py` و`core/nuclei_execution_engine.py`)، مما يمنع `docker inspect` بعد خروج الحاوية.
- **التحقق من ضوابط Task 01:** تبين استلام مهمتين متأخرتين لفحصي `182314` و`182653` عند إعادة تشغيل `Worker` وصنفتهما المنظومة كـ `interrupted` بسبب `stale_untracked_redelivery` وفق التصميم، كما سبق فحص `152811` إصلاحات Task 01 في السجل الزمني.

---

## 3. نتائج الاختبارات الخمسة في المرحلة (Phase 1B — Focused Verification)

نُفذت خمسة اختبارات تشخيصية حية ومعزولة بالكامل مع تنظيف كافة الموارد المؤقتة (`ys.diag=1`):

| الاختبار | النتيجة الفعلية المثبتة | الدلالة الهندسية |
|---|---|---|
| **1. الاتصال المحلي** | فشل `Worker` في تحليل اسم الخدمة الاصطناعية (`Name or service not known`)، بينما نجح استدعاء `HTTP 200` من سياق معزول على شبكة `Internal=true` نفسها وفشل الاتصال الخارجي (`Network is unreachable`). وقبلت `verify_lab_network_isolation` شبكة `yemenscan_lab_net` ورفضت `yemenscan_prod_default` (`lab_network_not_internal:direct_egress_possible`). | عزل `Worker` سليم؛ والواجهة الآمنة لمساعد OpenAPI هي نمط `verify_lab_network_isolation` + `run_docker_tool(network_mode=...)` كما في [core/stage2_web_probing.py](file:///d:/yemenscan1/core/stage2_web_probing.py). |
| **2. تشخيص DNS (`loopback`)** | عند اختبار `handle_dns_packet_sync`: النجاح أعاد `RCODE=0` (0s)؛ خارج النطاق أعاد `RCODE=5 (REFUSED)` (0s)؛ بينما `SERVFAIL` من المنبع (0s)، وانتهاء المهلة (3.00s)، وغياب خدمة المنبع (3.00s) أعادت جميعها `RCODE=2` دون سجل تفصيلي أو عداد سبب. | يلزم التفريق الداخلي بالعدادات والسجلات مع إبقاء رموز RFC وموانع النطاق دون تغيير. |
| **3. جاهزية Headless** | نجح `HeadlessReadinessService.check_readiness(force_refresh=True)` عبر `--network none` خلال **23.6 ثانية** (مقابل مهلة 90s) وبمتصفح **Chromium `150.0.7871.181`** وذروة استهلاك **338% CPU و301 MB RAM** و`shm=1g`. لكن عند الفشل لا يُخرج `/tmp/chrome.log` خارج الحاوية ولم تظهر وسوم `yemenscan.managed` في التسمية العشوائية آنذاك. | يتطلب حفظ وتنقيح `chrome.log` وتسجيل مرحلة الفشل ووسوم تنظيف خاصة باختبار الجاهزية. |
| **4. إنهاء الحاويات (`alpine` بحد `24m`)** | دون `--rm`: الطبيعي `ExitCode=0, OOMKilled=false`؛ خطأ `3, false`؛ `docker kill -s KILL` `137, false`؛ `docker stop` `137, false`؛ تجاوز الذاكرة `137, OOMKilled=true`. ومع `--rm` فشل `docker inspect` (`no such object`) رغم تسجيل `docker events`. وأكد قياس `run_docker_tool` التفريق بين `timed_out=True` و`cancelled=True` والخروج `137` دون التمييز بين `SIGKILL` و`OOMKilled`. | إزالة `--rm` وقراءة `docker inspect` قبل `docker rm` يحفظ الحقيقة الموثقة دون تخمين. |
| **5. الموارد المتاحة** | موارد Docker Desktop: **4 معالجات** و**6,138,920,960 بايت** (~`5.72 GiB` RAM). كانت الحاويات الدائمة بلا حدود ذاكرة/معالج (`shm=64m` افتراضيًا)، ولم يمرر `run_docker_tool` أي `--memory` أو `--cpus`. (ذروات المراقبة: `worker` 247 MB / 99% CPU، `web` 153 MB، `juice-shop` 125 MB، `db` 44 MB، `redis` 10 MB). | وجوب تطبيق سياسة حدود قابلة للتهيئة تحجز هامشًا لخدمات المنصة وترفض التشغيل الفائض بآلية Fail-Closed. |

---

## 4. الأسباب المثبتة والأسباب غير المحسومة

### الأسباب الجذرية المثبتة
1. **مسار مساعد OpenAPI في المختبر المحلي:** استدعاء `requests.get` مباشرة من عملية `Worker` المعزولة عن `yemenscan_lab_net` وابتلاع الاستثناءات صامتًا.
2. **غموض سجلات DNS:** خلط `Upstream SERVFAIL` و`Upstream Timeout` و`Upstream Communication Failure` تحت كتلة `except Exception` ورمز `RCODE=2` دون تسجيل أو عداد مصنّف.
3. **فقدان بيانات الإنهاء:** حذف الحاويات فورًا بـ `--rm` قبل قراءة `State.OOMKilled` و`ExitCode` و`StartedAt`/`FinishedAt` عبر `docker inspect`.
4. **غياب حدود التشغيل والتخفي في فحص الجاهزية:** عدم تمرير قيود `--memory`/`--cpus`/`--pids-limit` في `run_docker_tool`، وعدم تصدير `/tmp/chrome.log` أو مرحلة الفشل في `headless_readiness.py`.

### الأسباب التاريخية غير المحسومة (موثقة بأمانة دون افتراض)
- **سبب خروج Wapiti بالرمز 137 يوم 10 ديسمبر:** غير محسوم؛ حاوية ذلك الفحص حُذفت بـ `--rm` ولم تعد سجلات النواة/الحاوية متاحة.
- **سبب `net::ERR_ACCESS_DENIED` في قوالب Headless يوم 10 ديسمبر:** لم يظهر في اختبار الجاهزية المعزول (`--network none`)، وأُرجئت معالجته التفصيلية إلى **Task 04**.
- **سبب وصول فحص الجاهزية إلى مهلة 90s تاريخيًا (يوم 10 ديسمبر):** الاختبار اللاحق استغرق `23.6s`، وقد يرتبط التأخير بضغط موارد وقت الفحص، لكن غياب قياسات الموارد التاريخية يمنع الجزم.
- **السبب التفصيلي لفشل DNS في قوالب Nuclei يوم 10 ديسمبر (مهلة أم SERVFAIL من المنبع):** سجلات المتحكم التاريخية تضمنت سطر بدء التشغيل فقط فلا تميز السبب آنذاك.

---

## 5. التصحيحات الستة المعتمدة (`FIX-01` إلى `FIX-06`)

| الرمز | التصحيح المنفذ |
|---|---|
| **`FIX-01`** | إنشاء [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) لفصل النقل (`AuthorizedHttpFetcher`) عن منطق اكتشاف وتحليل OpenAPI في [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py). في `local_lab` يُستخدم حصريًا مسار `isolated_lab_docker` الموثق بـ `verify_lab_network_isolation` + `run_docker_tool` دون ربط `Worker` بشبكة المختبر، مع التمييز الصريح بين `spec_discovered` و`not_found` و`unreachable` و`parse_failed` و`authorization_blocked` و`isolation_blocked`. |
| **`FIX-02`** | تعزيز [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) بمراقبة نتائج DNS المصنفة (`dns_success`, `policy_refusal`, `upstream_nxdomain`, `upstream_servfail`, `upstream_dns_error`, `upstream_timeout`, `upstream_communication_failure`, `invalid_dns_response`, `unexpected_internal_error`) وعدادات `dns_outcomes` و`dns_upstream_rcodes` والتحقق من تطابق معرف المعاملة وعنوان المنبع (`_validate_dns_response`) ومقبس UDP متصل ومهلة قابلة للتهيئة (`dns_timeout_seconds`) وقفل تزامن `self._dns_lock` شامل لـ `dns_queries_allowed`/`dns_queries_blocked` وسجلات `DNS_EVENT` محدودة المعدل مع إبقاء `RCODE` وسياسة النطاق وFail-Closed دون أي تغيير. |
| **`FIX-03`** | إزالة `--rm` من عمليات التشغيل المدارة وتنفيذ `finalize_container_termination` في [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) و[core/runner.py](file:///d:/yemenscan1/core/runner.py) و[core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) و[core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) لقراءة `docker inspect` قبل إزالة الحاوية بضوابط الملكية الصارمة (`expected_scan_id` و`expected_attempt_id` و`expected_role` و`PROTECTED_CONTAINER_PREFIXES`)، والرفض الآمن (Fail-Closed: `refused_unverified_inspect`) عند فشل `docker inspect` أو قبل إرسال `docker kill` في مسار `kill_first=True`، مع احترام دوال الفحص والحذف الاختبارية (`inspect_fn`/`remove_fn`). |
| **`FIX-04`** | بناء `RuntimeResourceManager` و`ToolResourceProfile` في [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) لفرض `--memory` و`--cpus` و`--pids-limit` و`--shm-size` والتحقق من سعة المضيف والاحتياط المحجوز لخدمات المنصة ومساحة `/tmp` والتزامن، مع دعم قيم الذاكرة العشرية (`1.5g`) ورفض قيم المعالج/PIDs/الذاكرة الصفرية أو السالبة أو الأقل من `min_cpu_limit` بصراحة (Fail-Closed `RESOURCE_EXHAUSTION`)، وتغطية كامل مسار التجهيز والإطلاق في `runner.py` و`DockerHeadlessProbeExecutor` و`HardenedDockerBackend` بكتل `try...finally` لضمان تحرير الحجز (`rmgr.release`)، بالإضافة لفرض `--cpus 2.00` افتراضيًا في حاويات Headless. *(قيد متبقٍ: التنسيق عابر العمليات عند تعدد عمال Celery `--concurrency=2` مؤجل إلى تكامل قاعدة البيانات والمنصة — `PARTIALLY RESOLVED` / `DEFERRED TO DATABASE AND PLATFORM INTEGRATION`).* |
| **`FIX-05`** | تحديث [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) لإضافة مراحل الفحص المنظمة (`PROBE_STAGE`) والاعتمادات المفقودة (`PROBE_MISSING_DEPS`)، وتمرير مجلد تشخيص قابل للكتابة (`/diag/chrome.log`) لالتقاط وتنقيح سجل المتصفح حتى عند تجاوز مهلة `90s` (مع توثيق `browser_log_unavailable_reason` عند فراغه)، والحفاظ على مرحلة الفشل الفعلية بعد تجاوز فحص الاعتمادات (`cdp_handshake` إلخ) بتصنيف `process_timeout`، وتخزين تصنيف أخطاء التهيئة مثل `HeadlessConfigurationError` (`egress_policy_denial`) بدقة داخل ملف JSON، وتقييد `cleanup_headless_probe_containers` باستثناء الحاويات النشطة (`running`/`restarting`/`paused`) عند عدم تحديد `probe_id`، مع بقاء Chromium و`90s` دون تعديل. |
| **`FIX-06`** | بناء `OperationalErrorCategory` (14 فئة) و`OperationalErrorRecord` ودالة `classify_operational_error` في [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) مع فرض `proves_no_vulnerabilities=False` دائمًا وأولوية صارمة للمسببات البنيوية المؤكدة (`ownership_lost`, `cancelled`, `oom_killed`, `resource_exhausted`, `egress_denied`, `dependency_missing`, `timed_out`, `exit_code == 137`/إشارات الإنهاء) على إشارات الشبكة العرضية في `stderr` (مع حفظها في `secondary_indicators`) واشتراط سياق مهلة لـ `exit_code == 124` قبل تصنيفه مهلةً، وربطها في `runner.py` و`headless_readiness.py` و`authorized_http_helper.py` و`nuclei_execution_engine.py` و`stage3_vulnerabilities.py`. |

---

## 6. التصميم قبل التطوير وبعده

- **مسار مساعد OpenAPI (`FIX-01`):**
  - **قبل:** `discover_in_scope_openapi_spec_for_origin` -> `_default_http_get` (`requests.get` مباشرة من `Worker`) -> `except Exception: continue` -> إرجاع `None` بصمت.
  - **بعد:** `discover_in_scope_openapi_spec_for_origin` -> التحقق عبر `is_host_authorized_for_session_assets` -> اختيار مسار `AuthorizedHttpFetcher`: في المختبر المحلي (`local_lab`) يمر عبر `verify_lab_network_isolation` ثم حاوية معزولة قصيرة الأجل (`resource_profile="helper"`) عبر `run_docker_tool` مع منع التحويلات (`NoRedir`) وتقييد المضيفين والمنافذ، مع إرجاع تشخيص مصنف (`spec_discovered` / `not_found` / `unreachable` / `parse_failed` / `authorization_blocked` / `isolation_blocked`) وتسجيله في `wapiti_metadata.json` (`openapi_fetch_diagnostics`).
- **متحكم الخروج وDNS (`FIX-02`):**
  - **قبل:** `handle_dns_packet_sync` تُرجع `RCODE=2` في `except Exception` دون تمييز أو عداد أو سجل، و`build_health_payload` تعرض `dns_queries_allowed` و`dns_queries_blocked` فقط.
  - **بعد:** حفظ 7 عدادات في `dns_outcomes`، وعدّ رموز المنبع في `dns_upstream_rcodes`، وفحص التطابق عبر `_validate_dns_response`، وتسجيل `DNS_EVENT` محدود المعدل، وتصدير `dns_diagnostics` ضمن `build_health_payload()` مع بقاء `RCODE=0/5/2` وسياسة Scope والرفض الصارم كما هي.
- **دورة حياة الحاوية والإنهاء والموارد (`FIX-03`, `FIX-04`, `FIX-05`, `FIX-06`):**
  - **قبل:** `docker run --rm` دون قيود `--memory`/`--cpus`/`--pids-limit`؛ فقدان `State.OOMKilled`؛ عدم وجود تصنيف موحد للأخطاء التشغيلية؛ غياب `chrome.log` عند فشل الجاهزية.
  - **بعد:** فحص القبول الموارد في `RuntimeResourceManager` -> تشغيل الحاوية بحدود صريحة ودون `--rm` مع وسوم الملكية -> التقاط `inspect_container_state` فور الخروج أو الإيقاف -> `remove_container_safely` (يرفض الحاويات الدائمة أو أي محاولة/فحص مختلف) -> تعبئة `container_termination` و`resource_limits` و`operational_error` في `exec_meta` ونتائج DAST ودفعات Nuclei وتقارير الجاهزية.

---

## 7. الملفات المعدلة ومبررات تعديلها

| الملف | النوع | المبرر ونطاق التعديل |
|---|---|---|
| [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py) | جديد + محدّث (`Phase 4`) | توحيد أدوات التنقيح (`redact_diagnostic_text`)، وتصنيف الأخطاء التشغيلية بالأولوية والسياق (`FIX-06` / `F-02`)، وفحص الإنهاء والتنظيف الآمن Fail-Closed المرتبط بالملكية الصارمة (`FIX-03` / `F-03`)، وسياسة إدارة الموارد وحساب التوافر والتحقق العشري والموجب الصارم (`FIX-04` / `F-04`). |
| [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py) | جديد | فصل نقل HTTP المقيّد بسياق التفويض والعزل الشبكي لـ `FIX-01` دون المساس بمنطق تحليل OpenAPI. |
| [core/wapiti_session_extractor.py](file:///d:/yemenscan1/core/wapiti_session_extractor.py) | معدل + منقح (`Phase 4`) | تفويض جلب مستندات OpenAPI إلى `AuthorizedHttpFetcher` وإضافة `scan_id` و`diagnostics_out` و`prefetch` للمختبر المعزول (مع إزالة كتلة الفحص المكررة في `Phase 4`) دون تغيير `WELL_KNOWN_OPENAPI_PATHS` أو محللات Swagger/OpenAPI أو استخراج SQLite. |
| [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py) | معدل (محدود بـ `run_wapiti_dast`) | تمرير `scan_id` و`diagnostics_out` وتضمين `openapi_fetch_diagnostics` منقّحة (`redact_diagnostic_text`) في `wapiti_metadata.json` وتضمين `container_termination` و`resource_limits` و`operational_error` في `failed_targets` دون تعديل وحدات ثغرات Wapiti. |
| [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py) | معدل + محدّث (`Phase 4`) | إضافة قابلية رصد DNS المصنفة (`upstream_nxdomain` و`upstream_dns_error` إلخ)، وفحص `_validate_dns_response`، وقفل `self._dns_lock` لجميع العدادات، و`DNS_EVENT` محدود المعدل، وتقارير `get_dns_diagnostics()` وملخص الإغلاق ضمن `_serve_forever` دون أي تعديل على سياسة النطاق أو `RCODE`. |
| [core/runner.py](file:///d:/yemenscan1/core/runner.py) | معدل + محدّث (`Phase 4`) | ربط `RuntimeResourceManager` لتمرير `--memory`/`--cpus`/`--pids-limit`/`--shm-size` مع شمول كامل كتلة التجهيز ضمن `try...finally` لضمان `rmgr.release` (`F-04`)، وإزالة `--rm` لصالح `finalize_container_termination`، وتضمين قياسات الإنهاء والموارد والخطأ التشغيلي في `exec_meta`، وحفظ مراجع `_REAL_SUBPROCESS_POPEN` و`_REAL_SUBPROCESS_RUN`. |
| [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py) | معدل + محدّث (`Phase 4`) | دمج `GLOBAL_RESOURCE_MANAGER` والحد الافتراضي `--cpus 2.00` (`F-01`)، وربط مجلد `/diag/chrome.log` لالتقاط السجل عند مهلة 90s والحفاظ على مرحلة الفشل الفعلية بعد الاعتمادات وحفظ تصنيف `HeadlessConfigurationError` (`F-05`)، وتقييد `cleanup_headless_probe_containers` بالحاويات غير النشطة، دون إضعاف العزل أو تغيير Chromium/90s. |
| [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py) | معدل + محدّث (`Phase 4`) | دمج `GLOBAL_RESOURCE_MANAGER` في `HardenedDockerBackend.execute_batch` وتمرير `cpu_limit` في `RuntimeEnvironmentManager.build_container_request` (`F-01`)، وإثراء `ContainerRunRequest`/`ContainerRunResult`/`BatchExecutionEvidence`/`ResultEvidenceCollector` دون تغيير `BatchExecutionStatus` أو ميزانيات الدفعات أو اختيار القوالب. |
| [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py) | جديد + محدّث (`Phase 4`) | حزمة اختبارات القبول المركزة: 15 اختبارًا أصليًا (`NET-F01`..`NET-F05`، `RUN-F01`..`RUN-F09`، `SEC-F01`) + 6 اختبارات تصحيح وتكامل متسلسل (`test_p4_01`..`test_p4_06`) + استقرار حتمي لـ `test_net_f04` (**21/21**). |

---

## 8. سياسة إدارة الموارد

تُدار موارد حاويات الأدوات عبر `RuntimeResourceManager` (`GLOBAL_RESOURCE_MANAGER`) في [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py#L778-L1154) قبل إنشاء أي حاوية:

### ملفات الموارد الافتراضية (`DEFAULT_TOOL_RESOURCE_PROFILES`)

| الأداة / الملف | `memory_limit` | `min_memory_limit` | `cpu_limit` | `min_cpu_limit` | `pids_limit` | `shm_size` | `min_tmp_free_mb` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `subfinder` | `512m` | `128m` | `1.0` | `0.25` | `128` | `64m` | `128` |
| `naabu` | `512m` | `128m` | `1.0` | `0.25` | `128` | `64m` | `128` |
| `httpx` | `768m` | `256m` | `1.5` | `0.25` | `192` | `64m` | `256` |
| `kiterunner` | `1024m` | `256m` | `1.5` | `0.25` | `192` | `64m` | `256` |
| `wapiti` | `1536m` | `512m` | `2.0` | `0.50` | `256` | `128m` | `512` |
| `nuclei` | `1536m` | `512m` | `2.0` | `0.50` | `256` | `64m` | `512` |
| `nuclei_headless` | `1536m` | `1024m` | `2.0` | `0.50` | `256` | `1g` | `512` |
| `helper` | `256m` | `64m` | `0.5` | `0.25` | `64` | `64m` | `64` |
| `default` | `768m` | `128m` | `1.0` | `0.25` | `128` | `64m` | `128` |

### ضوابط التكييف والتهيئة عبر البيئة وحدود `Phase 4`
- **الحماية المحجوزة للمنصة:** يحجز النظام افتراضيًا `YEMENSCAN_HOST_RESERVED_MEMORY_MB=1536` و`YEMENSCAN_HOST_RESERVED_CPUS=1.0` (لتأمين `Web` و`Worker` و`PostgreSQL` و`Redis`) مع سقف أقصى للتحجيم على المضيفات الصغيرة لا يتجاوز `60%` من الذاكرة الكلية و`50%` من المعالجات (بحد أدنى `0.25`).
- **متغيرات التخصيص والتحقق الصارم:** `YEMENSCAN_TOOL_<NAME>_MEMORY` و`_MIN_MEMORY` و`_CPUS` و`_PIDS` و`_SHM` و`_MIN_TMP_MB`، بالإضافة إلى `YEMENSCAN_MIN_TMP_FREE_MB`، و`YEMENSCAN_HOST_CAPACITY_MEMORY_MB`، و`YEMENSCAN_HOST_CAPACITY_CPUS`. تقبل الصيغ العشرية للذاكرة (مثل `1.5g`) وتُرفض أي قيمة `<= 0` أو أقل من `min_cpu_limit` بصراحة (`ValueError` -> `RESOURCE_EXHAUSTION`) دون إسكات أو تخفيض صامت.
- **شمولية الضبط في مسار الفحص المتسلسل (`F-01` و`F-04`):** تُفرض حصص الموارد والقبول في كل من `runner.py` (تغطي كامل التجهيز بـ `try...finally` لضمان تحرير الحجز)، و`DockerHeadlessProbeExecutor` (مع `--cpus 2.00` افتراضيًا عبر `HeadlessEnvironmentConfig.cpu_limit`)، و`HardenedDockerBackend.execute_batch` (مع ملف `nuclei_headless` أو `nuclei`).
- **القيود المؤجلة على مستوى المنصة:** التنسيق العابر للعمليات (`Cross-Process`) بين عمال Celery (`--concurrency=2`) أو المستخدمين المتعددين يعتمد حاليًا على ذاكرة العملية فقط ويُعد مؤجلًا صراحة إلى مرحلة تكامل قاعدة البيانات والمنصة (**Deferred to Database and Platform Integration**).
- **القبول المتزامن والرفض الآمن (Fail-Closed):** يتابع المدير الحجوزات النشطة داخل العملية في `_active_allocations`؛ فإن قلت السعة المتاحة بعد الاحتياط والحجوزات الجارية عن المطلوب، يقوم بتقليص الحصة حتى الحد الأدنى المسموح (`min_memory_limit` / `min_cpu_limit`) ما لم يُمرر تجاوز ذاكرة صريح (`explicit_mem_override`)، وإذا هبطت عن الحد الأدنى أو نقصت مساحة `/tmp` يُرفض الإطلاق ويُرجَع الخطأ المصنّف `OperationalErrorCategory.RESOURCE_EXHAUSTION` دون إعدام حاويات المنصة، مع إجبار تحرير الحجز في `finally`.

---

## 9. آلية تشخيص أخطاء DNS

في [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py):
1. يستمر فحص النطاق والصلاحيات الصارم أولًا: أي اسم غير مصرح به أو داخلي محظور يرجع فورًا `RCODE=5 (REFUSED)` ويسجل النتيجة **`policy_refusal`**.
2. تستخدم دالة `handle_dns_packet_sync` مقبس UDP متصلًا (`connect`) ومهلة `dns_timeout_seconds` (افتراضيًا `3.0s`) للتحكم الدقيق في الردود واستقبال أخطاء ICMP/Communication (`upstream_communication_failure`).
3. تتحقق `_validate_dns_response` من سلامة الترويسة وتطابق معرف المعاملة (`txid`) وكون الرسالة استجابة (`QR=1`)، وإلا تُسجل **`invalid_dns_response`** وتُرجع `RCODE=2`.
4. تميز العدادات وسجلات `DNS_EVENT` (محدودة المعدل مع تنقيح البيانات، وتحت حماية `self._dns_lock` لجميع العدادات بما فيها `dns_queries_allowed` و`dns_queries_blocked`) تسع نتائج دقيقة:
   - `dns_success` (`RCODE=0`)
   - `policy_refusal` (`RCODE=5`)
   - `upstream_nxdomain` (`RCODE=3` من خادم المنبع، مميزةً عن نجاح الاستعلام)
   - `upstream_servfail` (`RCODE=2` عائد من خادم المنبع)
   - `upstream_dns_error` (بقية رموز أخطاء المنبع غير `0`/`2`/`3`، مع الحفاظ على wire `RCODE` الفعلي)
   - `upstream_timeout` (`RCODE=2` عند `socket.timeout` / `TimeoutError`)
   - `upstream_communication_failure` (`RCODE=2` عند `ConnectionRefusedError` / `OSError`)
   - `invalid_dns_response` (`RCODE=2` عند فساد الحزمة أو عدم تطابق `txid`)
   - `unexpected_internal_error` (`RCODE=2` عند استثناء غير متوقع، Fail-Closed)
5. تُصدّر هذه المؤشرات في `get_dns_diagnostics()` وضمن `build_health_payload()["dns_diagnostics"]` (بما فيها `dns_upstream_rcodes`) وعند إغلاق الخادم في `_serve_forever`.

---

## 10. آلية حفظ أسباب انتهاء العمليات

في [core/runtime_diagnostics.py](file:///d:/yemenscan1/core/runtime_diagnostics.py#L350-L650):
1. أُزيل خيار `--rm` من مسار الإطلاق المدار (`runner.py` و`headless_readiness.py` و`nuclei_execution_engine.py`) واستُعيض عنه بتسمية حتمية للحاوية ووسوم إلزامية (`yemenscan.managed="true"` و`yemenscan.ephemeral="true"` و`yemenscan.scan_id` و`yemenscan.attempt_id` و`yemenscan.role`).
2. فور انتهاء العملية (أو بعد إيقافها عند المهلة/الإلغاء/فقدان الملكية)، تستدعي `finalize_container_termination` الدالة `inspect_container_state` **قبل** حذف الحاوية لاستخلاص: `container_id` و`ExitCode` و`State.OOMKilled` و`StartedAt` و`FinishedAt` والوسوم.
3. تطبق `derive_termination_reason` القاعدة الصارمة:
   - `ownership_lost` -> `"ownership_lost"`
   - `cancelled` -> `"user_cancellation"`
   - `oom_killed is True` -> `"oom_killed"`
   - `timed_out` -> `"process_timeout"`
   - `exit_code == 0` -> `"completed_normally"`
   - `exit_code == 137` مع `oom_killed is False` -> `"sigkill_non_oom"`
   - `exit_code == 137` مع غياب دليل `OOMKilled` -> `"sigkill_cause_unknown"` (**لا يُصنّف 137 تلقائيًا كـ OOM أبدًا**)
4. في كتلة `finally`، تستدعي الدالة `remove_container_safely` التي تمنع حذف أي حاوية تبدأ بـ `PROTECTED_CONTAINER_PREFIXES` (`yemenscan_prod-`, `juice-shop`, `yemenscan-lab-egress-controller`) أو لا تحمل وسوم الإدارة، أو يختلف فيها `scan_id` أو `attempt_id` أو `role` عن السياق المحدد، وتسجل نتيجة التنظيف (`removed` / `already_gone` / `cleanup_failed` / `skipped_*_mismatch` / `refused_*`).

---

## 11. آلية الاتصال المعزول للوظائف المساعدة

في [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py):
- يستقبل `AuthorizedHttpFetcher` الأصل المستهدف وسياق التنفيذ (`exec_ctx`) ونطاق التفويض، ويتحقق أولًا عبر `is_host_authorized_for_session_assets` مع حظر مضيفي Metadata (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`) ومنع الطلبات عابرة للأصل (`cross_origin_helper_request_blocked`) ومنع التحويلات (`NoRedir` / `allow_redirects=False`).
- عند `authorization_mode == "local_lab"` أو شبكة معزولة مخصصة، يعتمد المسار الحصري `isolated_lab_docker`: يتحقق أولًا من عزل الشبكة عبر `verify_lab_network_isolation(net_mode)` (`Internal=True` ودون أي حاوية بنية تحتية)، ثم يُطلق حاوية مساعدة قصيرة الأمد (`resource_profile="helper"`) عبر `run_docker_tool` محصورةً بمضيفي ومنافذ الجلسة المصرح بها وبطلبات `GET` للقراءة فقط، مع دعم `prefetch()` لتنفيذ دفعة المسارات داخل حاوية واحدة بكفاءة.
- **قيد موثق في البيئة الخارجية:** لا يتم إنشاء مسار بديل يتجاوز الوكيل الخارجي أو ضوابط `Scope Guard`؛ وإذا فشل التحقق الشبكي أو استُدعي المساعد تحت `network_mode="none"` يرفض التنفيذ فورًا (`EGRESS_POLICY_DENIAL`) وتبقى `Worker` معزولة كليًا عن شبكة المختبر.

---

## 12. نتائج اختبارات القبول والانحدار (`Phase 4 Verification`)

نُفذت الاختبارات بعد آخر تعديلات `Phase 4` داخل المختبر المعزول مع قاعدة بيانات الاختبار (`yemenscan_test_db`) ودون أهداف خارجية:

### أ. اختبارات القبول والتحقق المركزة (`tests/test_task02_network_runtime_stability.py`) — **21/21 PASSED** (`106.48s`)
- **الاختبارات الأصلية (15/15 PASSED):** `NET-F01`..`NET-F05` (بما فيها `test_net_f04` بعد تثبيته حتميًا وإعادته مرتين إضافيتين بنجاح في `1.10s` و`0.96s`)، و`RUN-F01`..`RUN-F09`، و`SEC-F01`.
- **اختبارات التصحيح والتحقق لـ `Phase 4` (6/6 PASSED):**
  - `test_p4_01_headless_and_nuclei_resource_admission_and_default_cpus`: **PASSED** — فرض `GLOBAL_RESOURCE_MANAGER` في Headless وNuclei وتطبيق `--cpus 2.00` افتراضيًا.
  - `test_p4_02_operational_error_classification_precedence_and_context`: **PASSED** — أسبقية `oom_killed`/`cancelled`/`timed_out`/`137` على إشارات الشبكة في `stderr` واشتراط السياق لـ `124`.
  - `test_p4_03_container_ownership_fail_closed_on_inspect_failure_and_kill_first`: **PASSED** — الرفض الآمن عند فشل `inspect`، واشتراط تطابق `scan_id`/`attempt_id`/`role`، وفحص الملكية قبل `docker kill` في `kill_first=True`.
  - `test_p4_04_resource_validation_decimals_reject_zero_negative_and_no_leak`: **PASSED** — دعم الذاكرة العشرية (`1.5g`)، ورفض `<=0`، وتحرير الحجز حتى عند فشل تجهيز `runner.py`.
  - `test_p4_05_headless_timeout_chrome_log_config_category_and_exited_cleanup`: **PASSED** — التقاط وتنقيح `/diag/chrome.log` عند مهلة 90s، والحفاظ على مرحلة الفشل الفعلية بعد الاعتمادات (`cdp_handshake`)، وتصنيف `HeadlessConfigurationError`، وعدم مساس التنظيف بالحاويات النشطة.
  - `test_p4_06_sequential_pipeline_order_cumulative_handoff_and_resource_release`: **PASSED** — التحقق من التسلسل الكامل `Subfinder -> Naabu -> httpx -> Kiterunner -> Wapiti -> Nuclei` مع التغذية التراكمية ونظافة الموارد.

### ب. اختبارات الانحدار والتكامل المتسلسل
- **تكامل Wapiti–Nuclei وجاهزية Headless ومحرك Nuclei:**
  - `tests/test_headless_readiness.py`: **8/8 PASSED**.
  - `tests/test_nuclei_execution_engine.py` + `tests/test_wapiti_nuclei_integration_enhancement.py`: **27/27 PASSED** (`309.95s` شاملة الاختبار المختبري الحي الكامل `test_07` و`test_14`).
  - `tests/test_scan_execution_reliability_integration.py` (`PostgreSQL`): **14/14 PASSED** (`57.22s`).
  - `tests/test_scan_execution_reliability.py`: **25/26 PASSED** ضمن الدفعة المدمجة A (واجتاز `test_rel_23_sequential_pipeline_no_regression` عند تشغيله منفردًا `1/1 PASSED` في `5.87s`).
  - `tests/test_nuclei_phase733_completion.py` (**10/11 PASSED**، الفشل الوحيد هو `PRE-02` المسبق `test_11_oast_metadata_and_celery_comprehensive_timeouts`) + `tests/test_stage3_waf_bypass.py` (**4/4 PASSED**) + `tests/test_kiterunner_auto_strategy.py` (**16/16 PASSED** — تصحيح العدد الموثق سابقًا خطأً كـ `17/17`).
  - `tests/test_unified_target_validation.py` (باستثناء اختباري الفحص المستقل المسبقين `PRE-01`): **66/66 PASSED**.
  - `tests/test_kiterunner_quality_and_integration.py` (باستثناء الاختبارين المسبقين `test_11` `PRE-03` و`test_47` `PRE-04`): **48/48 PASSED**.
- *(التفاصيل الكاملة لاختبارات المراحل الـ10 المتسلسلة وفشل الحزم المسبقة خارج النطاق موثقة في [TASK_02_PHASE_4_CORRECTIVE_IMPLEMENTATION.md](file:///d:/yemenscan1/docs/TASK_02_PHASE_4_CORRECTIVE_IMPLEMENTATION.md)).*

---

## 13. القيود المتبقية والأعمال المؤجلة

1. **مؤجل إلى تكامل قاعدة البيانات والمنصة (`Deferred to Database and Platform Integration`):** تنسيق حجوزات الموارد بين عمليات Celery المستقلة (`--concurrency=2` — الشق المؤسسي من `F-01`)، وإدارة تعدد المستخدمين، وملكية بيانات ونتائج المستخدمين.
2. **خارج النطاق — الفحص المستقل (`Independent Scanning — Other Team Member`):** عطل `PRE-01` في [core/nuclei_standalone.py:850](file:///d:/yemenscan1/core/nuclei_standalone.py#L850) (`egress_proxy_url` `NameError`) وما يخص التشغيل المستقل للأدوات خارج المحرك المتسلسل.
3. **مؤجل إلى `Task 03` (`Wapiti Development`):** تطوير آليات تجهيز مدخلات Wapiti، واكتشاف OpenAPI وتقييده خارجيًا (`F-06`)، والزحف وتغطية المدخلات، وتنظيم مخرجات Wapiti لمرحلة Nuclei.
4. **مؤجل إلى `Task 04` (`Nuclei Development`):** معالجة `net::ERR_ACCESS_DENIED` وتنفيذ Headless عبر الوكيل، وتطوير التكامل مع مخرجات Wapiti، واستراتيجية القوالب والميزانيات وحالات التنفيذ الجزئي داخل المحرك المتسلسل.

---

## 14. الإسهامات الهندسية الفعلية للفريق

1. تصميم وتطبيق معمارية نقل HTTP معزول للوظائف المساعدة (`AuthorizedHttpFetcher`) تحقق التكامل الكامل مع المختبر المحلي دون المساس بعزل `Worker`.
2. بناء منظومة موحدة ومشتركة لتشخيص الأعطال التشغيلية وحماية أدلة إنهاء الحاويات (`core/runtime_diagnostics.py`) عبر كافة محركات التشغيل (`runner.py`, `headless_readiness.py`, `nuclei_execution_engine.py`, `authorized_http_helper.py`, `stage3_vulnerabilities.py`).
3. فرض حوكمة موارد ديناميكية قابلة للتهيئة عبر البيئة مع حجز هامش خدمات المنصة والرفض الآمن قبل الإطلاق، بما يحول دون استنزاف الذاكرة أو القرص أثناء التشغيل المتوازي.
4. توفير قابلية رصد دقيقة لأحداث DNS داخل متحكم الخروج الخارجي ولحالات فشل جاهزية المتصفح مع تنقيح الأسرار تلقائيًا، ما يؤسس لقاعدة تشخيصية موثوقة في المرحلتين اللاحقتين (Task 03 وTask 04).

---

## 15. التصحيح العام لتكامل دورة حياة التنفيذ في المحرك المتسلسل (`General Sequential Runtime Lifecycle Integration Correction`)

> **الحالة الحالية لاعتماد المهمة:** **`PENDING MANUAL VERIFICATION`** (اجتاز التحقق الآلي الكامل، وبانتظار الفحص اليدوي النهائي من المستخدم داخل المختبر المعزول وهدف خارجي مصرح به).

بناءً على أدلة الحادثة المرجعية `scan_20261213_181352_f2a953_juice-shop`، تم توحيد تكامل `LeaseHeartbeatManager` وسياق المحاولة التنفيذية عبر كامل مسار التنفيذ المتسلسل لجميع الأهداف المحلية والخارجية المصرح بها دون أي تخصيص لهدف محدد:

1. **فصل مؤشرات التنفيذ داخل `LeaseHeartbeatManager` ([core/scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py)):**
   - التمييز الحقيقي بين التقدم الفعلي (`record_progress`: تغيّر إحصاءات `-sj` الحقيقية أو نمو ملفات الإخراج أو إتمام وحدات العمل)، وحياة العملية الصامتة (`record_liveness(state="running_silent")` ضمن `silent_process_grace_seconds`)، والانتظار المقيد للموارد (`mark_waiting_resource` دون تصفير مؤقت التقدم `_last_progress_mono`)، وضجيج الأخطاء المتكررة (`record_error_noise` الخاضع لـ `no_progress_timeout_seconds`)، والتوقف البنيوي (`ScanStalledError`)، والإلغاء (`ScanCancelledException`)، وفقدان الملكية (`OwnershipLostError`).
   - الحفاظ على تجديد Lease خلال نافذة إنهاء متدرجة ومحدودة (`graceful_shutdown_seconds`) عند الإيقاف المحلي (`stalled` / `cancelled`) لتمكين التنظيف ونشر المخرجات الجزئية المحمي، مع الإخفاق الفوري المغلق (`Fail-Closed`) فور فقدان Redis lease وحفظ `primary_cause` و`primary_reason` و`secondary_ownership_loss_reason`.
2. **منع إطلاق الدفعات/المحاولات بعد الإيقاف ونشر السياق عبر الخيوط والعمليات ([core/runner.py](file:///d:/yemenscan1/core/runner.py)، [core/sequential_execution_planner.py](file:///d:/yemenscan1/core/sequential_execution_planner.py)، [core/nuclei_execution_engine.py](file:///d:/yemenscan1/core/nuclei_execution_engine.py)، [core/headless_readiness.py](file:///d:/yemenscan1/core/headless_readiness.py)، [core/external_egress_controller.py](file:///d:/yemenscan1/core/external_egress_controller.py)، [core/authorized_http_helper.py](file:///d:/yemenscan1/core/authorized_http_helper.py)، [core/stage2_web_probing.py](file:///d:/yemenscan1/core/stage2_web_probing.py)، [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py)):**
   - إضافة `execution_context_scope` و`submit_with_execution_context` و`check_active_lifecycle` و`is_lifecycle_abort_exception` لضمان عدم ابتلاع استثناءات دورة الحياة ولنشر سياق المحاولة للخيوط الفرعية.
   - تتبع عمليات `subprocess.Popen` الفرعية على مستوى `(scan_id, attempt_id)` عبر `_ACTIVE_ATTEMPT_PROCS` وإنهاؤها داخل `cleanup_scan_containers(..., attempt_id=...)` مع تنظيف حاويات الدفعات ومتحكم الخروج وفحص جاهزية Headless المقاطع (`DockerHeadlessProbeExecutor`).
   - منع إعادة المحاولات أو إطلاق دفعات جديدة بعد التعثر أو الإلغاء أو فقدان الملكية، وضبط `HardenedDockerBackend` لعدم اعتبار إحصاءات `-sj` الثابتة أو سطور الأخطاء المتكررة تقدمًا فعليًا.
3. **التسوية المحمية للجلسات العالقة وحفظ المخرجات الجزئية ([core/scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py)، [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py)، [core/tasks.py](file:///d:/yemenscan1/core/tasks.py)، [main.py](file:///d:/yemenscan1/main.py)):**
   - إضافة `reconcile_stranded_scan_status()` التي تعمل تحت قفل `_interprocess_manifest_lock` وترفض التسوية عند وجود Lease نشط أو `pending_continuation` أو `fencing_token` أحدث، وتحول الحالات العالقة في `running`/`queued`/`pending` بصورة صادقة إلى `timed_out` أو `stopped` أو `interrupted` مع حفظ السبب الأصلي وفقدان الملكية الثانوي ودون الادعاء بـ `completed` أو ترقية نتائج غير موثقة.
   - استدعاء `reconcile_stranded_scan_status()` بعد الخروج من `with hb_mgr:` في [core/tasks.py](file:///d:/yemenscan1/core/tasks.py) وكمسار قراءة آمن في `get_scan_status` داخل [main.py](file:///d:/yemenscan1/main.py)، وحفظ نتائج Wapiti وNuclei الجزئية عند `ScanStalledError` للمحاولة المالكة فقط عبر `AttemptResultPublisher`.
4. **نتائج الاختبارات الآلية الموثقة بعد آخر تعديل برمجي (مقابل `yemenscan_test_db`):**
   - [tests/test_terminal_state_and_cancel_publication.py](file:///d:/yemenscan1/tests/test_terminal_state_and_cancel_publication.py): **`16/16 PASSED`** (`51.16s` — تغطية السيناريوهات الـ 15 لـ `F01`–`F07`).
   - [tests/test_zero_target_guard.py](file:///d:/yemenscan1/tests/test_zero_target_guard.py): **`2/2 PASSED`** (`6.56s`).
   - [tests/test_sequential_runtime_lifecycle_integration.py](file:///d:/yemenscan1/tests/test_sequential_runtime_lifecycle_integration.py) + [tests/test_scan_execution_reliability.py](file:///d:/yemenscan1/tests/test_scan_execution_reliability.py): **`41/41 PASSED`** (`108.30s`).
   - [tests/test_scan_execution_reliability_integration.py](file:///d:/yemenscan1/tests/test_scan_execution_reliability_integration.py): **`14/14 PASSED`** (`78.14s`).
   - [tests/test_task02_network_runtime_stability.py](file:///d:/yemenscan1/tests/test_task02_network_runtime_stability.py): **`21/21 PASSED`** (`106.09s`).
   - [tests/test_headless_readiness.py](file:///d:/yemenscan1/tests/test_headless_readiness.py) + [tests/test_sequential_execution_planner.py](file:///d:/yemenscan1/tests/test_sequential_execution_planner.py): **`19/19 PASSED`** (`358.62s`).
   - [tests/test_nuclei_execution_engine.py](file:///d:/yemenscan1/tests/test_nuclei_execution_engine.py) + [tests/test_wapiti_nuclei_integration_enhancement.py](file:///d:/yemenscan1/tests/test_wapiti_nuclei_integration_enhancement.py): **`27/27 PASSED`** (`330.35s`).
   - [tests/test_nuclei_wapiti_integration.py](file:///d:/yemenscan1/tests/test_nuclei_wapiti_integration.py) + [tests/test_kiterunner_auto_strategy.py](file:///d:/yemenscan1/tests/test_kiterunner_auto_strategy.py): **`62/62 PASSED`** (`121.17s`).

---

## 16. التصحيح النهائي للحالة النهائية ونشر النتائج عند الإلغاء (`F01`–`F07`)

> **الحالة:** **`PENDING MANUAL VERIFICATION`** (بانتظار مراجعة المستخدم والتحقق اليدوي قبل اعتماد Task 02).

بناءً على أدلة الاختبارين اليدويين (`scan_20261213_213623_11d0e6_juice-shop` و`scan_20261214_123338_6f2a1d_juice-shop`)، طُبقت التصحيحات المحدودة التالية في المحرك المتسلسل فقط:
1. **`F01` — النشر الآمن عند الإلغاء:** تعديل معالج `except ScanCancelledException` في [core/pipeline.py](file:///d:/yemenscan1/core/pipeline.py) ليستدعي `_publish_terminal_outcome("stopped", ...)` عبر `AttemptResultPublisher.publish_atomic()` عند امتلاك الجلسة، وتمرير المخرجات المكتملة والموثقة (`wapiti_findings.json` عبر التحقق من checkpoint/metadata) إلى `unified_vulnerabilities.json` و`scan_metadata.json` وPostgreSQL دون تغيير حالة `"stopped"`، مع تجنب إعادة الإدخال المكرر في [core/tasks.py](file:///d:/yemenscan1/core/tasks.py).
2. **`F02` — حفظ نتائج Nuclei الجزئية الصالحة:** تطبيع وحفظ نتائج `run_res.findings` الجزئية في [core/stage3_vulnerabilities.py](file:///d:/yemenscan1/core/stage3_vulnerabilities.py) عبر `_normalize_nuclei_findings_bounded` قبل رفع `ScanCancelledException` (ومع الحفاظ على `nuclei_redacted_artifacts` و`execution_evidence_complete=False` ودون إنشاء checkpoint نجاح لـ Nuclei)، مع رفض أي مخرجات خام أو غير متحققة.
3. **`F03` — اتساق هوية التنفيذ:** إضافة `clear_active_attempt=True` في [core/session.py](file:///d:/yemenscan1/core/session.py) وحفظ `last_attempt_id` و`published_attempt_id` مع بقاء `active_attempt_id=None` عند أي حالة نهائية، ومواءمته في [core/scan_lifecycle.py](file:///d:/yemenscan1/core/scan_lifecycle.py) و[core/db_service.py](file:///d:/yemenscan1/core/db_service.py) و[main.py](file:///d:/yemenscan1/main.py).
4. **`F04` و`F05` — اتساق الأداة النهائية وحالة الأدوات:** فرض `current_tool="none"` عند كافة الحالات النهائية، وتتبع `current_running_tool` across المراحل الست لتسجيل الأداة النشطة بحالة `"cancelled"` أو `"timed_out"` أو `"failed"` بدل المفاتيح الاصطناعية (`"cancellation"`, `"timeout"`, `"pipeline_error"`) مع وسم الأدوات غير المنفذة بـ `"not_started"`.
5. **`F06` — دلالات التقدم الصادقة:** حصر `progress_percentage=100` في `completed` و`blocked_no_targets` فقط، وحفظ التقدم الفعلي `<100` في `stopped` و`partial` و`timed_out` و`failed` و`interrupted` داخل `status.json` و`AttemptResultPublisher` وPostgreSQL دون تعديل واجهة المستخدم، مع إضافة مؤشري `execution_finished` و`scan_completed_fully`.
6. **`F07` — صراحة أسباب الإنهاء:** استخراج أسباب التعثر والأخطاء عبر `_build_terminal_reason_summary` وملء `terminal_reason` و`error_message` بحيث لا يجتمع `has_error=true` مع `error_message=null`.
