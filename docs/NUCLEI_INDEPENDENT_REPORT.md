# التقرير التقني النهائي — تكامل أداة Nuclei في الفحص المستقل (YemenScan)

- **الفرع البرمجي**: `feature/nuclei-independent-integration`
- **تاريخ الاعتماد والاختبار**: `2026-11-30`
- **البيئة المرجعية الفعلية (`yemenscan_db`)**: `v10.5.1` (`status = staging`، إجمالي القوالب المفهرسة `13,897`، المؤهلة للفحص المستقل `12,113`)

---

## 1. المشكلات المكتشفة في التنفيذ السابق
1. **واجهة المستخدم (`templates/index.html`)**: احتوت على أرقام وإصدارات ثابتة (`10,972` و`v10.5.1`) وقائمتي فلاتر بدائيتين ثابتتين (`standaloneCategorySelect` و`standaloneSeveritySelect`) ومكتبة عرض أولية (`loadNucleiInfo`) متصلة بـ `/api/nuclei/info` بدلاً من كتالوج PostgreSQL.
2. **طبقة الـ API القديمة (`routers/standalone_tools.py`)**: استقبل المسار `/api/tools/nuclei` قيم `category` و`severity` و`tags` فقط دون مصادقة JWT أو صلاحيات RBAC أو عزل ملكية المستخدم، ودون ربط بالخدمة المشتركة `TemplateSelectionService` أو دعم البحث والترقيم الصفحي أو إدارة الاختيارات أو المعاينة أو حظر `staging`.
3. **مشغّل الأداة القديم (`core/nuclei_standalone.py`)**: فرض ثوابت `-pt http` و`-severity medium,high,critical` (مما يسقط القوالب الأخرى مثل `dns`/`ssl`/`network` وقوالب `info`/`low`)، كما اعتمد على مسح المجلدات (`NUCLEI_RUNTIME_TEMPLATES_DIR` / `NUCLEI_TEMPLATES_OFFICIAL_DIR`) دون تجميد إصدار المستودع أو التحقق من بصمات `SHA-256` أو تتبع الحالات السبع لتنفيذ القوالب أو إثراء/حفظ الثغرات في PostgreSQL.

---

## 2. التصميم المعتمد للفحص المستقل
تم بناء مسار متكامل ومعزول للفحص المستقل لأداة **Nuclei** يتكامل مباشرة مع الخدمة المشتركة (`core/template_selection_service.py`) دون إنشاء كتالوج موازٍ ودون المساس ببقية الأدوات المستقلة الست أو الفحص المتسلسل:

1. **الواجهة الأمامية (`templates/index.html`)**: متصفح كتالوج مرقّم من الخادم، 6 فلاتر متقدمة، منتقي وسوم شامل مرقّم، إدارة اختيارات خادمية، معاينة وتقييم جاهزية خماسي، تنبيه وحظر `staging`، ومتابعة حية لـ 7 حالات لدورة حياة القوالب.
2. **طبقة الخدمات والواجهات (`core/standalone_nuclei_service.py` + `routers/standalone_nuclei.py`)**: فرض JWT، وRBAC (`admin`/`analyst` مقابل قراءة فقط لـ `viewer`)، وعزل ملكية صارم (`owner_id`)، وتخزين اختيارات خادمي، وحماية الإدخال (`extra="forbid"` + `sanitize_template_id` + `validate_standalone_target`)، ومنع التشغيل الفعلي على `staging` (`409 Conflict`).
3. **طبقة التنفيذ الخلفية (`core/tasks.py` + `core/execution_engine.py` + `core/nuclei_standalone.py`)**: جدولة غير متزامنة عبر Celery، وإعادة التحقق في العامل قبل التنفيذ، وتجميد الحزمة والتحقق من بصمات `SHA-256`، والتشغيل المعزول عبر حاوية `projectdiscovery/nuclei:v3.11.1`، وحفظ `nuclei_raw.jsonl` و`results.json` و`VulnerabilityCatalog`/`VulnerabilityFindings`.

---

## 3. التعديلات المنفذة في الواجهة (`templates/index.html`)
- إزالة الرقم الثابت `10,972` والإصدار الثابت `v10.5.1` واستبدالهما بتحديث ديناميكي من `/api/tools/nuclei/versions` و`/api/tools/nuclei/filters`.
- إزالة قوائم `standaloneCategorySelect` و`standaloneSeveritySelect` ومكتبة `loadNucleiInfo()` القديمة، وإضافة منطقة عمل `#nucleiCatalogWorkspace` (تظهر عند اختيار أداة `Nuclei` وتختفي بسلاسة عند التبديل لبقية الأدوات الست).
- دعم العمل المباشر بمجرد إدخال الهدف (`URL`, `Domain`, أو `Public IP`) دون اشتراط تشغيل Subfinder/Naabu/HTTPX/Kiterunner مسبقاً.
- توفير لوحة الإحصائيات الحية (`المؤهل`, `المطابق`, `المختار`, `الوسوم`), وجدول مرقّم لا يحمّل آلاف السجلات دفعة واحدة، ونوافذ منبثقة لتفاصيل القالب واستعراض المختارين والبحث في كافة الوسوم، وقسم المعاينة وتقييم الجاهزية الخماسي، وشريط تتبع الحالات السبع الحية وزر إيقاف الفحص، وتعقيم كافة مخرجات الواجهة بـ `escapeHtml()`.

---

## 4. معايير الفلترة والاختيارات
- **الفلاتر الستة المعتمدة**:
  1. `Template ID` (متعدد القيم)
  2. `Template Name` (بحث بالاسم/الكلمات المفتاحية)
  3. `CVE ID` (متعدد القيم)
  4. `Tags` (متعدد القيم عبر مستعرض مرقّم يبحث في كافة وسوم الكتالوج عبر `/api/tools/nuclei/tags` وليس أول 50 وسماً فقط)
  5. `Severity` (اختيار متعدد يشمل `critical, high, medium, low, info, unknown`)
  6. `Protocol` (اختيار متعدد ديناميكي من الكتالوج)
  - بالإضافة لخيارات استبعاد الاعتماديات (`Headless`, `Interactsh/OAST`, `Auth`, `Required Variables`) والترتيب (`severity`, `template_id`, `relative_path`).
- **منطق الاستعلام**: `OR` بين القيم داخل الفلتر الواحد و`AND` بين الفلاتر المختلفة، وتُنفذ بالكامل من جهة الخادم.
- **إدارة الاختيارات من الخادم (`POST /api/tools/nuclei/selections/manage`)**:
  - حفظ الاختيارات في Redis مع نسخة احتياطية على القرص مربوطة بـ `owner_id` و`repository_version_id`.
  - دعم الاختيار المفرد، تحديد الصفحة، **تحديد كافة المطابقين في الكتالوج (`select_all_matching`)**، إزالة التكرار، الحفاظ على الاختيار أثناء التنقل وتغيير الفلاتر، وتصفير الاختيار ومنع خلط الإصدارات (`409 Conflict`) ورفض القوالب غير المؤهلة (`400 Bad Request`).

---

## 5. واجهات API المنشأة والمعدلة
تم إنشاء موجّه [`routers/standalone_nuclei.py`](../routers/standalone_nuclei.py) وتضمينه في [`main.py`](../main.py) قبل الموجّه القديم دون المساس بمسار `/api/tools/nuclei`:

| العمليات / المسار تحت `/api/tools/nuclei` | الطريقة | الوظيفة والصلاحيات |
|---|---|---|
| `/versions` | `GET` | جلب إصدارات المستودع وحالتها (`active`/`staging`) — يتطلب مصادقة |
| `/filters` | `GET` | جلب الفلاتر المتاحة والعدد المؤهل ديناميكياً |
| `/tags` | `GET` | البحث والترقيم الصفحي عبر جميع الوسوم في الكتالوج |
| `/templates/query` و `/templates` | `POST` / `GET` | البحث والفلترة (`OR`/`AND`) والترقيم الصفحي |
| `/templates/{template_id}` | `GET` | تفاصيل قالب واحد مع تعقيم المعرف |
| `/stats` | `POST` | إحصائيات التوزيع ومتطلبات التشغيل للمطابقين |
| `/templates/matching-ids` | `POST` | جلب جميع المعرفات المطابقة عبر الكتالوج بالكامل |
| `/selections/manage` | `POST` | إدارة الاختيارات على الخادم (`analyst`/`admin` فقط) |
| `/selections/{selection_id}` | `GET` | استعراض اختيار محفوظ لمالكه أو `admin` (`403` لغيره) |
| `/validate` | `POST` | التحقق من صلاحية قائمة قوالب |
| `/preview` | `POST` | معاينة مرقّمة شاملة قبل الفحص |
| `/evaluate` | `POST` | التقييم الخماسي للتوافق وجاهزية البيئة |
| `/scans` | `POST` / `GET` | بدء الفحص (`analyst`/`admin` + حظر `staging` `409`) / سرد فحوصات المستخدم |
| `/scans/{scan_id}/status` | `GET` | متابعة الحالة وتتبع الحالات السبع للمالك أو `admin` |
| `/scans/{scan_id}/results` | `GET` | استرجاع النتائج المثرية للمالك أو `admin` |
| `/scans/{scan_id}/stop` | `POST` | إيقاف الفحص للمالك (`analyst`/`admin`) |

---

## 6. آلية التكامل مع الخدمة المشتركة
تعتمد جميع عمليات الفحص المستقل على [`core/template_selection_service.py`](../core/template_selection_service.py) عبر دوالها الرسمية الفعلية (`get_version_info`, `get_template`, `query_templates`, `get_selection_stats`, `get_available_filters`, `get_all_tags`, `select_all_matching_ids`, `manage_selection`, `validate_selection`, `preview_selection`, `evaluate_target_and_readiness`)، دون إنشاء أي فهرس أو مصنّف موازٍ ودون التراجع الصامت لآلية اختيار المجلدات القديمة.

---

## 7. آلية المعاينة والتحقق الخماسي
- تعرض المعاينة (`build_paginated_preview`) الهدف ونوعه، إصدار المستودع، سياسة التصنيف، العدد المختار، توزيعات الخطورة والبروتوكولات، ملخص المتطلبات الخاصة، وقائمة القوالب بالترقيم الصفحي مع إبراز القوالب غير المتوافقة وتحذيرات `staging` دون حذفها بصمت.
- يحافظ التقييم (`evaluate_target_and_readiness_detailed`) على الفصل الصريح بين المفاهيم الخمسة:
  1. `policy_eligible` (أهلية السياسة)
  2. `engine_validation_status` (تحقق المحرك)
  3. `target_compatible` (توافق الهدف)
  4. `in_scope` (تفويض النطاق)
  5. `execution_ready` (جاهزية قدرات البيئة من متغيرات الخادم فقط)
- يتم التحقق من الهدف ضد SSRF عبر `validate_standalone_target("nuclei", target)`، وتُحجب أي محاولة لتمرير أعلام جاهزية مزيفة أو حقول إضافية via `ConfigDict(extra="forbid")` (`422`).

---

## 8. حالة تكامل مشغّل Nuclei المستقل
- عند جدولة فحص على نسخة `active`، يقوم `start_independent_nuclei_scan` بتجميد الهوية والإصدار والقوالب والبصمات في `nuclei_frozen_selection.json` وتجهيز `session_dir/nuclei_bundle/` (إن كان مسار المستودع متاحاً على الحاوية).
- داخل عامل Celery (`celery_run_standalone_tool` -> `run_standalone_nuclei` -> `run_catalog_nuclei_scan`):
  - يعاد التحقق من سلامة الهدف، وحالة الإصدار (`active` فقط مع فشل صريح لـ `staging`)، والأهلية وجاهزية البيئة من DB.
  - يتم التحقق من بصمة `SHA-256` لكل ملف YAML أمام `NucleiTemplate.content_hash` قبل التمرير إلى حاوية `projectdiscovery/nuclei:v3.11.1`.
  - تُمرر البروتوكولات الفعلية المختارة (`-pt`) وشارات `-stats -sj -si 1` دون إسقاط قوالب `info`/`low`.
  - يرفض المشغّل إعلان النجاح الوهمي إذا أعاد `-sj` تحميل `0` قالب، كما يدعم الإلغاء وحفظ النتائج الجزئية في حالتي `partial` و`stopped`.

---

## 9. آلية إدارة النتائج وحالة الفحص
- يتم تتبع **الحالات السبع** لدورة حياة القوالب داخل `status.json` وعبر واجهة الحالة: `selected`, `compatible`, `ready`, `dispatched`, `executed`, `failed`, `with_findings`.
- تُحفظ مخرجات Nuclei الخام في `nuclei_raw.jsonl`، وتُحفظ النتائج المثرية في `results.json` متضمنةً: `Template ID`, `Title/Name`, `Severity`, `Affected Asset`, `CVE IDs`, `CWE IDs`, `CVSS Score/Vector`, `References`, `Remediation`, `Supporting Evidence`, `Detection Status`, وربط `scan_id`, `owner_id`, `repository_version_id`, `policy_version`.
- عند اكتمال (أو الاكتمال الجزئي لـ) فحص الكتالوج المستقل، تُحقن الثغرات تلقائياً في `VulnerabilityCatalog` و`VulnerabilityFindings` عبر `ingest_vulnerabilities` وتُحدث جلسة `ScanSessions` عبر `complete_scan_session`.

---

## 10. نتائج الاختبارات الفعلية
تم التحقق داخل بيئة Docker (`yemenscan_prod-web-1`) على قاعدة الاختبار المعزولة `yemenscan_test_db` مع إبقاء `yemenscan_db` سليمة تماماً:

- **فحص نحو JavaScript (`node --check` على `templates/index.html`)**: `NODE_CHECK_RC: 0` (دون أخطاء).
- **فحص الخادم الحي (`/openapi.json`)**: تسجيل `18` مساراً تبدأ بـ `/api/tools/nuclei`، وتقديم الواجهة المحدثة عبر `GET /`.
- **حزمة اختبارات `pytest` الشاملة بعد آخر تعديل وإعادة التشغيل**: **`226 passed, 4 warnings in 72.54s` (`Exit Code: 0`, 0 failures, 0 skipped)**:
  - `tests/test_standalone_nuclei_ui.py`: `12 passed` (البنود الـ 12 الكاملة للواجهة).
  - `tests/test_standalone_nuclei_api.py`: `8 passed` (المصادقة، RBAC، الملكية، الفلاتر الستة `OR/AND`، الوسوم المرقّمة، الاختيارات الخادمية، المعاينة والتقييم الخماسي، حظر `staging` `409`، SSRF، حقن الأوامر/المسارات، `503` broker، وتأكيد الجاهزية الجزئية).
  - `tests/test_standalone_nuclei_execution.py`: `7 passed` (سلامة `SHA-256`، رفض `staging` في العامل، منع النجاح الوهمي، الحالات السبع وحقن PostgreSQL، الاكتمال الجزئي `partial`، الإلغاء `stopped`، واختبار دخان حقيقي `test_07_real_docker_bundle_validation_smoke` لتحقق `nuclei -validate` على حزمة مجمدة داخل حاوية `projectdiscovery/nuclei:v3.11.1` بوضع `--network none`).
  - `tests/test_async_independent_scan.py`: `13 passed` (لا تراجع على الأدوات المستقلة الست الأخرى أو المسار القديم).
  - `tests/test_nuclei_stage.py`, `tests/test_nuclei_repository_service.py`, `tests/test_template_classification.py`, `tests/test_template_selection_service.py`: جميعها ناجحة (لا تراجع على الفحص المتسلسل أو المكونات المشتركة).
  *(ملاحظة شفافية: اعتمدت اختبارات جدولة وتنفيذ الـ API والوحدة على mock لـ `apply_async` و`run_docker_tool` لعدم إرسال فحوصات لأهداف خارجية غير مصرح بها وفق Section 15، مقابل PostgreSQL حقيقي في `yemenscan_test_db` وحاوية Nuclei حقيقية للتحقق من الحزمة بوضع `--network none`).*

---

## 11. لقطات واجهة المستخدم بعد التطوير
- الواجهة المحدّثة تعمل مباشرة عبر الخادم الحي على `http://127.0.0.1:8000` (قسم `الأدوات المستقلة -> Nuclei`).
- لم يتم التقاط صور تلقائية داخل الجلسة لاحترام قيد المصادقة وعدم إنشاء حسابات اختبارية داخل قاعدة البيانات الفعلية `yemenscan_db`؛ يمكن التقاط الصور المطلوبة للتسليم مباشرة بعد تسجيل الدخول في المتصفح (شاشة الفلاتر والكتالوج، مستعرض الوسوم المرقّم، المعاينة الخماسية مع تنبيه `staging`).

---

## 12. قائمة الملفات المنشأة والمعدلة
- **ملفات معدّلة (5)**:
  - `main.py`
  - `core/execution_engine.py`
  - `core/nuclei_standalone.py`
  - `core/tasks.py`
  - `templates/index.html`
- **ملفات مُنشأة (6)**:
  - `core/standalone_nuclei_service.py`
  - `routers/standalone_nuclei.py`
  - `tests/test_standalone_nuclei_api.py`
  - `tests/test_standalone_nuclei_ui.py`
  - `tests/test_standalone_nuclei_execution.py`
  - `docs/NUCLEI_INDEPENDENT_REPORT.md` (هذا التقرير)

---

## 13. المتطلبات والمشكلات التي تنتظر المرحلتين 7.1 و7.2 وفريق البنية المشتركة
1. **نشر إصدار مستودع معتمد (`active`)**: الإصدار المرجعي الحالي `v10.5.1` ما زال بحالة `staging`، لذا يظل التشغيل الفعلي مقفلاً (`409`) حتى اكتمال التحقق ونشر نسخة `active`.
2. **قدرات التشغيل المتقدمة (المرحلتان 7.1 و7.2)**: عند جاهزية `Headless` و`Interactsh/OAST` و`Authentication` و`Required Variables` و`DAST Inputs` و`Authorized Scopes` يتم تفعيلها عبر متغيرات بيئة الخادم المعتمدة (`YEMENSCAN_HEADLESS_ENABLED`, `YEMENSCAN_INTERACTSH_ENABLED`, `YEMENSCAN_AUTH_CREDENTIALS_CONFIGURED`, `YEMENSCAN_TEMPLATE_VARIABLES_JSON`, `YEMENSCAN_DAST_INPUTS_ENABLED`, `YEMENSCAN_AUTHORIZED_SCOPES`).
3. **ملاحظة البنية التحتية في `docker-compose.yml`**: مجلد `./storage` غير مشترك كـ bind volume بين `web` و`worker` حالياً (موجود داخل طبقة `web` فقط وغير موجود داخل `worker`)؛ تم دعم تمرير الحزمة المتحققة بـ `SHA-256` داخل `./scans` المشترك للمسار المستقل، مع التوصية بمشاركة `./storage:/app/storage` مستقبلاً بين الحاويتين.
4. **ملاحظتان سابقتان في اختبارات المكونات المشتركة (المهمة 1 — لزميلنا محمد حاتم، دون تعديلها التزاماً بـ Section 18)**:
   - فشل `tests/test_template_catalog.py::test_tc07_content_hash_check_constraint` على PostgreSQL الجديد لوجود قيد `length(content_hash) = 64` في `models/template_catalog.py` بدلاً من التحقق من حروف الهيكس (`~ '^[0-9a-f]{64}$'`).
   - فشل `tests/test_template_engine_validator.py::test_07_real_docker_smoke_multi_protocol_and_invalid_yaml` بسبب إنشاء مجلد مؤقت تحت `/tmp` غير المشترك مع Docker Daemon على ويندوز (DooD) عكس المجلدات تحت `/app/scans`.

---

## 14. حالة Git والجاهزية للدمج النهائي
- الفرع الحالي: `feature/nuclei-independent-integration`.
- جميع التعديلات محصورة بالكامل في نطاق الفحص المستقل لـ Nuclei وفق Section 18، مع بقاء `.gitignore` حامياً للملفات الحساسة (`.env`, `scans/`, `storage/`, `*.db`) وخلو مجلد `scans/_nuclei_selections/` وقاعدة `yemenscan_db` من أي مخلفات اختبارية.
- لم يتم تنفيذ `git commit` أو `push` أو `merge` تلقائياً التزاماً بتوجيهات التنسيق؛ الفرع جاهز لمراجعة الفريق واعتماد الدمج بعد استعراض التقرير.
