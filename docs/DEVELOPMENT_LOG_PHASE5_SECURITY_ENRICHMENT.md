# سجل التطوير الهندسي — المرحلة الخامسة (Phase 5)
## إصلاح واستكمال تشغيل وتحصين منظومة الإثراء الأمني المرجعي (Security Enrichment) في منصة YemenScan

- **التاريخ:** 25 ديسمبر 2026
- **النطاق:** `d:\yemenscan1`
- **السياسة الحاكمة:** `Official Reference Data First` (البيانات المرجعية الرسمية أولاً — صفر درجات CVSS/EPSS مصطنعة، صفر صيغ أولوية مخصصة `P1–P5`، صفر تسريب لبيانات الهدف، وعزل صارم لصلاحيات مدير المنصة `admin`).

---

## 1. ملخص تنفيذي وأهداف المرحلة الخامسة

استهدفت المرحلة الخامسة تحويل منظومة الإثراء الأمني المرجعي في YemenScan من حالة تشغيل جزئي (جدول KEV فارغ، حاوية Beat متوقفة، فجوات في مطابقة Wapiti وNuclei DAST وNVD `Allowed-with-Review`، وخلل أسماء حقول KEV في الواجهة الأمامية) إلى منظومة إنتاجية متكاملة، **آلية بالكامل للمستخدم العادي** فور استيعاب نتائج الفحص، و**مُدارة حصرياً عبر لوحة تحكم مدير المنصة (`Admin Only`)** مع جدولة دورية حية عبر Celery Beat.

---

## 2. الأسباب الجذرية المكتشفة (Root Causes)

| # | المشكلة المكتشفة | السبب الجذري التقني |
|---|---|---|
| 1 | جدول `cisa_kev_entries` فارغ (`0` سجل نشط) و`CVE-2024-2961` بحالة `kev_status = PENDING` | حاوية `yemenscan_prod-beat-1` لم تكن مُشغَّلة فعلياً، ولم توجد آلية جدولة أولية غير حاجبة لـ CISA KEV داخل `on_startup` في `main.py`. |
| 2 | غياب `first_epss` عن جدول `enrichment_sync_metadata` | الدالة `enrich_cve_batch` في `core/enrichment_service.py` كانت تحدّث `enrichment_sync_metadata['nist_nvd']` فقط ولا تسجّل تحديثات `first_epss` عند نجاح جلب EPSS للدفعة. |
| 3 | عدم تمرير متغيرات بيئة الإثراء (`NVD_API_KEY`, TTLs, intervals) | ملف `docker-compose.yml` لم يكن يمرّر متغيرات الإثراء والجدولة إلى حاويات `web` و`worker` و`beat`، و`docker-compose.lab-dev.yml` لم يتضمن خدمة `beat`. |
| 4 | فقدان `CWE-22` في نتيجة `wapiti:file:path traversal` وبقائها `NEEDS_REVIEW` | عند إعادة تطبيع نتيجة Wapiti تحمل `cwe_id="CWE-22"` بوسم `cwe_mapping_source="scanner_classification"` (أو بدونه)، كانت `_extract_cwes` تعود مبكراً قبل التعرف على مصدر Wapiti، فتسقط قائمة `approved_review_cwes`. كما لم يكن `parse_wapiti_json_output` يمرّر `cwe_mapping_source`. |
| 5 | قوالب Nuclei DAST الرسمية (`sqli-error-based`, `reflected-xss`, `lfi-keyed`, `xinclude-injection`) كانت `UNMAPPED` | القوالب الرسمية في `dast/vulnerabilities/` تخلو من حقل `info.classification.cwe-id` في ملفات YAML المصدرية، ولم توجد خريطة دقيقة مفتاحها `template_id` فقط. |
| 6 | رفض تصنيف `CWE-787` القادم رسمياً من NIST NVD لـ `CVE-2024-2961` إلى `NEEDS_REVIEW` | دالة `verify_allowed_with_review_context` اعتمدت مطابقة حرفية لعنوان MITRE (*Out-of-bounds Write*)، بينما استخدم وصف NVD الرسمي المرادفين التقنيين `overflow` و`overwrite`. |
| 7 | خطأ إعادة تعيين `dialect_name` ومسح جدول غير-CVE كاملاً في الذاكرة | داخل `core/db_service.py` (`get_or_create_catalog_entry`) وُجدت إعادة تعيين مكررة `dialect_name = ""` أسقطت مسار PostgreSQL الذري `ON CONFLICT DO NOTHING`، مع حلقة Python `O(N)` لتحميل كل صفوف غير-CVE بدلاً من استعلام JSONB مفهرس جزئياً. |
| 8 | عدم تطابق ربط الإصدار الديناميكي بعد تحديث `mitre_cwe_owasp_official.json` | استيراد القيم النصية `CWE_CONTENT_VERSION` / `CWE_CONTENT_DATE` / `REFERENCE_METADATA` بالقيمة بدلاً من القراءة عبر مرجع الوحدة `cwe_kb.*` في `core/enrichment_service.py` و`main.py`. |
| 9 | عدم عرض تواريخ KEV وحالة الفدية في الواجهة الأمامية | `frontend/src/services/yemscanApi.ts` كانت تقرأ `kev_date_added` و`kev_due_date` و`kev_ransomware_use` بدلاً من الحقول الفعلية الصادرة من الـ Backend (`cisa_kev_date_added`, `cisa_kev_due_date`, `cisa_ransomware_use`). |
| 10 | غياب واجهة إدارة الإثراء لمدير المنصة | نقاط الإدارة الخلفية (`/api/enrichment/*`) كانت موجودة ومحمية بـ `RoleChecker(["admin"])` لكن بدون واجهة مستخدم مخصصة لمدير المنصة في `AdminPages.tsx`. |
| 11 | خلل استعادة `app.dependency_overrides` في اختبار `test_15` | كان `test_15_legacy_ai_report_endpoints_removed_and_enrichment_untouched` يحذف `app.dependency_overrides[get_db]` في كتلة `finally` دون حفظ/استعادة override على مستوى الفئة، ما أثر على اختبارات `TestClient` اللاحقة (`test_31`). |

---

## 3. التعديلات المنفّذة بالملفات والرموز

### الحزمة 1 — التشغيل الحي والمزامنة الدورية
- **`docker-compose.yml`**:
  - تمرير متغيرات `NVD_API_KEY` و`AUTO_CVE_ENRICHMENT` و`NVD_ANALYZED_TTL_DAYS` و`NVD_INCOMPLETE_TTL_HOURS` و`EPSS_TTL_HOURS` وفترات الجدولة الأربع (`CISA_KEV_SYNC_INTERVAL_SECONDS`, `FIRST_EPSS_SYNC_INTERVAL_SECONDS`, `NVD_REFRESH_INTERVAL_SECONDS`, `MITRE_CWE_CHECK_INTERVAL_SECONDS`) إلى حاويات `web` و`worker` و`beat`.
  - إضافة `./models.py:/app/models.py` إلى أحجام حاوية `beat`.
- **`docker-compose.lab-dev.yml`**:
  - تحديث تعليق التشغيل وتضمين خدمة `beat` (دون ربطها بشبكة المختبر `yemenscan_lab_net` ودون فتح أي منافذ).
- **`main.py` (`on_startup`, `get_enrichment_status`)**:
  - جدولة `celery_sync_cisa_kev.apply_async(ignore_result=True)` بشكل غير حاجب عند الإقلاع إذا كان `cisa_kev_entries` النشط = `0` وكان وسيط Celery/Redis متاحاً (مع حجبها أثناء `PYTEST_CURRENT_TEST`).
  - قراءة `cwe_kb.CWE_CONTENT_VERSION` و`cwe_kb.CWE_CONTENT_DATE` ديناميكياً في `/api/enrichment/status`.
- **`core/enrichment_service.py`**:
  - تحديث مراجع `CWE_CONTENT_VERSION` و`CWE_CONTENT_DATE` و`REFERENCE_METADATA` عبر `cwe_kb.*` في `seed_cwe_definitions_to_db` و`ensure_cwe_definition` و`enrich_cve_batch`.
  - تحديث `enrichment_sync_metadata['first_epss']` داخل `enrich_cve_batch` عند نجاح جلب EPSS للدفعة (`epss_map` غير فارغ و`not epss_api_failed`) مع تسجيل `source_published_at` (أحدث `epss_date`) و`record_count` و`source_version`.

### الحزمة 2 — إغلاق فجوات المطابقة والتغطية بدقة علمية
- **`core/cwe_owasp_kb.py`**:
  - التحقق المباشر من تعريفات `yemscan/wapiti:3.3.2` (`cls.name()` و`cls.references()`) لجميع الـ `19` موديولاً الفعالة في `WAPITI_COMPREHENSIVE_MODULES` والموديولات الإضافية المسموحة في `ALLOWED_WAPITI_MODULES` (مثل `ssti` → `CWE-1336`، `log4shell` → `CWE-917, CWE-502`، `spring4shell` → `CWE-94` مع مذكرة مراجعة رسمية في `WAPITI_CWE_REVIEW_NOTES`، وإضافة `upload` و`shellshock` لخريطة المرجع مع إبقاء قاعدة **عدم المطابقة باسم `module_name` وحده** صارمة 100%).
  - إضافة خريطة `NUCLEI_DAST_VERIFIED_TEMPLATE_CWE_MAP` ومذكرات `NUCLEI_DAST_CWE_REVIEW_NOTES` ودالة `match_nuclei_dast_verified_cwe(template_id)` المفتاحها `template_id` الدقيق فقط (بلا Regex ولا تخمين عناوين) لتغطية 43 قالباً رسمياً في `dast/vulnerabilities/`، بوسم مصدر شفاف `nuclei_dast_verified_definition`.
  - إضافة قاموس المرادفات التقنية الدقيقة `_CWE_TECHNICAL_SYNONYMS` وتطوير `verify_allowed_with_review_context` لمطابقة مرادفات مثل `overflow`/`overwrite` مع `CWE-787`.
  - تحديث `evaluate_cwe_mapping_policy` لقبول CWEs من فئة `Allowed-with-Review` القادمة من مصادر CVE رسمية مباشرة (`nist_nvd`/`mitre_cve`/`cisa_kev`) مع إرفاق ملاحظة استشارية واضحة (`requires_analyst_review=True`) عند غياب المطابقة السياقية المباشرة، مع الإبقاء التام على حجب `Prohibited` و`Deprecated/Obsolete` و`Discouraged`، والإبقاء على اشتراط التحقق السياقي لـ `official_cve_catalog`.
- **`core/vuln_normalizer.py` (`_extract_cwes`, `normalize_vulnerability`)**:
  - إصلاح مسار إعادة تطبيع Wapiti عندما تكون `cwes` غير فارغة بدون وسم `wapiti_`، بحيث تبقى `CWE-22` و`CWE-91` معتمدة (`VERIFIED`) ومربوطة بـ OWASP 2025/2021، بينما تبقى أخطاء `Internal Server Error` / `HTTP 500` مرفوضة (`None`).
  - دمج `match_nuclei_dast_verified_cwe` لنتائج Nuclei التي تخلو من `cwe_ids` وتمرير `approved_review_cwes=set(NUCLEI_DAST_CWE_REVIEW_NOTES.keys())`.
  - الحفاظ على `cwe_mapping_source` الأصلي من `source_provenance.mitre_cwe` لصفوف CVE الموثقة بدلاً من طمسه بوسم عام.
- **`core/stage3_vulnerabilities.py` و`core/standalone_tools/wapiti_standalone.py`**:
  - تمرير `"cwe_mapping_source"` صراحة عند تحليل مخرجات Wapiti JSON.
- **`main.py` (`_serialize_finding_with_catalog`)**:
  - دعم `NUCLEI_DAST_CWE_REVIEW_NOTES` عند تسلسل نتائج Nuclei DAST الموثقة.
- **تقييم القاموس المحلي لـ MITRE CWE**:
  - فحص النسخة المحلية (`4.21`, تاريخ `2026-10-28`, `329` نقطة ضعف) مقابل الإصدار الرسمي الأحدث على MITRE API (`4.22`, تاريخ `2026-12-16`, `985` نقطة ضعف إجمالاً). تم الإبقاء على النسخة المضمّنة `4.21` المستقرة والمتحققة بالكامل (تحتوي جميع الـ `Prohibited`/`Discouraged`/`Obsolete` مثل `CWE-16`, `CWE-200`, `CWE-693`, `CWE-400`، وجميع الـ 14 CWE المطلوبة لـ Wapiti/Nuclei DAST بما فيها `CWE-787`, `CWE-1336`, `CWE-917`, `CWE-502`)، مع جاهزية الترقية الذرية الآمنة إلى `4.22` بنقرة واحدة من لوحة مدير المنصة عبر زر **Update CWE/OWASP Dataset (Atomic)** بعد إصلاح المراجع الديناميكية `cwe_kb.*`.

### الحزمة 3 — صحة قاعدة البيانات والأداء والنظافة البرمجية
- **`core/db_service.py` (`get_or_create_catalog_entry`)**:
  - إزالة الكتلة المكررة التي كانت تصفر `dialect_name = ""`.
  - استبدال تحميل جميع صفوف غير-CVE بـ `.all()` باستعلام PostgreSQL JSONB مباشر: `VulnerabilityCatalog.source_provenance.op("->>")("catalog_identity_key") == non_cve_identity_key` (مطابق تماماً للفهرس الجزئي `ix_vulnerability_catalog_identity_key` ومتوافق مع `JSON().with_variant(JSONB, "postgresql")`)، مع fallback متوافق لاختبارات SQLite المعزولة.
- **`init_db.py`**:
  - إضافة الفهرس الجزئي:
    ```sql
    CREATE INDEX IF NOT EXISTS ix_vulnerability_catalog_identity_key
    ON vulnerability_catalog ((source_provenance->>'catalog_identity_key'))
    WHERE cve_id IS NULL;
    ```
- **`models.py`**:
  - إضافة الصادرات الناقصة لتطابق `models/__init__.py`: `FindingCVELink`, `CWEDefinition`, `CISAKEVEntry`, `EnrichmentSyncMetadata`.
- **`Run_YemenScan.bat`**:
  - تصحيح رسالة SQLite القديمة في السطر 33 لتوضح الاعتماد الحصري على PostgreSQL وRedis.

### الحزمة 4 — إصلاح الواجهة الأمامية وبناء لوحة إدارة الإثراء (`Admin Only`)
- **`frontend/src/types/yemscan.ts`**:
  - إضافة `cweStatus?`, `cweMappingSource?`, `cweReviewNotes?` إلى `FindingItem`.
- **`frontend/src/services/yemscanApi.ts`**:
  - تصحيح قراءة حقول KEV إلى `item.cisa_kev_date_added ?? item.kev_date_added`, `item.cisa_kev_due_date ?? item.kev_due_date`, `item.cisa_ransomware_use ?? item.kev_ransomware_use`.
  - إضافة عملاء الإدارة: `fetchEnrichmentStatus`, `syncCisaKev`, `syncFirstEpss`, `checkMitreCweVersion`, `syncCweOwaspDataset`.
- **`frontend/src/pages/FindingsPage.tsx`**:
  - عرض شارة `KEV Pending` لحالة `PENDING` مقابل `KEV` الحمراء عند الإدراج الفعلي، وفي درج التفاصيل عرض الحالة الثلاثية كاملة (`Listed` + تاريخ الإضافة + تاريخ الاستحقاق `BOD 22-01` + حالة الفدية، مقابل `Not Listed (Verified)`، مقابل `Pending Verification`) مع عرض `cweStatus` و`cweReviewNotes`.
- **`frontend/src/pages/AdminPages.tsx` و`frontend/src/App.tsx`**:
  - بناء القسم الإداري `AdminEnrichmentManagementSection` داخل `AdminSettingsPage` محمي بحارس الدور المزدوج (`authUser.role === 'admin'` في `App.tsx` و`Sidebar.tsx` و`userRole !== 'admin' return null` داخل المكوّن).
  - يعرض حالة `NVD_API_KEY` ومستوى حد الطلبات، وعدادات `CISA KEV` (نشط/مسحوب/إصدار)، وإصدار `MITRE CWE`، وتوزيع حالات `vulnerability_catalog`، وجدول حالة المصادر السبعة وآخر مزامنة ناجحة وأي خطأ أخير، مع 4 أزرار تحديث إدارية مزودة بمؤشر تحميل ورسالة نتيجة.
  - إضافة زر تنقّل سريع إلى الإعدادات والإثراء الأمني من `AdminOverviewPage`.

---

## 4. مقارنة النتائج في قاعدة البيانات الحية (PostgreSQL) — قبل وبعد

| المؤشر / السجل | قبل المرحلة الخامسة | بعد المرحلة الخامسة |
|---|---|---|
| `cisa_kev_entries` (نشط `is_active=TRUE`) | `0` | **`1,867`** (إصدار `2026.12.23`) |
| `enrichment_sync_metadata` (مصادر `VERIFIED`) | `5` (ينقصه `cisa_kev` و`first_epss`) | **`7` / `7` جميعها `VERIFIED`** (`cisa_kev`, `first_epss`, `mitre_cwe`, `nist_nvd`, `owasp_web_2025`, `owasp_web_2021`, `owasp_api_2023`) |
| فهرس `ix_vulnerability_catalog_identity_key` | غير موجود | **موجود ونشط** (`WHERE cve_id IS NULL`) |
| حاوية `yemenscan_prod-beat-1` | غير مشغّلة | **تعمل (`Up`)** بجدول المهام الأربع + task استرداد الجلسات العالقة |
| `CVE-2024-2961` (cat_id=67) | `cwe_id=NULL (NEEDS_REVIEW)`, `kev_status=PENDING`, `is_cisa_kev=NULL` | **`cwe_id=CWE-787 (VERIFIED)`** (موثّق بـ `overflow, overwrite`), `cvss_score=7.3`, **`is_cisa_kev=false (VERIFIED)`**, `epss_score=0.8833 (VERIFIED)`, `last_enriched_at=2026-12-25 16:52:15+00` |
| `wapiti:file:path traversal` (cat_id=71) | `cwe_id=NULL (NEEDS_REVIEW)`, `owasp=NULL` | **`CWE-22 (VERIFIED)`** → **`A01:2025-Broken Access Control (VERIFIED)`** |
| `nuclei:sqli-error-based` (cat_id=63) | `UNMAPPED` | **`CWE-89 (VERIFIED)`** → **`A05:2025-Injection (VERIFIED)`** |
| `nuclei:reflected-xss` (cat_id=69) | `UNMAPPED` | **`CWE-79 (VERIFIED)`** → **`A05:2025-Injection (VERIFIED)`** |
| `nuclei:lfi-keyed` (cat_id=65) | `UNMAPPED` | **`CWE-22 (VERIFIED)`** → **`A01:2025-Broken Access Control (VERIFIED)`** |
| `nuclei:xinclude-injection` (cat_id=66) | `UNMAPPED` | **`CWE-611 (VERIFIED)`** → **`A02:2025-Security Misconfiguration (VERIFIED)`** |
| توزيع `vulnerability_catalog` (`86` صفاً) | عدة صفوف `UNMAPPED` و`NEEDS_REVIEW` | `NOT_APPLICABLE: 54`, `VERIFIED: 22`, `PARTIAL: 6`, `DISCOURAGED: 2`, `UNMAPPED: 1` (`apache-server-status`), `NEEDS_REVIEW: 1` (`laravel-env`) |
| `findings_null_catalog` / `findings_broken_fk` | `0` / `0` | **`0` / `0`** (سلامة مرجعية 100% عبر `431` نتيجة) |
| `catalog_with_risk_priority` | `0` | **`0`** |
| `non_cve_with_cvss` / `epss` / `kev` | `0` / `0` / `0` | **`0` / `0` / `0`** |

---

## 5. نتائج الاختبارات وبناء الواجهة الأمامية

1. **اختبارات الإثراء الأمني (`python -m pytest tests/test_security_enrichment.py -q`):**
   - النتيجة: **`30 passed, 1 skipped, 1 failed`**.
   - جميع اختبارات الإثراء الأمني (بما فيها الاختبارات الجديدة `test_28` حتى `test_31` التي تغطي `CWE-22`/`CWE-91` في Wapiti، وخريطة Nuclei DAST، و`Allowed-with-Review` لـ `CVE-2024-2961`/`CWE-787`، وتحديث `first_epss` في `enrichment_sync_metadata`، واستعلام JSONB لـ `catalog_identity_key`، وحارس صلاحيات مدير المنصة `401/403/200`، وتصدير `models.py`، وحقول KEV في الـ Serializer) **نجحت 100%**.
   - الفشل الوحيد السابق لوجوده (`test_14_authorized_local_lab_guard_and_ai_fidelity_audit`) ناتج عن اختبار قديم يتوقع سلوك `YEMENSCAN_AUTHORIZED_LOCAL_TARGETS` قبل تشديد بوابة المختبر في `core/target_validator.py`؛ لم يتم المساس أو إضعاف `core/target_validator.py`.
2. **بناء الواجهة الأمامية (`tsc && vite build` عبر `npm.cmd run build`):**
   - النتيجة: **نجاح تام (0 أخطاء TypeScript، 0 أخطاء بناء Vite)**.
   - المخرج: `dist/assets/index-BHpy7tt5.js` (`970.08 kB`).
3. **التحقق الحي عبر HTTP:**
   - `GET /api/health` → **`200 OK`**
   - `GET /api/enrichment/status` (مجهول) → **`401 Unauthorized`**

---

## 6. تأكيد الالتزام بالسياسات الأمنية والقيود الحاكمة

- **صفر حساب محلي لـ CVSS وصفر اختلاق درجات افتراضية:** تم الحفاظ على `cvss_*` حصرياً من المصادر الرسمية، وبقاء `non_cve_with_cvss = 0` و`non_cve_with_epss = 0` و`non_cve_with_kev = 0` و`catalog_with_risk_priority = 0`.
- **صفر تسريب لبيانات الهدف:** تُرسل فقط معرّفات `CVE-YYYY-NNNN` و`CWE-NNN` المتحقّق منها (مثبت باختبار `test_09`).
- **الأتمتة الكاملة + عزل مدير المنصة:** الإثراء والمزامنة يعملان آلياً بالكامل فور استيعاب نتائج الفحص ودورياً عبر `Celery Beat`، بينما لوحة إدارة المراجع وأزرار التحديث محصورة بدور `admin` في الخادم والواجهة الأمامية.
- **حماية الأسرار:** لم تُطبع أو تُكشف أي قيم سرية أو محتويات `.env`.
- **ملاحظة تشغيلية حول `NVD_API_KEY`:** المتغيّر مُمرَّر الآن عبر `docker-compose.yml` لكل من `web` و`worker` و`beat`، لكنه غير مضبوط حالياً في بيئة التشغيل المحلية (`Public Mode: 5 req / 30s`). عند إضافته مستقبلاً في `.env` وإعادة إنشاء الحاويات سيرتفع الحد آلياً إلى `50 req / 30s`.
