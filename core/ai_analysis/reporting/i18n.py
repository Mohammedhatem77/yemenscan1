"""
Deterministic Offline Localization (Arabic / English) for YemScan ISAE Reports.

Guarantees:
- ZERO external API/network calls, ZERO modification of validated `AnalysisOutput` or `ValidationBindingProof`.
- Preserves original technology names (Nginx, Cloudflare, React, Wapiti, Nuclei, HTTPX),
  official security identifiers (CVE-*, CWE-*, CVSS, OWASP, EPSS, CISA KEV),
  HTTP header/cookie technical terms (CSP, HSTS, X-Frame-Options, HttpOnly, Secure, SameSite),
  and canonical ISAE IDs (CLM-*, F_*, A_*, EV_*, EREF_*, PKB-*, SKB-*).
- Never alters confirmation strength or fabricates security facts.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.reporting.contracts import ReportLanguage

_ARABIC_CHAR_RE = re.compile(r"[\u0600-\u06FF]")

_SEVERITY_AR: Dict[str, str] = {
    "critical": "حرج (Critical)",
    "high": "عالٍ (High)",
    "medium": "متوسط (Medium)",
    "low": "منخفض (Low)",
    "informational": "معلوماتي (Info)",
    "info": "معلوماتي (Info)",
    "none": "لا يوجد (None)",
    "unknown": "غير مصنّف (Unknown)",
}

_CATEGORY_AR: Dict[str, str] = {
    "vulnerability": "ثغرة أمنية",
    "technology_detection": "اكتشاف تقني",
    "informational": "ملاحظة معلوماتية",
}

_ASSET_TYPE_AR: Dict[str, str] = {
    "root_target": "الهدف الرئيسي",
    "subdomain": "نطاق فرعي",
    "port": "منفذ شبكة",
    "web_service": "خدمة ويب",
    "api_endpoint": "نقطة API",
}

_CLAIM_TYPE_AR: Dict[str, str] = {
    "finding_analysis": "تحليل نتيجة أمنية",
    "evidence_interpretation": "تفسير دليل أمني",
    "potential_impact": "تأثير محتمل",
    "risk_interpretation": "تفسير المخاطر وشروط الانطباق",
    "asset_analysis": "تحليل أصل / سطح هجوم",
    "security_observation": "ملاحظة أمنية",
    "correlation_hypothesis": "فرضية ترابط",
    "remediation_recommendation": "توصية معالجة",
    "remediation_priority": "أولوية معالجة",
    "coverage_observation": "ملاحظة تغطية الفحص",
    "security_posture_assessment": "تقييم الوضع الأمني العام",
}

_VALIDATION_STATUS_AR: Dict[str, str] = {
    "accepted": "مقبول",
    "accepted_with_warnings": "مقبول مع تحذيرات",
    "rejected": "مرفوض",
    "review_required": "يتطلب مراجعة بشرية",
    "not_validated": "غير متحقق منه",
}

_UNCERTAINTY_AR: Dict[str, str] = {
    "grounded_in_evidence": "مستند إلى دليل مباشر",
    "moderate_uncertainty": "عدم يقين متوسط",
    "high_uncertainty": "عدم يقين مرتفع",
    "insufficient_evidence": "أدلة غير كافية",
}

_VERIFICATION_REQ_AR: Dict[str, str] = {
    "none": "لا يتطلب تحققًا إضافيًا",
    "analyst_review_recommended": "يوصى بمراجعة محلل أمني",
    "manual_verification_required": "يتطلب تحققًا يدويًا",
    "human_signoff_required": "يتطلب اعتمادًا بشريًا",
}

_PRIORITY_AR: Dict[str, str] = {
    "immediate": "فوري (Immediate)",
    "high": "عالٍ (High)",
    "medium": "متوسط (Medium)",
    "low": "منخفض (Low)",
    "informational_only": "معلوماتي فقط (Informational Only)",
}

_TOOL_STATUS_AR: Dict[str, str] = {
    "success": "مكتمل بنجاح",
    "empty": "مكتمل دون نتائج",
    "failed": "فشل التنفيذ",
    "timeout": "انتهت المهلة الزمنية",
    "skipped": "تم تجاوزه",
    "not_run": "لم يُشغَّل",
}

_SCAN_STATUS_AR: Dict[str, str] = {
    "completed": "مكتمل",
    "partial": "جزئي",
    "failed": "فشل",
    "running": "قيد التنفيذ",
    "stopped": "متوقف",
}

_SCAN_MODE_AR: Dict[str, str] = {
    "sequential": "تسلسلي (Sequential)",
    "independent": "مستقل (Independent)",
}

_VERIFICATION_STATUS_AR: Dict[str, str] = {
    "open": "مفتوحة (رصد أداة فحص)",
    "confirmed": "مؤكدة",
    "false_positive": "إيجابية خاطئة",
    "resolved": "مُعالَجة",
}

_OBLIGATION_STATUS_AR: Dict[str, str] = {
    "covered": "مغطّى بادعاءات معتمدة",
    "not_applicable": "غير منطبق (Not Applicable)",
    "insufficient_evidence": "أدلة غير كافية (Insufficient Evidence)",
    "not_analyzed": "لم يُحلّل بشكل منفصل (Not Analyzed)",
}

_OBLIGATION_STATUS_EN: Dict[str, str] = {
    "covered": "Covered by Accepted Claims",
    "not_applicable": "Not Applicable",
    "insufficient_evidence": "Insufficient Evidence",
    "not_analyzed": "Not Analyzed Separately",
}

_AVAILABILITY_AR: Dict[str, str] = {
    "AVAILABLE": "متوفر",
    "UNAVAILABLE": "غير متوفر",
    "NOT_COLLECTED": "لم يُجمَع",
    "NOT_APPLICABLE": "غير منطبق",
    "PARTIAL": "جزئي",
}

_ENRICHMENT_STATUS_AR: Dict[str, str] = {
    "VERIFIED": "موثّق",
    "PARTIAL": "جزئي",
    "UNAVAILABLE": "غير متوفر",
    "NOT_APPLICABLE": "غير منطبق",
    "STALE": "قديم (Stale)",
    "DISPUTED": "محل خلاف (Disputed)",
    "PENDING": "قيد المعالجة",
}

# Exact phrase translations for well-known ISAE & scanner security disclosures/titles
_EXACT_PHRASES_AR: Dict[str, str] = {
    "Supporting evidence excerpt is truncated.": "مقتطف الدليل الداعم مقتطع (Truncated)؛ يجب الرجوع إلى الدليل الكامل عند المراجعة الهندسية.",
    "Assessment is restricted to external automated scanner observations; internal source code, server-side configuration, and business criticality were not collected.": "يقتصر التقييم على مخرجات الفحص الخارجي الآلي؛ ولم يتم جمع الشيفرة المصدرية الداخلية أو إعدادات الخادم أو الأهمية المؤسسية للأصول.",
    "External black-box observations require manual confirmation.": "تتطلب ملاحظات الفحص الخارجي (Black-Box) تحققًا يدويًا مستقلًا لتأكيد القابلية للاستغلال.",
    "Server-side configuration and business criticality were not collected.": "لم يتم جمع إعدادات الخادم الداخلية أو الأهمية المؤسسية للأصول ضمن نطاق هذا الفحص.",
    "Isolated synthetic validation run.": "تشغيل تحقق اصطناعي معزول (Isolated Synthetic Validation Run).",
    "Passive scan observation only.": "ملاحظة فحص سلبي خارجي فقط دون محاولة استغلال فعلية.",
    "External passive inventory only.": "جرد خارجي سلبي للأصول فقط دون فحص داخلي للخادم.",
    "External scan scope only.": "يقتصر التقييم على نطاق الفحص الخارجي المرصود فقط.",
    "Business criticality not collected.": "لم يتم جمع بيانات الأهمية المؤسسية (Business Criticality) للهدف.",
    "Impact depends on application context not observed externally.": "يعتمد التأثير الفعلي على سياق التطبيق الداخلي غير المرصود من الفحص الخارجي.",
    "Validate compatibility with front-end assets before enforcement.": "يجب التحقق من التوافق مع موارد الواجهة الأمامية (Front-end Assets) قبل التفعيل الإلزامي.",
    "No evidence excerpts were provided in this batch for this asset.": "لم تتوفر مقتطفات أدلة مباشرة لهذا الأصل ضمن هذه الدفعة.",
    "Content Security Policy (CSP) Misconfiguration": "سوء تهيئة سياسة أمان المحتوى (Content Security Policy — CSP)",
    "Content Security Policy Configuration": "تهيئة سياسة أمان المحتوى (Content-Security-Policy)",
    "CSP is not set": "غياب ترويسة سياسة أمان المحتوى (Content-Security-Policy)",
    "HTTP Strict Transport Security (HSTS)": "غياب ترويسة الحماية الإلزامية للنقل (HTTP Strict Transport Security — HSTS)",
    "Strict-Transport-Security is not set": "غياب ترويسة Strict-Transport-Security (HSTS)",
    "HTTP Secure Headers": "غياب أو ضعف ترويسات الأمان HTTP (Secure Headers)",
    "X-Frame-Options is not set": "غياب ترويسة X-Frame-Options للحماية من Clickjacking",
    "X-Content-Type-Options is not set": "غياب ترويسة X-Content-Type-Options للحماية من MIME Sniffing",
    "Cookie Flags": "إعدادات أعلام ملفات تعريف الارتباط (Cookie Flags: HttpOnly / Secure / SameSite)",
    "HttpOnly flag is not set in the cookie": "غياب علم HttpOnly في ملف تعريف الارتباط (Cookie)",
    "Secure flag is not set in the cookie": "غياب علم Secure في ملف تعريف الارتباط (Cookie)",
    "Define default-src 'self' policy in web server or edge configuration.": "حدّد سياسة Content-Security-Policy مقيدة (مثل default-src 'self') في إعدادات خادم الويب أو طبقة الحافة (Edge/Proxy).",
    "Test in Content-Security-Policy-Report-Only mode first.": "اختبر السياسة أولًا بوضع Content-Security-Policy-Report-Only للتحقق من عدم تعطّل موارد التطبيق.",
    "Configure a restrictive Content-Security-Policy response header on affected HTTP responses.": "اضبط ترويسة استجابة Content-Security-Policy مقيدة على استجابات HTTP المتأثرة للحد من مخاطر حقن السكربتات (XSS) وتحميل الموارد غير المصرح بها.",
    "Without Content-Security-Policy, browser-side script restrictions are weakened if an injection vector exists.": "في غياب ترويسة Content-Security-Policy تضعف قيود المتصفح على تنفيذ السكربتات وتحميل الموارد في حال وجود منفذ حقن (Injection Vector).",
    "Preconditions: applies to browser-rendered HTML responses; internal business criticality was not collected.": "شروط الانطباق: تنطبق الملاحظة على استجابات HTML التي يعرضها المتصفح؛ ولم يتم جمع الأهمية المؤسسية الداخلية للأصل.",
}

# Full-sentence / structured-clause regex translations ONLY (never partial single-word surgery that creates mixed-language sentences).
_FULL_SENTENCE_PATTERNS_AR: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"^Mandatory SKB items pending human signoff were excluded \((\d+)\):(.*)$", re.I),
        r"تم استبعاد عناصر قاعدة المعرفة الأمنية (SKB) التي تنتظر الاعتماد البشري (\1):\2",
    ),
    (
        re.compile(
            r"^(\d+)\s+of\s+(\d+)\s+vulnerability finding\(s\) have no published official CVSS score; missing scores remain unavailable and are never fabricated or treated as 0\.0\.$",
            re.I,
        ),
        r"\1 من أصل \2 ثغرة أمنية لا تتوفر لها درجة CVSS رسمية منشورة؛ وتبقى الدرجات المفقودة غير متوفرة دون اختلاق أو تحويل إلى 0.0.",
    ),
    (
        re.compile(r"^Scan session ended with status '([^']+)'; coverage may be incomplete\.$", re.I),
        r"انتهت جلسة الفحص بحالة '\1'؛ قد تكون تغطية الفحص غير مكتملة.",
    ),
    (
        re.compile(r"^Scanner-reported observation:\s*Content-Security-Policy response header is missing on ([A-Z0-9_.-]+)\.$", re.I),
        r"ملاحظة مرصودة بأداة الفحص: غياب ترويسة استجابة Content-Security-Policy على الأصل \1.",
    ),
    (
        re.compile(r"^Scanner-reported observation:\s*Strict-Transport-Security response header is missing on ([A-Z0-9_.-]+)\.$", re.I),
        r"ملاحظة مرصودة بأداة الفحص: غياب ترويسة استجابة Strict-Transport-Security (HSTS) على الأصل \1.",
    ),
    (
        re.compile(r"^Scanner-reported observation:\s*([A-Za-z0-9_-]+) response header is missing on ([A-Z0-9_.-]+)\.$", re.I),
        r"ملاحظة مرصودة بأداة الفحص: غياب ترويسة استجابة \1 على الأصل \2.",
    ),
    (
        re.compile(r"^Asset ([A-Z0-9_.-]+) was observed responding over HTTPS on port (\d+)\.$", re.I),
        r"تم رصد الأصل \1 يستجيب عبر بروتوكول HTTPS على المنفذ \2.",
    ),
    (
        re.compile(r"^Scan executed with ([^.]+) producing (\d+) scanner-reported observations\.$", re.I),
        r"نُفّذ الفحص باستخدام الأدوات (\1) وأسفر عن \2 ملاحظة مرصودة بأدوات الفحص.",
    ),
    (
        re.compile(r"^Scan recorded (\d+) scanner-reported observations across (\d+) distinct issue types using ([^.]+)\.$", re.I),
        r"سجّل الفحص \1 ملاحظة أمنية مرصودة عبر \2 نوعًا مميزًا من المشكلات الأمنية باستخدام الأدوات (\3).",
    ),
)


def label_severity(val: str, lang: ReportLanguage) -> str:
    low = (val or "unknown").strip().lower()
    return _SEVERITY_AR.get(low, val.upper()) if lang == "ar" else low.upper()


def label_category(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _CATEGORY_AR.get(low, val)
    return {
        "vulnerability": "Vulnerability",
        "technology_detection": "Technology Detection",
        "informational": "Informational",
    }.get(low, val)


def label_asset_type(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _ASSET_TYPE_AR.get(low, val)
    return {
        "root_target": "Root Target",
        "subdomain": "Subdomain",
        "port": "Network Port",
        "web_service": "Web Service",
        "api_endpoint": "API Endpoint",
    }.get(low, val)


def label_claim_type(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _CLAIM_TYPE_AR.get(low, val)
    return low.replace("_", " ").title()


def label_validation_status(val: Optional[str], lang: ReportLanguage) -> str:
    if not val:
        return "غير منطبق (دون ذكاء اصطناعي)" if lang == "ar" else "NOT_APPLICABLE (Non-AI)"
    low = val.strip().lower()
    if lang == "ar":
        return _VALIDATION_STATUS_AR.get(low, val)
    return low.replace("_", " ").title()


def label_uncertainty(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _UNCERTAINTY_AR.get(low, val)
    return low.replace("_", " ").title()


def label_verification_req(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _VERIFICATION_REQ_AR.get(low, val)
    return low.replace("_", " ").title()


def label_priority(val: Optional[str], lang: ReportLanguage) -> str:
    if not val:
        return "—"
    low = val.strip().lower()
    if lang == "ar":
        return _PRIORITY_AR.get(low, val)
    return low.replace("_", " ").title()


def label_tool_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _TOOL_STATUS_AR.get(low, val)
    return low.replace("_", " ").title()


def label_scan_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _SCAN_STATUS_AR.get(low, val)
    return low.capitalize()


def label_scan_mode(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _SCAN_MODE_AR.get(low, val)
    return low.capitalize()


def label_verification_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _VERIFICATION_STATUS_AR.get(low, val)
    return low.replace("_", " ").title()


def label_obligation_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "not_analyzed").strip().lower()
    return _OBLIGATION_STATUS_AR.get(low, val) if lang == "ar" else _OBLIGATION_STATUS_EN.get(low, val)


def label_availability(val: str, lang: ReportLanguage) -> str:
    up = (val or "").strip().upper()
    return _AVAILABILITY_AR.get(up, val) if lang == "ar" else up.replace("_", " ").title()


def label_enrichment_status(val: str, lang: ReportLanguage) -> str:
    up = (val or "").strip().upper()
    return _ENRICHMENT_STATUS_AR.get(up, val) if lang == "ar" else up.replace("_", " ").title()


_SCOPE_STATUS_AR: Dict[str, str] = {
    "in_scope_full": "ضمن النطاق الكامل",
    "in_scope": "ضمن النطاق",
    "in_scope_partial": "ضمن النطاق الجزئي",
    "out_of_scope": "خارج النطاق",
    "third_party": "طرف ثالث",
}

_COVERAGE_STATUS_AR: Dict[str, str] = {
    "complete": "تغطية مكتملة",
    "partial_coverage": "تغطية جزئية",
    "incomplete": "تغطية غير مكتملة",
    "not_started": "لم يبدأ",
    "zero_findings_completed_scan": "فحص مكتمل بدون نتائج مرصودة",
    "zero_findings_incomplete_scan": "فحص غير مكتمل بدون نتائج",
    "zero_findings_failed_scan": "فحص متعثر بدون نتائج",
    "zero_findings_no_vuln_scanner": "بدون تشغيل ماسح ثغرات",
}

_EXECUTION_ENV_AR: Dict[str, str] = {
    "production": "بيئة إنتاجية",
    "isolated_dev_test": "بيئة اختبار معزولة",
    "external_synthetic_test": "بيئة اختبار اصطناعي خارجي",
}

_EVIDENCE_TYPE_AR: Dict[str, str] = {
    "scanner_output": "مخرجات أداة الفحص",
    "http_exchange": "تبادل HTTP",
    "http_response": "استجابة HTTP",
    "http_request": "طلب HTTP",
    "raw_artifact": "مخرج فحص خام",
}

_KNOWLEDGE_TYPE_AR: Dict[str, str] = {
    "project_kb": "قاعدة معرفة المشروع (PKB)",
    "security_kb": "قاعدة المعرفة الأمنية (SKB)",
}


def label_scope_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _SCOPE_STATUS_AR.get(low, val)
    return low.replace("_", " ").title()


def label_coverage_status(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _COVERAGE_STATUS_AR.get(low, val)
    return low.replace("_", " ").title()


def label_execution_env(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _EXECUTION_ENV_AR.get(low, val)
    return low.replace("_", " ").title()


def label_evidence_type(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _EVIDENCE_TYPE_AR.get(low, val)
    return low.replace("_", " ").title()


def label_knowledge_type(val: str, lang: ReportLanguage) -> str:
    low = (val or "").strip().lower()
    if lang == "ar":
        return _KNOWLEDGE_TYPE_AR.get(low, val)
    return "Project KB" if low == "project_kb" else ("Security KB" if low == "security_kb" else val)


def localize_text(text: str, lang: ReportLanguage) -> str:
    """
    Deterministically localizes standard English security-analysis/disclosure prose to Arabic
    when `lang == 'ar'`, without external calls or semantic alteration.
    Already-Arabic text and `lang == 'en'` pass through untouched.
    """
    if not text or lang != "ar":
        return text
    stripped = text.strip()
    if stripped in _EXACT_PHRASES_AR:
        return _EXACT_PHRASES_AR[stripped]
    # If already predominantly Arabic, keep verbatim
    ar_chars = len(_ARABIC_CHAR_RE.findall(stripped))
    if ar_chars >= max(8, int(len(stripped) * 0.25)):
        return stripped
    for pattern, repl in _FULL_SENTENCE_PATTERNS_AR:
        m = pattern.match(stripped)
        if m is not None:
            return pattern.sub(repl, stripped)
    return stripped


def has_arabic_content(text: str) -> bool:
    return bool(_ARABIC_CHAR_RE.search(text or ""))


def _extract_tokens(pattern: str, text: str) -> List[str]:
    return list(dict.fromkeys(re.findall(pattern, text or "")))


def _format_id_list_ar(ids: Sequence[str]) -> str:
    clean = [x for x in dict.fromkeys(ids) if x]
    return "، ".join(clean)


def _localize_csp_directives(text: str) -> Tuple[List[str], List[str]]:
    known = ("script-src", "object-src", "default-src", "frame-ancestors", "base-uri", "form-action", "style-src", "img-src", "connect-src")
    low = text.lower()
    permissive: List[str] = []
    missing: List[str] = []
    m_perm = re.search(r"(?:permissive|unsafe|overly permissive|restricting|restrict)\s+([^.;]+?)(?:\s+(?:values|directives|alongside|combined|and explicitly|to explicitly)|[.;]|$)", low)
    if m_perm:
        seg = m_perm.group(1)
        permissive = [d for d in known if d in seg]
    m_miss = re.search(r"(?:missing|absent|defining|define explicit)\s+([^.;]+?)(?:\s+(?:directives|attributes|aligned)|[.;]|$)", low)
    if m_miss:
        seg = m_miss.group(1)
        missing = [d for d in known if d in seg and d not in permissive]
    return permissive, missing


def _localize_step_ar(step: str) -> Tuple[str, bool]:
    """Deterministically localizes known structured remediation steps to fluent Arabic (never partial word-surgery)."""
    s = (step or "").strip()
    if not s:
        return s, True
    if s in _EXACT_PHRASES_AR:
        return _EXACT_PHRASES_AR[s], True
    if len(_ARABIC_CHAR_RE.findall(s)) >= max(8, int(len(s) * 0.25)):
        return s, True

    low = s.lower()
    urls = _extract_tokens(r"https?://[^\s,;)']+", s)
    url_suffix = f" ({'، '.join(urls)})" if urls else ""
    host_note = " على منصة الاستضافة Vercel" if "vercel" in low else ""

    if "inspect" in low and "content-security-policy" in low and "header" in low:
        return (
            f"مراجعة ترويسة الاستجابة الكاملة Content-Security-Policy الصادرة عن الخدمة المتأثرة{url_suffix}{host_note} لتحديد جميع التوجيهات الفعلية الحالية.",
            True,
        )
    if ("restrict" in low or "tighten" in low) and any(d in low for d in ("default-src", "script-src", "object-src")):
        dirs = [d for d in ("default-src", "script-src", "object-src") if d in low]
        dir_str = " و".join(dirs) if dirs else "default-src وscript-src وobject-src"
        obj_note = " مع ضبط object-src على 'none' عند عدم الحاجة إلى إضافات (Plugins)" if "object-src" in low and "none" in low else ""
        return (
            f"تقييد توجيهات {dir_str} بحيث تقتصر على المصادر الموثوقة صراحةً أو باستخدام Nonces/Hashes{obj_note}.",
            True,
        )
    if ("define" in low or "add" in low or "configure" in low) and any(d in low for d in ("frame-ancestors", "base-uri", "form-action")):
        dirs = [d for d in ("frame-ancestors", "base-uri", "form-action") if d in low]
        dir_str = " و".join(dirs)
        recap_note = " مع مراعاة متطلبات reCAPTCHA واعتماديات التطبيق المشروعة" if "recaptcha" in low else " بما يتوافق مع متطلبات التطبيق"
        return (
            f"تعريف توجيهات {dir_str} بصورة صريحة{recap_note}.",
            True,
        )
    if "report-only" in low and ("validate" in low or "test" in low or "enforcing" in low or "enforce" in low):
        return (
            "اختبار السياسة المحدثة أولًا بوضع Content-Security-Policy-Report-Only قبل التفعيل الإلزامي في الإنتاج لتفادي أي تعطل وظيفي.",
            True,
        )
    return s, False


def localize_claim_presentation(
    *,
    statement: str,
    claim_type: str,
    priority_rationale: Optional[str],
    remediation_steps: Sequence[str],
    subject_refs: Sequence[str],
    asset_aliases: Sequence[str],
    remediation_priority: Optional[str],
    lang: ReportLanguage,
) -> Tuple[str, Optional[str], Tuple[str, ...], str]:
    """
    Separate presentation-layer localization for accepted `SecurityClaim` items.

    Guarantees:
    - Original accepted claim text & SHA-256 hashes are NEVER mutated.
    - When `lang == 'en'` or text is already Arabic -> returns verbatim with status `'native'`.
    - When `lang == 'ar'` -> applies lossless structured Arabic rendering for recognized
      security patterns (preserving exact IDs, directives, OWASP/CWE codes, tool & tech names).
    - For unrecognized arbitrary free-form English AI prose -> preserves original text verbatim
      with status `'original_preserved'` (ZERO scattered word-substitution, ZERO fake translation,
      ZERO unauthorized external API calls).
    """
    if lang != "ar":
        return statement, priority_rationale, tuple(remediation_steps), "native"

    s = (statement or "").strip()
    ar_chars = len(_ARABIC_CHAR_RE.findall(s))
    if ar_chars >= max(8, int(len(s) * 0.25)):
        return s, priority_rationale, tuple(remediation_steps), "native"

    # Try exact / full-sentence first
    loc_exact = localize_text(s, "ar")
    if loc_exact != s:
        loc_steps: List[str] = []
        for stp in remediation_steps:
            t_stp, _ = _localize_step_ar(stp)
            loc_steps.append(t_stp)
        loc_rat = localize_text(priority_rationale, "ar") if priority_rationale else None
        return loc_exact, loc_rat, tuple(loc_steps), "deterministic_arabic"

    low = s.lower()
    findings_mentioned = [x for x in dict.fromkeys((*subject_refs, *_extract_tokens(r"\bF_\d{4,}\b", s))) if x.startswith("F_")]
    assets_mentioned = [x for x in dict.fromkeys((*asset_aliases, *subject_refs, *_extract_tokens(r"\bA_\d{4,}\b", s))) if x.startswith("A_")]
    erefs = _extract_tokens(r"\bEREF_\d{4,}\b", s)
    owasp_refs = _extract_tokens(r"\b(?:A\d{2}:\d{4}|API\d+:\d{4})-[A-Za-z][A-Za-z0-9 /&-]*?(?=(?:\s+and\s+|\s*/\s*|\s*\)|\s*\.|\s*,|$))", s)
    urls = _extract_tokens(r"https?://[^\s,;)']+", s)
    permissive_dirs, missing_dirs = _localize_csp_directives(s)

    f_part = f"للنتائج ({_format_id_list_ar(findings_mentioned)})" if len(findings_mentioned) > 1 else (f"للنتيجة {findings_mentioned[0]}" if findings_mentioned else "")
    a_part = f"على الأصول ({_format_id_list_ar(assets_mentioned)})" if len(assets_mentioned) > 1 else (f"على الأصل {assets_mentioned[0]}" if assets_mentioned else "")
    u_part = f" ({'، '.join(urls)})" if urls else ""
    target_ctx = " ".join(x for x in (f_part, a_part) if x) + u_part

    is_csp = (
        "content security policy" in low
        or "content-security-policy" in low
        or "csp " in low
        or "(csp)" in low
        or ("script-src" in low and ("object-src" in low or "default-src" in low or "frame-ancestors" in low))
    )

    translated_stmt: Optional[str] = None
    if is_csp:
        perm_txt = f"قيم متساهلة لتوجيهات ({'، '.join(permissive_dirs)})" if permissive_dirs else "قيم متساهلة لبعض توجيهات السياسة"
        miss_txt = f"مع غياب توجيهات ({'، '.join(missing_dirs)})" if missing_dirs else ""
        owasp_txt = f" ويربط المرجع {_format_id_list_ar(erefs)} هذه المشكلة بتصنيف OWASP ({'، '.join(owasp_refs)})." if owasp_refs else ""

        if claim_type in ("finding_analysis", "evidence_interpretation"):
            tool_txt = "Wapiti DAST" if "wapiti" in low else "أداة الفحص"
            sev_txt = label_severity("medium", "ar") if "medium" in low else ""
            sev_clause = f" بشدة مرصودة ({sev_txt})" if sev_txt else ""
            translated_stmt = (
                f"رصدت أداة {tool_txt} {target_ctx}{sev_clause} ملاحظة سوء تهيئة سياسة أمان المحتوى "
                f"(Content Security Policy — CSP)، حيث أشارت الأدلة إلى {perm_txt} {miss_txt}."
                f"{owasp_txt}"
            ).replace(" .", ".").replace("  ", " ").strip()
        elif claim_type == "potential_impact":
            translated_stmt = (
                f"استنادًا إلى الملاحظات المرصودة {target_ctx}، قد يؤدي التساهل في توجيهات "
                f"({'، '.join(permissive_dirs) if permissive_dirs else 'CSP'}) إلى جانب غياب توجيهات "
                f"({'، '.join(missing_dirs) if missing_dirs else 'التقييد التكميلية'}) إلى إضعاف طبقة الدفاع بالعمق "
                "على مستوى المتصفح (Browser Defense-in-Depth) ضد تنفيذ السكربتات غير المصرح بها، وتحميل الإضافات، "
                "والتضمين داخل إطارات غير موثوقة (Framing)، وتغيير Base URI، وإرسال النماذج إلى وجهات غير مقصودة عند وجود نقاط ضعف أخرى."
            ).replace("  ", " ").strip()
        elif claim_type == "risk_interpretation" and "wapiti" in low and "medium" in low and "cvss" in low:
            translated_stmt = (
                f"يبقى تفسير المخاطر {target_ctx} مقيدًا بحدود الفحص الخارجي الآلي: صنّفت أداة Wapiti الملاحظة بشدة متوسطة (Medium) "
                "دون توفر درجة CVSS رسمية، وتُعد مشكلات تهيئة CSP ضعفًا في طبقة الدفاع بالعمق وليست ناقل استغلال مستقل بذاته. "
                "كما أن شروط الاستغلال المسبقة — مثل وجود نقطة حقن طرفية (Client-Side Injection) أو تفاعل مستخدم أو نماذج حساسة — "
                "غير معروفة من أدلة الفحص الخارجي الحالية."
            ).replace("  ", " ").strip()
        elif claim_type == "remediation_recommendation":
            translated_stmt = (
                f"لمعالجة سوء تهيئة سياسة أمان المحتوى (CSP) المرصود {target_ctx}، يُوصى بتشديد ترويسة الاستجابة "
                f"Content-Security-Policy عبر تقييد توجيهات ({'، '.join(permissive_dirs) if permissive_dirs else 'script-src، object-src، default-src'}) "
                f"وتعريف توجيهات ({'، '.join(missing_dirs) if missing_dirs else 'frame-ancestors، base-uri، form-action'}) بصورة صريحة."
            ).replace("  ", " ").strip()
        elif claim_type == "remediation_priority" and "medium" in low and "cvss" in low and ("without" in low or "unavailable" in low):
            prio_lbl = label_priority(remediation_priority or "medium", "ar")
            translated_stmt = (
                f"تُقيَّم أولوية المعالجة {target_ctx} بدرجة ({prio_lbl})، استنادًا إلى الشدة المتوسطة المرصودة بأداة الفحص "
                "لسوء تهيئة سياسة أمان المحتوى (CSP) على خدمة HTTPS مكشوفة خارجيًا، مع عدم توفر مؤشرات CVSS أو CISA KEV رسمية."
            ).replace("  ", " ").strip()

    # Translate priority_rationale cleanly if it matches known pattern
    translated_rat = priority_rationale
    if priority_rationale:
        rlow = priority_rationale.lower()
        if is_csp and "wapiti" in rlow and "medium" in rlow and ("defense-in-depth" in rlow or "cvss" in rlow):
            owasp_r = _extract_tokens(r"\b(?:A\d{2}:\d{4}|API\d+:\d{4})-[A-Za-z][A-Za-z0-9 /&-]*?(?=(?:\s*/\s*|\s*\)|\s*\.|\s*,|$))", priority_rationale)
            owasp_clause = f" ({' / '.join(owasp_r)})" if owasp_r else ""
            translated_rat = (
                f"صنّفت أداة Wapiti الملاحظة بشدة متوسطة (Medium) على خدمة ويب مكشوفة للإنترنت{owasp_clause}، "
                "بينما تظل مؤشرات CVSS وEPSS وKEV غير متوفرة أو غير منطبقة، وتُعد مشكلة CSP ضعفًا في طبقة الدفاع بالعمق وليست اختراقًا مباشرًا عن بُعد."
            )
        else:
            translated_rat = localize_text(priority_rationale, "ar")

    # Translate remediation steps deterministically
    loc_steps_out: List[str] = []
    all_steps_ok = True
    for stp in remediation_steps:
        t_stp, ok = _localize_step_ar(stp)
        loc_steps_out.append(t_stp)
        if not ok:
            all_steps_ok = False

    # Also handle asset_analysis & coverage_observation & security_posture_assessment deterministically
    if translated_stmt is None and claim_type == "asset_analysis" and assets_mentioned:
        techs = [t for t in ("Vercel", "HSTS", "reCAPTCHA", "Cloudflare", "Nginx", "Apache", "React", "Next.js") if t.lower() in low]
        tech_clause = f" مع رصد التقنيات ({'، '.join(techs)})" if techs else ""
        if "no finding" in low or "0 finding" in low or "no scanner-reported" in low or "without finding" in low or "no security finding" in low:
            translated_stmt = (
                f"الأصل {_format_id_list_ar(assets_mentioned)}{u_part} خدمة ويب ضمن النطاق{tech_clause}، ولم تُسجّل عليه نتائج أمنية في مخرجات أداة الفحص الحالية، "
                "مع ملاحظة أن عدم رصد نتائج لا يثبت خلو الأصل من نقاط الضعف."
            )
        elif "csp" in low or "finding" in low:
            translated_stmt = (
                f"الأصل {_format_id_list_ar(assets_mentioned)}{u_part} خدمة ويب مكشوفة خارجيًا{tech_clause}، وترتبط به ملاحظات أمنية مرصودة ({_format_id_list_ar(findings_mentioned) or 'ضمن النطاق'}) تتطلب المراجعة والمعالجة."
            )

    if translated_stmt is None and claim_type == "coverage_observation":
        if "wapiti" in low and ("only" in low or "absent" in low or "missing" in low or "not recorded" in low):
            translated_stmt = (
                "يُسجّل سجل تنفيذ الأدوات (tool_executions) أداة Wapiti فقط، بينما تغيب سجلات أدوات المراحل الأخرى في سلسلة الفحص، "
                "مما يقيّد إمكانية التحقق الكامل من تغطية بقية أدوات الفحص انطلاقًا من هذه اللقطة وحدها."
            )
        elif "waf" in low and ("null" in low or "absent" in low or "unknown" in low or "not collected" in low):
            translated_stmt = (
                "لا تتوفر بيانات قياس جدار حماية تطبيقات الويب (WAF) في لقطة الفحص، مما يحدّ من الرؤية حول أثر الترشيح الطرفي على نتائج الفحص."
            )
        elif "cvss" in low and ("unavailable" in low or "0.0" in low or "without" in low):
            translated_stmt = (
                "لا تتوفر درجات CVSS رسمية للثغرات المرصودة في مراجع الإثراء الحالية، وتبقى قيمها غير متوفرة دون تحويلها إلى 0.0."
            )

    if translated_stmt is not None:
        status = "deterministic_arabic" if all_steps_ok else "original_preserved"
        return translated_stmt, translated_rat, tuple(loc_steps_out), status

    return s, translated_rat, tuple(loc_steps_out), "original_preserved"


def classify_and_localize_limitation(text: str, lang: ReportLanguage) -> Tuple[str, str, str]:
    """
    Semantically classifies a limitation/uncertainty/missing-info string into:
      (scope, canonical_key, clean_localized_text)
    where scope in {'scan_wide', 'finding_specific', 'batch_scoped'}.
    Prevents 50+ repetitive variations of the same concept AND prevents batch-scoped
    observations from being presented as scan-wide absence of evidence.
    """
    raw = (text or "").strip()
    low = raw.lower()
    is_ar = lang == "ar"

    # 1. Batch-scoped empty evidence/enrichment/findings notes (MUST NOT become a scan-wide limitation!)
    if (
        "in this batch" in low
        or "within this batch" in low
        or "for this batch" in low
        or "from this batch" in low
        or "this batch contains no" in low
        or "this coverage batch" in low
        or "coverage-only batch" in low
        or "batch payload" in low
        or "scan_coverage_assessment batch" in low
        or "batch evidence and findings arrays are empty" in low
    ) and (
        "evidence" in low
        or "ev_" in low
        or "a_" in low
        or "enrichment_references" in low
        or "findings arrays" in low
        or "finding" in low
    ):
        assets = _extract_tokens(r"\bA_\d{4,}\b", raw)
        key = "batch_scoped_no_evidence_for_assets"
        if is_ar:
            a_str = f" ({'، '.join(assets)})" if assets else ""
            msg = (
                f"ملاحظة خاصة بدفعة التحليل: لم تتضمن دفعة جرد الأصول/التغطية مقتطفات أدلة مباشرة (EV_*) أو مراجع إثراء للأصول غير المصابة بنتائج{a_str}؛ "
                "وتخص هذه الملاحظة تلك الدفعة فقط ولا تعني غياب الأدلة على مستوى الفحص الكامل."
            )
        else:
            a_str = f" ({', '.join(assets)})" if assets else ""
            msg = (
                f"Batch-scoped note: The asset/coverage inventory batch did not include direct evidence excerpts (EV_*) or enrichment references for non-finding assets{a_str}; "
                "this applies strictly to that batch and does not imply absence of evidence across the full scan."
            )
        return "batch_scoped", key, msg

    # 2. Truncated evidence excerpts / untruncated full CSP response headers not available
    if ("truncat" in low and ("evidence" in low or "excerpt" in low or "ev_" in low or "header" in low)) or (
        "untruncated" in low and "response header" in low
    ):
        return (
            "scan_wide",
            "truncated_evidence_excerpts",
            (
                "تم اقتطاع مقتطفات الأدلة الداعمة عند مرحلة جمع/استحواذ البيانات (Collection-Time Truncation) دون توفر ترويسات استجابة HTTP الكاملة؛ يجب مراجعة الاستجابات الكاملة عند التحقق الهندسي."
                if is_ar
                else "Supporting evidence excerpts were truncated at scan collection time and full untruncated HTTP response headers are unavailable; analysts should inspect full HTTP responses during verification."
            ),
        )

    # 2b. Request-only / curl-only scanner evidence excerpts omitting HTTP response status, headers, or bodies
    if (
        "response body" in low
        or "response bodies" in low
        or "response payload" in low
        or "curl request" in low
        or "curl get request" in low
        or "request commands only" in low
        or "response content is missing" in low
    ) and (
        "omit" in low
        or "without" in low
        or "does not include" in low
        or "lacks" in low
        or "absent" in low
        or "missing" in low
        or low.startswith("http response status codes")
    ):
        return (
            "scan_wide",
            "evidence_omits_http_response_body",
            (
                "توثّق بعض مقتطفات الأدلة أوامر طلب الفحص (مثل curl) دون تضمين رموز حالة استجابة HTTP أو ترويساتها أو محتوى الاستجابة؛ لذا يلزم فحص الاستجابات الفعلية يدويًا قبل الجزم بانكشاف بيانات حساسة."
                if is_ar
                else "Recorded scanner evidence excerpts capture request commands without full HTTP response status codes, headers, or bodies; manual inspection of live HTTP responses is required before confirming sensitive exposure."
            ),
        )

    # 3. Automated black-box scan / open template signature observations / no exploitation proof
    if (
        ("black-box" in low or "black box" in low or "automated" in low)
        and ("exploit" in low or "confirm" in low or "review" in low or "observation" in low or "passive" in low)
    ) or ("do not prove active exploitation" in low) or ("does not prove" in low and "exploit" in low) or (
        ("template signature observation" in low or "template observations" in low or "verification_status" in low)
        and ("open" in low or "manual" in low or "proof" in low or "false positive" in low)
    ) or (
        "scan completion" in low and ("does not establish" in low or "absence of" in low)
    ) or (
        "custom business logic" in low and "zero-day" in low
    ):
        return (
            "scan_wide",
            "automated_blackbox_no_exploit_proof",
            (
                "تعكس نتائج الفحص ملاحظات فحص خارجي آلي (Black-Box DAST) فقط ولا تثبت القابلية الفعلية للاستغلال، لذا تتطلب مراجعة وتحققًا يدويًا من محلل أمني."
                if is_ar
                else "Findings reflect automated external black-box scanner observations only and do not prove active exploitability; manual analyst verification is required."
            ),
        )

    # 4. Unavailable CVSS / Unmapped CWE / Not-Applicable CVE-EPSS-KEV
    if ("cvss" in low or "cwe" in low or "epss" in low or "kev" in low) and (
        "unavailable" in low
        or "unmapped" in low
        or "not_applicable" in low
        or "not applicable" in low
        or "no official" in low
        or "0.0 percent" in low
        or "no published" in low
        or "lack published" in low
        or "lack official" in low
        or "missing" in low
        or low.startswith("official cvss score")
        or low.startswith("official published cvss score")
    ):
        return (
            "scan_wide",
            "unavailable_cvss_cwe_metrics",
            (
                "لا تتوفر درجات CVSS رسمية للثغرات المرصودة (وتظل غير متوفرة دون تحويلها إلى 0.0)، بينما يكون ربط CWE غير مصنف (UNMAPPED) ومؤشرات CVE وEPSS وKEV غير منطبقة على مشكلات التهيئة؛ لذا يعتمد الترتيب الأولي على شدة أداة الفحص."
                if is_ar
                else "Official CVSS scores are unavailable for the observed configuration findings (never coerced to 0.0), CWE remains unmapped, and CVE/EPSS/KEV are not applicable; prioritization therefore relies on scanner severity and configuration scope."
            ),
        )

    # 5. Business criticality / internal server configuration / application context not collected
    if (
        "business criticality" in low
        or "server-side" in low
        or "internal source code" in low
        or "internal application" in low
        or "internal routes" in low
        or "server configurations were not observed" in low
        or "compensating" in low
        or "application behavior" in low
        or "application context" in low
    ):
        return (
            "scan_wide",
            "internal_context_and_business_criticality_uncollected",
            (
                "لم يتم جمع بيانات الأهمية المؤسسية للأصول (Business Criticality) أو الشيفرة المصدرية أو المسارات وإعدادات الخادم الداخلية أو الضوابط التعويضية ضمن نطاق هذا الفحص الخارجي."
                if is_ar
                else "Asset business criticality, internal source code, internal routes, server-side configuration, and compensating application controls were not collected in this external scan."
            ),
        )

    # 5b. Full HTTP response headers / redirect targets / protocol behavior not provided in payload
    if "not provided in this payload" in low and (
        "response header" in low
        or "redirect" in low
        or "protocol" in low
        or "http response" in low
        or "form exposure" in low
        or "form behavior" in low
    ):
        return (
            "scan_wide",
            "http_response_headers_and_redirects_uncollected",
            (
                "لم تتضمن حزمة الفحص ترويسات استجابة HTTP الكاملة أو وجهات إعادة التوجيه (مثل HTTP 308) أو تفاصيل سلوك البروتوكول والنماذج لجميع الأصول."
                if is_ar
                else "Full HTTP response headers, redirect destinations (e.g., HTTP 308), protocol handling details, and application form/endpoint telemetry were not included in the scan payload."
            ),
        )

    # 5c. Independent single-tool scan scope (MUST precede partial sequential tool disclosure!)
    if (
        "independent single-tool" in low
        or "independent_single_tool_scope" in low
        or ("independent" in low and ("mode" in low or "single-tool" in low or "standalone" in low))
        or ("unexecuted" in low and ("sequential tools" in low or "standalone" in low or "subfinder" in low))
    ):
        tool_match = re.search(r"independent(?:\s+single-tool)?\s+mode\s*\(([A-Za-z0-9_.-]+)\)", raw, re.I)
        tool_suffix_ar = f" ({tool_match.group(1)})" if tool_match else ""
        tool_suffix_en = f" ({tool_match.group(1)})" if tool_match else ""
        return (
            "scan_wide",
            "independent_single_tool_scope",
            (
                f"نُفّذ الفحص في وضع الفحص المستقل لأداة واحدة{tool_suffix_ar}؛ لم تُشغّل مراحل الاستطلاع المتسلسلة أو أدوات الفحص الأخرى عمدًا، وتقتصر التغطية على نطاق هذه الأداة فقط."
                if is_ar
                else f"Scan executed in independent single-tool mode{tool_suffix_en}; multi-stage sequential discovery and other scanner stages were intentionally not executed, so coverage is bounded to this tool only."
            ),
        )

    # 6. Partial tool_executions (only wapiti / missing upstream pipeline tool logs)
    if ("tool_executions" in low or "pipeline tool" in low or "upstream" in low) and (
        "wapiti" in low or "not recorded" in low or "absent" in low or "missing" in low or "cannot be verified" in low
    ):
        return (
            "scan_wide",
            "partial_tool_execution_records",
            (
                "يتضمن سجل تنفيذ الأدوات (tool_executions) في هذه اللقطة مخرجات محدودة فقط (مثل Wapiti)، ولا تتوفر سجلات تنفيذ مكتملة لبقية أدوات سلسلة الفحص للتحقق من اكتمال جميع المراحل."
                if is_ar
                else "Tool execution logs in this snapshot record only a subset of pipeline tools (e.g., Wapiti); execution telemetry for upstream discovery/scanning stages is absent and cannot be verified from this snapshot alone."
            ),
        )

    # 7. WAF telemetry null / unavailable
    if "waf" in low and ("null" in low or "unavailable" in low or "absent" in low or "unknown" in low or "not collected" in low or "visibility" in low):
        return (
            "scan_wide",
            "waf_telemetry_unavailable",
            (
                "بيانات جدار حماية تطبيقات الويب (WAF Presence / Provider / Bypass) غير متوفرة في اللقطة، مما يحدّ من تقييم أثر الترشيح الطرفي على نتائج الفحص."
                if is_ar
                else "WAF telemetry (presence, provider, and bypass status) is unavailable in this snapshot, limiting visibility into edge filtering effects."
            ),
        )

    # 8. OWASP taxonomy mapping alone does not prove target impact
    if "owasp" in low and ("taxonomy" in low or "classification" in low) and ("impact" in low or "not establish" in low):
        return (
            "scan_wide",
            "owasp_taxonomy_not_target_impact",
            (
                "يمثل ربط OWASP تصنيفًا مرجعيًا لنوع الضعف فقط، ولا يُعد بحد ذاته دليلًا على وقوع تأثير فعلي على الهدف."
                if is_ar
                else "OWASP taxonomy mapping classifies weakness category only and does not by itself establish actual target impact."
            ),
        )

    # 9. Technology detection count vs asset metadata
    if "technology_detection_count" in low and ("0" in low or "zero" in low):
        return (
            "scan_wide",
            "tech_detection_vs_asset_metadata",
            (
                "تظهر التقنيات المكتشفة ضمن بيانات الأصول (Assets Metadata) بينما عدد نتائج فئة technology_detection المنفصلة يساوي 0."
                if is_ar
                else "Detected technologies are recorded on asset metadata records while standalone technology_detection findings count is 0."
            ),
        )

    # 9b. Unpopulated asset service/technology metadata (when probing/fingerprinting stages did not populate webserver/ports/tech)
    if (
        "webserver" in low
        or "open_ports" in low
        or "open ports" in low
        or "technology stack metadata" in low
        or "web server software" in low
    ) and (
        "null" in low
        or "empty" in low
        or "unknown" in low
        or "unpopulated" in low
        or low.startswith("webserver, open ports")
    ):
        return (
            "scan_wide",
            "unpopulated_asset_service_metadata",
            (
                "بيانات تعريف الخدمة على الأصول (نوع خادم الويب والمنافذ المفتوحة وحزمة التقنيات) غير مأهولة في لقطة الفحص هذه لعدم تشغيل مراحل البصمة التقنية."
                if is_ar
                else "Asset service metadata fields (webserver, open ports, HTTP status code, and technology stack) are unpopulated in this scan snapshot because service fingerprinting stages were not executed."
            ),
        )

    # 10. Specific CSP allowlist tailoring (finding-specific!)
    if ("allowlist" in low or "front-end assets" in low or "compatibility" in low) and (
        "directive" in low or "recaptcha" in low or "vercel" in low or "enforcement" in low or "policy" in low
    ):
        return (
            "finding_specific",
            "csp_allowlist_tailoring_required",
            (
                "يجب تخصيص قوائم السماح في توجيهات CSP بما يتوافق مع اعتماديات التطبيق المشروعة (مثل reCAPTCHA واستضافة Vercel) واختبارها قبل التفعيل الإلزامي."
                if is_ar
                else "CSP directive allowlists must be tailored to legitimate application dependencies (e.g., reCAPTCHA on Vercel hosting) and validated in report-only mode before enforcement."
            ),
        )

    # 11. Mandatory SKB pending human signoff
    if "skb" in low and ("human signoff" in low or "pending" in low or "excluded" in low):
        return "scan_wide", "skb_pending_signoff", localize_text(raw, lang)

    # Default: localize if exact match exists, classify as finding_specific if it references F_xxxx / EV_xxxx / EREF_xxxx
    loc = localize_text(raw, lang)
    scope = "finding_specific" if re.search(r"\b(?:F|EV|EREF)_\d{4,}\b", raw) else "scan_wide"
    norm_key = "other:" + re.sub(r"[^a-z0-9]+", "_", low)[:64]
    return scope, norm_key, loc
