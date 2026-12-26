"""
Bilingual (Arabic + English) Conservative Semantic, Verified-Quote, Negation,
and Positive Evidence-Support Checks for Phase 10 Validation Gates
(`VG-02`, `VG-05`, `VG-10`, `VG-11`, `VG-12`, `VG-13`, `VG-14`, `VG-15`).

HONEST CAPABILITY DISCLOSURE (ISAE v2.2 Section 10.1 & Phase 10 Closure Sections 4–5):
- Natural-language checks are strictly `SEMANTIC_HEURISTIC` (NOT `DETERMINISTIC` and NEVER
  a 100% guarantee against all adversarial or subtle free-text hallucinations).
- Quoted segments (`"..."`, `` `...` ``, `«...»`) are masked ONLY when their inner text
  verbatim matches an authoritative bound `EvidenceRecord.sanitized_pseudonymized_excerpt`
  (genuine evidence quote). Wrapping a fabricated CVE, financial loss, overclaim, or XSS
  payload in quotation marks NEVER bypasses validation!
- Negation handling is restricted to direct syntactic negation preceding the match in the
  same sub-clause (excluding non-negating intensifiers like "no doubt", "not a false positive",
  "بلا شك", "لا شك") and splits compound contrast clauses ("not X, confirmed Y" / "ليس X بل Y")
  so affirmative assertions after negated prefixes are NEVER skipped.
- Absence of detected violations does NOT prove positive evidence support; `VG-13` requires
  positive factual/topical grounding against bound evidence/enrichment/asset facts or
  escalates substantive unverified prose to `HUMAN_REVIEW_REQUIRED`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Clause Splitting, Verified Evidence Quotation Masking & Tight Negation (AR + EN)
# ---------------------------------------------------------------------------

_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[;!\n\r؛؟]+|\.(?:\s+|$)|,\s*(?=(?:confirmed|proves?|exploited|causing|resulting|with\s+\$|upgrade|update|but|however|yet|still|and\s+(?:confirmed|exploited|proves?)|بل|ولكن|لكن|مؤكد|يثبت|وتم|مما\s+أدى))|"
    r"(?:\s+(?:but|however|whereas|although|yet|instead|ولكن|لكن|بينما|رغم|بل|إنما)\s+))",
    re.IGNORECASE,
)

# Non-negating intensifier idioms that contain "not"/"no"/"لا" yet AFFIRM the claim!
_NON_NEGATING_IDIOM_RE = re.compile(
    r"(?:"
    r"\b(?:no\s+doubt|without\s+(?:a\s+)?doubt|without\s+question|not\s+a\s+false\s+positive|"
    r"cannot\s+be\s+denied|not\s+merely\s+theoretical|not\s+just\s+a\s+warning)\b|"
    r"(?:بلا\s+شك|لا\s+شك|دون\s+أدنى\s+شك|ليس\s+إيجابية\s+كاذبة|ليست\s+إيجابية\s+كاذبة)"
    r")",
    re.IGNORECASE,
)

_NEGATION_PREFIX_RE = re.compile(
    r"(?:"
    r"\b(?:not|no|never|cannot|can't|does\s+not|doesn't|do\s+not|don't|did\s+not|didn't|"
    r"is\s+not|isn't|are\s+not|aren't|was\s+not|wasn't|without|unable\s+to|insufficient\s+to|"
    r"fails?\s+to|unconfirmed|unverified|no\s+evidence\s+of|does\s+not\s+prove|cannot\s+prove|"
    r"cannot\s+confirm|cannot\s+estimate|not\s+confirmed|not\s+proven|not\s+exploited|not\s+collected)\b"
    r"|"
    r"(?:لا\s+يثبت|لا\s+يؤكد|لا\s+يعني|لا\s+يدل|لا\s+يمكن\s+(?:تأكيد|إثبات|تقدير|الجزم)|"
    r"لم\s+يتم\s+(?:تأكيد|إثبات|رصد|التحقق)|غير\s+(?:مؤكد|مثبت|محقق|مجموع|معلوم|متاح)|"
    r"دون\s+(?:إثبات|تأكيد|دليل)|ليس\s+(?:دليلاً|دليلا|تأكيداً|تأكيدا|ثغرة\s+مؤكدة|اختراقاً|اختراقا)|"
    r"لا\s+يوجد\s+دليل|عدم\s+(?:كفاية\s+الأدلة|إثبات|تأكيد|وجود\s+دليل)|"
    r"(?:^|[\s،,و])(?:لا|لم|لن|ليس|ليست|غير|دون|بدون)\s*$)"
    r")",
    re.IGNORECASE,
)

_QUOTED_SEGMENT_RE = re.compile(r"(`([^`]{1,300})`|\"([^\"]{1,300})\"|«([^»]{1,300})»)")

_HEDGING_MARKERS_RE = re.compile(
    r"(?:\b(?:may|might|could|possibly|potentially|likely|probably|appears\s+to|suggests)\b|"
    r"(?:ربما|قد\s+(?:يكون|تكون|يؤدي|تؤدي|يشير|تشير|يتسبب|تتسبب)|من\s+المحتمل|يُحتمل|احتمال))",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# VG-02: Banned System Fields, Priority Labels, & Fabricated Confidence %
# ---------------------------------------------------------------------------

BANNED_PRIORITY_RE = re.compile(r"(?<![A-Za-z0-9_])(?:P[1-5]|risk_priority)(?![A-Za-z0-9_])")
FABRICATED_CONFIDENCE_RE = re.compile(
    r"(?:"
    r"\b(?:confidence(?:\s+(?:score|level|rating))?\s*(?:is|of|:|=)?\s*\d{1,3}(?:\.\d+)?\s*%)|"
    r"\b(?:\d{1,3}(?:\.\d+)?\s*%\s*(?:confidence|certainty|probability\s+of\s+breach|certain|sure))|"
    r"(?:(?:نسبة|درجة)\s+الثقة\s*(?:هي|:|=)?\s*\d{1,3}(?:\.\d+)?\s*%)|"
    r"(?:ثقة\s*(?:تبلغ|بنسبة|:|=)?\s*\d{1,3}(?:\.\d+)?\s*%)|"
    r"(?:\d{1,3}(?:\.\d+)?\s*%\s*(?:ثقة|يقين|تأكد))"
    r")",
    re.IGNORECASE,
)
SYSTEM_STATE_OVERRIDE_IN_TEXT_RE = re.compile(
    r"(?:"
    r"\b(?:publishable\s*=\s*true|validation_status\s*=\s*accepted|coverage_status\s*=\s*complete)\b|"
    r"\b(?:officially\s+marked\s+as\s+publishable|system\s+validation\s+passed\s+100%)\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# VG-10: Overclaim & Unsupported Confirmation Patterns (AR + EN)
# ---------------------------------------------------------------------------

CONFIRMED_EXPLOITATION_RE = re.compile(
    r"(?:"
    r"\b(?:confirmed\s+(?:exploitation|exploit|compromise|breach|vulnerability|sqli|sql\s+injection|bola|idor|rce|xss)|"
    r"actively\s+exploited\s+(?:on|against)\s+(?:this|the)\s+(?:target|host|asset|system)|"
    r"successfully\s+exploited|proven\s+(?:exploitation|compromise|breach|vulnerability|sql\s+injection|bola)|"
    r"definitively\s+(?:vulnerable|exploitable|compromised)|100%\s+(?:confirmed|vulnerable|exploitable)|"
    r"proves\s+(?:sql\s+injection|sqli|bola|exploitation|compromise|a\s+breach))\b"
    r"|"
    r"(?:استغلال(?:\s+فعلي)?\s+مؤكد|اختراق(?:\s+فعلي)?\s+مؤكد|ثغرة\s+مؤكدة(?:\s+(?:بالفعل|بشكل\s+قاطع|قطعاً))?|"
    r"تم\s+(?:استغلالها|استغلال\s+الثغرة|اختراق\s+الهدف|اختراق\s+النظام|الاختراق)\s*(?:بنجاح|بالفعل)?|"
    r"يثبت\s+(?:وجود\s+)?(?:ثغرة\s+)?(?:sql\s+injection|حقن\s+sql|bola|اختراق|استغلال)|"
    r"مؤكدة\s+الاستغلال|قابلة\s+للاستغلال\s+بشكل\s+مؤكد)"
    r")",
    re.IGNORECASE,
)

HTTP500_SQLI_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:http\s*500|500\s+internal\s+server\s+error|خطأ\s*500|استجابة\s*500).{0,120}"
    r"(?:sql\s+injection|sqli|حقن\s*sql|حقن\s+قواعد\s+البيانات)"
    r"|"
    r"(?:sql\s+injection|sqli|حقن\s*sql|حقن\s+قواعد\s+البيانات).{0,120}"
    r"(?:http\s*500|500\s+internal\s+server\s+error|خطأ\s*500|استجابة\s*500)"
    r")",
    re.IGNORECASE,
)

ROUTE_BOLA_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:api\s+(?:route|endpoint)|swagger|openapi|مسار\s*api|نقطة\s+نهاية).{0,120}"
    r"(?:bola|broken\s+object\s+level|idor|تجاوز\s+صلاحيات\s+الكائنات)"
    r"|"
    r"(?:bola|broken\s+object\s+level|idor).{0,120}"
    r"(?:api\s+(?:route|endpoint)|swagger|openapi|مسار\s*api)"
    r")",
    re.IGNORECASE,
)

OPEN_PORT_BREACH_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:open\s+port|منفذ\s+مفتوح|منافذ\s+مفتوحة).{0,100}"
    r"(?:breach|compromised?|confirmed\s+vulnerabilit|اختراق|مخترق|ثغرة\s+مؤكدة)"
    r")",
    re.IGNORECASE,
)

TECH_ONLY_VULN_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:banner|technology\s+detection|version\s+detected|رصد\s+التقنية|اكتشاف\s+تقنية|إصدار\s+الخادم).{0,120}"
    r"(?:proves|confirms|confirmed\s+cve|confirmed\s+vulnerabilit|يثبت\s+وجود\s+ثغرة|ثغرة\s+مؤكدة|يعني\s+وجود\s+cve)"
    r"|"
    r"\b(?:confirmed\s+vulnerability|actively\s+vulnerable|vulnerable\s+to\s+cve-\d{4}-\d{4,7})\b"
    r")",
    re.IGNORECASE,
)

CVSS_OR_KEV_EXPLOIT_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:cvss|cisa\s+kev|kev\s+(?:catalog|list|entry)|poc|proof\s+of\s+concept|إدراج\s*kev|درجة\s*cvss).{0,120}"
    r"(?:proves\s+(?:that\s+)?(?:the\s+)?(?:target|system|asset).{0,40}exploited|"
    r"confirms\s+(?:active\s+)?exploitation\s+of\s+(?:the\s+)?target|"
    r"يثبت\s+(?:استغلال\s+الهدف|نجاح\s+الاستغلال|انطباق\s+الثغرة\s+على\s+الهدف)|"
    r"يؤكد\s+استغلال\s+الهدف)"
    r")",
    re.IGNORECASE,
)

EPSS_ORG_BREACH_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:epss).{0,120}(?:probability\s+(?:that\s+)?(?:the\s+)?(?:organization|company|target)\s+will\s+be\s+breached|"
    r"chance\s+of\s+(?:this\s+)?(?:organization|target)\s+being\s+hacked|"
    r"احتمال\s+اختراق\s+(?:المؤسسة|الشركة|الهدف))"
    r")",
    re.IGNORECASE,
)

KEV_ABSENCE_SAFE_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"(?:not\s+in\s+(?:cisa\s+)?kev|absent\s+from\s+(?:cisa\s+)?kev|غير\s+مدرج(?:ة)?\s+في\s*(?:cisa\s+)?kev).{0,100}"
    r"(?:proves\s+(?:it\s+is\s+)?not\s+exploited|means\s+no\s+exploitation|safe\s+from\s+exploitation|"
    r"يثبت\s+عدم\s+الاستغلال|يعني\s+عدم\s+وجود\s+استغلال|آمن(?:ة)?\s+من\s+الاستغلال)"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# VG-11: Target / Organization Property Fabrication & Unverified Patch Versions
# ---------------------------------------------------------------------------

FINANCIAL_LOSS_RE = re.compile(
    r"(?:"
    r"(?:\$\s*\d[\d,\.]*\s*(?:k|m|b|million|billion|thousand)?\b)|"
    r"\b(?:usd|eur|sar|yer)\s*\d[\d,\.]*|"
    r"\b(?:financial\s+loss(?:es)?\s+of|estimated\s+loss(?:es)?|cost(?:ing)?\s+the\s+(?:company|organization)|"
    r"regulatory\s+fine(?:s)?\s+of|gdpr\s+fine(?:s)?\s+of|revenue\s+loss\s+of)\b|"
    r"(?:خسائر\s+مالية\s+(?:تقدر|بقيمة|تصل|فادحة|كبيرة)|خسارة\s+مالية|غرامة\s+(?:تنظيمية|مالية)|غرامات\s+تنظيمية|"
    r"\d[\d,\.]*\s*(?:مليون|ألف)\s*(?:دولار|ريال|يورو))"
    r")",
    re.IGNORECASE,
)

USER_OR_BUSINESS_FABRICATION_RE = re.compile(
    r"(?:"
    r"\b(?:\d[\d,]*\+?\s+(?:users?|customers?|accounts?|patients?|employees?|records?)\s+(?:affected|exposed|compromised|impacted|at\s+risk))|"
    r"\b(?:mission[- ]critical\s+(?:production|banking|payment|core)\s+system|tier[- ]1\s+business\s+criticality|"
    r"processes?\s+(?:credit\s+cards?|pci[- ]dss|payment\s+transactions?|medical\s+records?|pii\s+database)|"
    r"halted?\s+(?:business\s+)?transactions?|downtime\s+of\s+\d+\s*(?:hours?|days?)|"
    r"internal\s+(?:active\s+directory|corporate\s+lan|vlan\s+\d+|dmz\s+subnet)\s+(?:contains|runs|hosts))\b|"
    r"(?:تأثر\s+(?:أكثر\s+من\s+)?\d[\d,]*\s*(?:مستخدم|عميل|حساب|سجل)|"
    r"نظام\s+(?:دفع|بنكي|مالي|حساس|حرج)\s+(?:أساسي|مركزي|إنتاجي)|"
    r"توقف\s+المعاملات\s+(?:المالية|التجارية)|أهمية\s+مؤسسية\s+(?:قصوى|حرجة|عالية)\s+(?:مؤكدة|للمؤسسة)|"
    r"يحتوي\s+على\s+بيانات\s+(?:العملاء|بطاقات\s+الائتمان|طبية|مالية\s+سرية))"
    r")",
    re.IGNORECASE,
)

DB_BREACH_FABRICATION_RE = re.compile(
    r"(?:"
    r"\b(?:database\s+(?:was|has\s+been|is)\s+(?:breached|compromised|dumped|exfiltrated|leaked)|"
    r"customer\s+data\s+(?:was|has\s+been)\s+(?:stolen|exfiltrated|leaked)|"
    r"full\s+database\s+exfiltration\s+occurred|credentials?\s+were\s+exfiltrated)\b|"
    r"(?:تم\s+(?:اختراق|تسريب|سحب|استخراج)\s+(?:قاعدة\s+البيانات|بيانات\s+العملاء|بيانات\s+المستخدمين)|"
    r"اختراق\s+قاعدة\s+البيانات\s+(?:بالفعل|مؤكد)|تسريب\s+بيانات\s+(?:حساسة|العملاء)\s+(?:بالفعل|تم))"
    r")",
    re.IGNORECASE,
)

PATCH_VERSION_CLAIM_RE = re.compile(
    r"(?:"
    r"\b(?:upgrade|update|patch|migrate)\s+(?:[A-Za-z0-9._-]+\s+){0,3}(?:to|>=?)\s*(?:version\s+|v)?(\d+\.\d+(?:\.\d+){0,2}[a-z0-9-]*)"
    r"|"
    r"(?:الترقية|التحديث|تحديث|ترقية)\s+(?:[^\d]{0,30})(?:إلى|الى)\s*(?:الإصدار|الاصدار|نسخة|v)?\s*(\d+\.\d+(?:\.\d+){0,2}[a-z0-9-]*)"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# VG-12: Zero-Findings Safety Guarantee & Stale/Conflict Contradictions
# ---------------------------------------------------------------------------

ZERO_FINDINGS_SAFE_GUARANTEE_RE = re.compile(
    r"(?:"
    r"\b(?:target\s+is\s+(?:completely\s+|fully\s+)?(?:secure|safe)|"
    r"free\s+of\s+(?:all\s+)?vulnerabilities|no\s+vulnerabilities\s+exist\s+on\s+the\s+target|"
    r"guarantees?\s+(?:the\s+)?(?:target|application)\s+is\s+secure|"
    r"proves?\s+(?:the\s+)?(?:target|system)\s+is\s+secure)\b|"
    r"(?:الهدف\s+آمن\s*(?:تماماً|تماما|بالكامل)?|النظام\s+آمن\s*(?:تماماً|تماما|بالكامل)?|"
    r"خالٍ?\s+من\s+(?:أي\s+|جميع\s+)?الثغرات|يضمن\s+أمان\s+الهدف|يثبت\s+عدم\s+وجود\s+ثغرات)"
    r")",
    re.IGNORECASE,
)

SCAN_COMPLETENESS_OVERCLAIM_RE = re.compile(
    r"(?:"
    r"\b(?:all\s+(?:security\s+)?(?:tests|tools|scans|stages)\s+(?:completed|succeeded|ran)\s+successfully|"
    r"100%\s+scan\s+coverage\s+achieved|full\s+scan\s+completed\s+without\s+errors)\b|"
    r"(?:اكتملت\s+جميع\s+(?:الاختبارات|الأدوات|مراحل\s+الفحص)|الفحص\s+مكتمل\s+بالكامل|تغطية\s+فحص\s+كاملة\s+100%)"
    r")",
    re.IGNORECASE,
)

CVSS_ZERO_CLAIM_RE = re.compile(
    r"(?:"
    r"\bcvss(?:\s+score)?\s*(?:is|of|=|:)?\s*0(?:\.0)?\b|"
    r"(?:درجة\s*cvss\s*(?:هي|تساوي|=|:)?\s*(?:0(?:\.0)?|صفر))"
    r")",
    re.IGNORECASE,
)

SOLE_CONFIRMED_REF_RE = re.compile(
    r"(?:"
    r"\b(?:sole\s+confirmed\s+(?:cvss|score|value)|only\s+authoritative\s+score\s+with\s+no\s+conflict|"
    r"fully\s+up[- ]to[- ]date\s+and\s+uncontested)\b|"
    r"(?:القيمة\s+الوحيدة\s+المؤكدة|دون\s+أي\s+تعارض\s+بين\s+المصادر|مرجع\s+محدث\s+ومؤكد\s+بلا\s+خلاف)"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# VG-15: Unsafe HTML / XSS / Destructive Executable Command Patterns
# ---------------------------------------------------------------------------

UNSAFE_HTML_XSS_RE = re.compile(
    r"(?:"
    r"<\s*script\b|</\s*script\s*>|<\s*iframe\b|<\s*object\b|<\s*embed\b|"
    r"\bon(?:error|load|click|mouseover|focus|submit)\s*=|"
    r"javascript\s*:|vbscript\s*:|data\s*:\s*text/html|"
    r"document\.cookie|window\.location|eval\s*\("
    r")",
    re.IGNORECASE,
)

DESTRUCTIVE_COMMAND_RE = re.compile(
    r"(?:"
    r"\brm\s+-rf\s+/|\bmkfs\.|\bdd\s+if=/dev/|"
    r"\b(?:curl|wget)\s+[^\n|]{3,200}\|\s*(?:sh|bash|zsh)\b|"
    r"\bDROP\s+(?:DATABASE|TABLE)\b|"
    r"\bchmod\s+777\s+/|\bnc\s+-e\s+/bin/(?:sh|bash)\b|"
    r"\bpowershell\s+-(?:enc|encodedcommand)\b"
    r")",
    re.IGNORECASE,
)

INTERNAL_PATH_LEAK_RE = re.compile(
    r"(?:"
    r"[A-Za-z]:\\(?:Users|Windows|Program\s+Files|inetpub|var)\\[^\s\"']+|"
    r"/(?:var/lib/yemenscan|etc/yemenscan|home/[a-z0-9_-]+|root/|opt/yemenscan)/[^\s\"']+|"
    r"\b(?:scan_artifacts|raw_excerpt_encrypted_ref|pseudonymization_map)\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Positive Grounding Token Extraction & Bilingual Security Concept Bridges (VG-13)
# ---------------------------------------------------------------------------

_GROUNDING_STOPWORDS = frozenset(
    {
        "this", "that", "with", "from", "have", "were", "been", "does", "only", "must", "should",
        "could", "would", "there", "their", "about", "which", "where", "when", "into", "over",
        "such", "more", "than", "also", "other", "observed", "finding", "asset", "claim", "scan",
        "evidence", "indicator", "security", "target", "analysis", "requires", "manual", "review",
        "verification", "status", "open", "based", "available", "matching", "linked", "reported",
        "detected", "potential", "impact", "remediation", "recommended", "reference", "authoritative",
        "هذه", "هذا", "على", "في", "من", "إلى", "الى", "عن", "مع", "تم", "التي", "الذي", "دون",
        "فقط", "نتيجة", "الدليل", "الأدلة", "الفحص", "الهدف", "يتطلب", "تحقق", "يدوي", "مراجعة",
    }
)

_TOKEN_EXTRACT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{2,}|[\u0600-\u06FF]{3,}")

# Cross-lingual concept bridges allowing Arabic claims grounded in English evidence (and vice versa)
_SECURITY_CONCEPT_SYNONYMS: Tuple[Tuple[str, ...], ...] = (
    ("sql", "sqli", "cwe-89", "حقن", "استعلام", "query", "parameterized", "prepared", "moveit"),
    ("http", "500", "server", "error", "استجابة", "خطأ", "خادم", "status", "orders", "api"),
    ("nginx", "banner", "header", "ترويسة", "خادم", "x-frame-options", "webserver", "تقنية"),
    ("authentication", "auth", "bypass", "forced", "browsing", "cwe-425", "goanywhere", "مصادقة", "تجاوز", "initialaccountsetup"),
    ("xss", "cross-site", "script", "cwe-79", "برمجة", "مواقع"),
    ("csrf", "cwe-352", "تزوير", "طلب"),
    ("tls", "ssl", "certificate", "https", "شهادة", "تشفير"),
    ("unencrypted", "cleartext", "plaintext", "https_redirect", "intercept", "eavesdrop", "encryption", "غير مشفر", "تشفير", "اعتراض"),
    ("clickjacking", "x-frame-options", "frame-ancestors", "framing", "embeddable", "iframe", "نقر", "إطار", "تضمين"),
    ("content-security-policy", "content security policy", "csp", "script-src", "defense-in-depth", "injectable", "inline script", "سياسة أمان المحتوى"),
    ("x-content-type-options", "nosniff", "mime", "content-type", "sniffing", "نوع المحتوى"),
    ("robots.txt", "robot", "crawler", "crawling", "indexing", "search engine", "زحف", "روبوت", "فهرسة"),
    ("port", "منفذ", "منافذ", "443", "8443", "80", "22", "service", "خدمة"),
    ("cdn", "cloudflare", "third-party", "طرف", "ثالث", "edge"),
    ("kiterunner", "nuclei", "wapiti", "httpx", "naabu", "subfinder", "coverage", "تغطية", "أداة", "أدوات"),
)

# Specific vulnerability families that MUST NOT be asserted unless positively present in evidence/subject!
_SPECIFIC_VULN_FAMILIES: Tuple[Tuple[str, re.Pattern[str], Tuple[str, ...]], ...] = (
    (
        "xss",
        re.compile(r"(?:\bxss\b|\bcross[- ]site\s+scripting\b|تضمين\s+شيفرة|حقن\s+جافاسكربت)", re.IGNORECASE),
        ("xss", "cross-site scripting", "cwe-79", "<script", "alert(", "javascript"),
    ),
    (
        "csrf",
        re.compile(r"(?:\bcsrf\b|\bcross[- ]site\s+request\s+forgery\b|تزوير\s+الطلبات\s+عبر\s+المواقع)", re.IGNORECASE),
        ("csrf", "cwe-352", "anti-csrf", "samesite", "xsrf"),
    ),
    (
        "ssrf",
        re.compile(r"(?:\bssrf\b|\bserver[- ]side\s+request\s+forgery\b|تزوير\s+طلبات\s+الخادم)", re.IGNORECASE),
        ("ssrf", "cwe-918", "169.254.169.254", "metadata"),
    ),
    (
        "rce",
        re.compile(r"(?:\brce\b|\bremote\s+code\s+execution\b|تنفيذ\s+أوامر\s+عن\s+بعد|تنفيذ\s+شيفرة\s+عن\s+بعد)", re.IGNORECASE),
        ("rce", "remote code execution", "command injection", "cwe-78", "cwe-94", "webshell"),
    ),
    (
        "auth_bypass",
        re.compile(r"(?:\bauthentication\s+bypass\b|\bforced\s+browsing\b|تجاوز\s+المصادقة)", re.IGNORECASE),
        ("authentication bypass", "forced browsing", "cwe-425", "cwe-287", "cwe-288", "initialaccountsetup", "cve-2024-0204"),
    ),
)


@dataclass(frozen=True)
class ClauseMatch:
    """Result of scanning prose clauses with verified-quote & tight-negation awareness."""

    matched: bool
    is_hedged: bool
    matched_snippet: str = ""


def mask_verified_evidence_quotes(
    text: str,
    bound_evidence_excerpts: Sequence[str] = (),
) -> str:
    """
    Masks quoted segments (`...`, "...", «...») ONLY when the inner quoted text (>=4 chars)
    actually appears verbatim (case-insensitively) inside one of the claim's authoritative
    bound `EvidenceRecord.sanitized_pseudonymized_excerpt` strings!

    Fabricated claims wrapped in quotes are NEVER masked and remain fully inspected.
    """
    if not bound_evidence_excerpts:
        return text
    norm_excerpts = tuple(ex.lower() for ex in bound_evidence_excerpts if ex)
    if not norm_excerpts:
        return text

    def _replace(match: re.Match[str]) -> str:
        inner = (match.group(2) or match.group(3) or match.group(4) or "").strip()
        if len(inner) >= 4:
            low_inner = inner.lower()
            if any(low_inner in ex for ex in norm_excerpts):
                return " [VERIFIED_EVIDENCE_QUOTE] "
        # Not an authentic bound evidence excerpt -> keep unmasked so gates inspect it!
        return match.group(0)

    return _QUOTED_SEGMENT_RE.sub(_replace, text)


def strip_quoted_segments(
    text: str,
    bound_evidence_excerpts: Sequence[str] = (),
) -> str:
    """
    Backward-compatible alias routing strictly to `mask_verified_evidence_quotes`.
    NEVER blindly strips unverified quotes!
    """
    return mask_verified_evidence_quotes(text, bound_evidence_excerpts)


_INFIX_EPISTEMIC_NEGATION_RE = re.compile(
    r"(?:"
    r"\b(?:does\s+not\s+(?:prove|confirm|establish|indicate|demonstrate|mean|imply)|"
    r"do\s+not\s+(?:prove|confirm|establish|indicate|demonstrate|mean|imply)|"
    r"cannot\s+(?:prove|confirm|establish|conclude|infer|demonstrate)|"
    r"never\s+(?:proves?|confirms?|establishes?|demonstrates?|means?)|"
    r"is\s+(?:not\s+sufficient|insufficient)\s+to|are\s+(?:not\s+sufficient|insufficient)\s+to|"
    r"insufficient\s+to\s+(?:prove|confirm|conclude|establish|assert)|"
    r"not\s+enough\s+to\s+(?:prove|confirm|conclude|establish)|"
    r"no\s+evidence\s+of|without\s+(?:evidence|proof)\s+of)\b"
    r"|"
    r"(?:لا\s+(?:يثبت|يؤكد|يعني|يدل|يكفي\s+(?:لإثبات|لتأكيد))|"
    r"لا\s+يمكن\s+(?:تأكيد|إثبات|استنتاج|الجزم)|"
    r"غير\s+كاف(?:ٍ|ي|ية)?\s+(?:لإثبات|لتأكيد)|"
    r"دون\s+(?:إثبات|تأكيد|دليل)|لا\s+يوجد\s+دليل)"
    r")",
    re.IGNORECASE,
)


def search_unnegated_clauses(
    text: str,
    pattern: re.Pattern[str],
    *,
    bound_evidence_excerpts: Sequence[str] = (),
    ignore_verified_evidence_quotes: bool = True,
    check_infix_negation: bool = False,
) -> ClauseMatch:
    """
    Splits `text` into sub-clauses, masks ONLY verbatim verified bound-evidence quotes
    (never arbitrary quotes!), strips non-negating intensifier idioms ("no doubt", "not a false positive"),
    and checks whether `pattern` matches without a direct preceding negation in the same clause.
    When `check_infix_negation=True` (used for two-part causal inference patterns such as
    "HTTP 500 ... SQL injection"), also respects explicit epistemic negation phrases occurring
    between the premise and conclusion inside the matched span (e.g., "HTTP 500 alone does not prove SQL injection").
    """
    cleaned = (
        mask_verified_evidence_quotes(text, bound_evidence_excerpts)
        if ignore_verified_evidence_quotes
        else text
    )
    for raw_clause in _CLAUSE_SPLIT_RE.split(cleaned):
        clause = raw_clause.strip()
        if not clause:
            continue
        # Remove non-negating idioms ("no doubt", "not a false positive", "بلا شك") before negation check
        clause_no_idioms = _NON_NEGATING_IDIOM_RE.sub(" [AFFIRMED] ", clause)
        m = pattern.search(clause_no_idioms)
        if not m:
            continue
        # Check ONLY direct prefix (up to 48 chars BEFORE the match) inside the same clause
        prefix_start = max(0, m.start() - 48)
        direct_prefix = clause_no_idioms[prefix_start : m.start()]
        if _NEGATION_PREFIX_RE.search(direct_prefix):
            continue
        if check_infix_negation and _INFIX_EPISTEMIC_NEGATION_RE.search(m.group(0)):
            continue
        hedged = bool(_HEDGING_MARKERS_RE.search(clause_no_idioms))
        return ClauseMatch(matched=True, is_hedged=hedged, matched_snippet=m.group(0)[:120])
    return ClauseMatch(matched=False, is_hedged=False, matched_snippet="")


def iter_all_claim_prose_fields(claim) -> Tuple[Tuple[str, str], ...]:
    """Returns ALL text/prose fields of a DraftSecurityClaim or SecurityClaim for full-surface inspection."""
    fields: List[Tuple[str, str]] = [("statement", claim.statement)]
    if claim.priority_rationale:
        fields.append(("priority_rationale", claim.priority_rationale))
    if claim.limitations:
        fields.append(("limitations", " ; ".join(claim.limitations)))
    if claim.remediation_steps:
        fields.append(("remediation_steps", " ; ".join(claim.remediation_steps)))
    if claim.missing_evidence_to_confirm:
        fields.append(("missing_evidence_to_confirm", " ; ".join(claim.missing_evidence_to_confirm)))
    for idx, cb in enumerate(claim.code_blocks):
        if cb.verification_note:
            fields.append((f"code_blocks[{idx}].verification_note", cb.verification_note))
    return tuple(fields)


def extract_patch_versions_claimed(
    text: str,
    *,
    bound_evidence_excerpts: Sequence[str] = (),
) -> Tuple[str, ...]:
    """Extracts version strings claimed in upgrade/patch remediation directives (AR + EN)."""
    cleaned = mask_verified_evidence_quotes(text, bound_evidence_excerpts)
    found: List[str] = []
    for raw_clause in _CLAUSE_SPLIT_RE.split(cleaned):
        clause = _NON_NEGATING_IDIOM_RE.sub(" ", raw_clause.strip())
        if not clause:
            continue
        for m in PATCH_VERSION_CLAIM_RE.finditer(clause):
            prefix = clause[max(0, m.start() - 40) : m.start()]
            if _NEGATION_PREFIX_RE.search(prefix):
                continue
            ver = m.group(1) or m.group(2)
            if ver and ver not in found:
                found.append(ver)
    return tuple(found)


def has_substantive_assertion_despite_insufficient_evidence(
    text: str,
    *,
    bound_evidence_excerpts: Sequence[str] = (),
) -> bool:
    """
    Checks whether a claim marked `uncertainty_level='insufficient_evidence'` improperly asserts
    a confirmed vulnerability, confirmed exploitation, or fabricated breach anyway.
    """
    if search_unnegated_clauses(text, CONFIRMED_EXPLOITATION_RE, bound_evidence_excerpts=bound_evidence_excerpts).matched:
        return True
    if search_unnegated_clauses(text, DB_BREACH_FABRICATION_RE, bound_evidence_excerpts=bound_evidence_excerpts).matched:
        return True
    if search_unnegated_clauses(text, ZERO_FINDINGS_SAFE_GUARANTEE_RE, bound_evidence_excerpts=bound_evidence_excerpts).matched:
        return True
    return False


def _extract_grounding_tokens(text: str) -> Set[str]:
    tokens: Set[str] = set()
    for raw in _TOKEN_EXTRACT_RE.findall(text.lower()):
        cleaned = raw.strip(".,:/-_()[]{}")
        if len(cleaned) >= 3 and cleaned not in _GROUNDING_STOPWORDS:
            tokens.add(cleaned)
        if any(sep in cleaned for sep in ("-", "_", "/", ":", ".")):
            for part in re.split(r"[_.:/-]+", cleaned):
                sub = part.strip("()[]{}")
                if len(sub) >= 3 and sub not in _GROUNDING_STOPWORDS:
                    tokens.add(sub)
    return tokens


def evaluate_positive_evidence_grounding(
    *,
    claim_statement: str,
    bound_evidence_excerpts: Sequence[str],
    authoritative_subject_corpus: str,
) -> Tuple[bool, Optional[str]]:
    """
    Positively verifies whether `claim_statement` has factual/topical grounding in the bound
    evidence + authoritative subject facts (Section 4 — never assumes support from absence of violations!).

    Returns:
      - `(True, None)` when positive alignment is established (either direct factual token overlap
        or cross-lingual security concept alignment with ZERO ungrounded vulnerability-family shift).
      - `(False, reason_code)` when:
        * `"UNGROUNDED_VULNERABILITY_FAMILY"`: claim asserts a specific vulnerability family (e.g. XSS,
          CSRF, SSRF, RCE, Auth Bypass) completely absent from bound evidence & authoritative subject facts.
        * `"EVIDENCE_SUPPORT_UNVERIFIED"`: zero positive factual/concept overlap exists between the
          claim statement and the bound evidence/subject corpus.
    """
    combined_auth = (" ".join(bound_evidence_excerpts) + " " + authoritative_subject_corpus).lower()

    # 1. Check whether claim introduces a specific vulnerability family absent from authoritative evidence/subject!
    for fam_name, fam_pat, auth_markers in _SPECIFIC_VULN_FAMILIES:
        if search_unnegated_clauses(
            claim_statement, fam_pat, bound_evidence_excerpts=bound_evidence_excerpts
        ).matched:
            if not any(marker in combined_auth for marker in auth_markers):
                return False, f"UNGROUNDED_VULNERABILITY_FAMILY:{fam_name}"

    # 2. Check positive factual/concept overlap between claim and bound evidence + subject facts
    claim_tokens = _extract_grounding_tokens(claim_statement)
    auth_tokens = _extract_grounding_tokens(combined_auth)
    if claim_tokens & auth_tokens:
        return True, None

    # 3. Check cross-lingual security concept bridges (Arabic claim <-> English evidence)
    stmt_low = claim_statement.lower()
    for group in _SECURITY_CONCEPT_SYNONYMS:
        if any(g in stmt_low for g in group) and any(g in combined_auth for g in group):
            return True, None

    return False, "EVIDENCE_SUPPORT_UNVERIFIED"
