"""
Secure Offline Report Renderers & Exporters for YemScan ISAE (Phase 12 — Sections 5, 6, 8, 11).

Supported Formats (100% Pure Python Stdlib — ZERO heavy deps, ZERO external network/font fetches):
- `html`     : Standalone YemScan-branded HTML5 + strict Meta/HTTP CSP + inline SVG charts + print CSS + RTL/LTR
- `markdown` : Structured GFM Markdown with neutralized untrusted HTML tags & numbered sections
- `json`     : Deterministic canonical JSON (`ReportDocument`)
- `pdf`      : Self-contained offline PDF 1.4 multi-page document (zero local file access, zero external fonts)

Security Guarantees (Section 11):
- Context-aware escaping (`html.escape(..., quote=True)`) on EVERY interpolated untrusted value.
- Strict URL allowlist (`http://` and `https://` ONLY on verified official reference URLs; blocks
  `javascript:`, `data:`, `vbscript:`, `file://`, and control characters).
- ZERO `<script>` tags, ZERO inline event handlers (`onerror=`, `onload=`, `onclick=`), ZERO external URLs
  for CSS/fonts/images.
- Strict Content-Security-Policy aligned with YemScan `STANDALONE_HTML_CSP`.
- Read-only presentation of remediation recommendations (never executes any embedded code).
"""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone
from typing import List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from core.ai_analysis.reporting.charts import render_chart_svg
from core.ai_analysis.reporting.contracts import (
    REPORT_TEMPLATE_VERSION,
    RenderedReportArtifact,
    ReportClaimEntry,
    ReportDocument,
    ReportEnrichmentEntry,
    ReportEvidenceEntry,
    ReportFindingEntry,
    ReportFormat,
)
from core.ai_analysis.reporting.i18n import (
    has_arabic_content,
    label_asset_type,
    label_availability,
    label_category,
    label_claim_type,
    label_coverage_status,
    label_enrichment_status,
    label_evidence_type,
    label_execution_env,
    label_knowledge_type,
    label_obligation_status,
    label_priority,
    label_scan_mode,
    label_scan_status,
    label_scope_status,
    label_severity,
    label_tool_status,
    label_uncertainty,
    label_validation_status,
    label_verification_req,
    label_verification_status,
)
from core.ai_analysis.reporting.pdf_engine import render_unified_pdf_report
from core.ai_analysis.serialization import canonical_dumps

ISAE_REPORT_HTML_CSP_HEADER: str = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)
ISAE_REPORT_HTML_META_CSP: str = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'"
)

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MD_UNSAFE_HTML_RE = re.compile(r"<(/?[a-zA-Z][^>]*)>")
_UNSAFE_SCHEME_RE = re.compile(r"(?i)\b(?:javascript|vbscript|data)\s*:")


def escape_html(value: object) -> str:
    """Strict context-aware HTML body & attribute escaper."""
    return html.escape(str(value), quote=True)


def sanitize_safe_href(url: Optional[str]) -> Optional[str]:
    """
    Allowlists ONLY `http://` and `https://` URLs with a valid netloc and zero control characters.
    Returns None for any unsafe scheme (`javascript:`, `data:`, `vbscript:`, `file://`, relative path).
    """
    if not url or not isinstance(url, str):
        return None
    cleaned = url.strip()
    if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
        return None
    try:
        parsed = urlsplit(cleaned)
    except Exception:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return cleaned


def escape_markdown_untrusted(value: object) -> str:
    """Neutralizes raw HTML tags and unsafe URI schemes in untrusted text embedded into Markdown."""
    s = str(value).replace("\r\n", "\n").replace("\r", "\n")
    s = _MD_UNSAFE_HTML_RE.sub(lambda m: f"&lt;{m.group(1)}&gt;", s)
    s = _UNSAFE_SCHEME_RE.sub("[blocked-uri]:", s)
    return s


def sanitize_download_filename(report_type: str, report_id: str, ext: str) -> str:
    """Produces a strictly safe single-segment filename immune to path traversal or header injection."""
    base = _SAFE_FILENAME_RE.sub("_", f"yemenscan_{report_type}_{report_id[:12]}").strip("._")
    safe_ext = _SAFE_FILENAME_RE.sub("", ext).lower() or "txt"
    return f"{base or 'yemenscan_report'}.{safe_ext}"


def _format_cvss(enr: ReportEnrichmentEntry, is_ar: bool) -> str:
    if enr.cvss_score is None:
        if is_ar:
            if enr.cvss_status.upper() == "NOT_APPLICABLE":
                return "غير منطبقة"
            return f"غير متوفرة ({enr.cvss_status})"
        return f"Unavailable ({enr.cvss_status})"
    ver = f"v{enr.cvss_version}" if enr.cvss_version else ""
    sev = enr.cvss_severity or ""
    return f"{enr.cvss_score:.1f} {ver} {sev}".strip()


def _format_epss(enr: ReportEnrichmentEntry, is_ar: bool) -> str:
    if enr.epss_score is None:
        if is_ar:
            return "غير منطبق" if enr.epss_status.upper() == "NOT_APPLICABLE" else f"غير متوفر ({label_enrichment_status(enr.epss_status, 'ar')})"
        return f"Unavailable ({enr.epss_status})"
    pct = f" ({enr.epss_percentile * 100:.1f}%)" if enr.epss_percentile is not None else ""
    return f"{enr.epss_score:.4f}{pct}"


def _format_kev(enr: ReportEnrichmentEntry, is_ar: bool) -> str:
    if enr.is_cisa_kev is True:
        return "نعم — مدرج في CISA KEV" if is_ar else "Yes (Listed in CISA KEV)"
    if enr.is_cisa_kev is False:
        return "لا" if is_ar else "No"
    if is_ar:
        return "غير منطبق" if enr.kev_status.upper() == "NOT_APPLICABLE" else f"غير متوفر ({label_enrichment_status(enr.kev_status, 'ar')})"
    return f"Unavailable ({enr.kev_status})"


def _severity_badge_html(sev: str, *, is_ar: bool = False) -> str:
    low = sev.strip().lower()
    colors = {
        "critical": ("#991b1b", "#fee2e2"),
        "high": ("#9a3412", "#ffedd5"),
        "medium": ("#92400e", "#fef3c7"),
        "low": ("#1e40af", "#dbeafe"),
        "informational": ("#155e75", "#cffafe"),
        "info": ("#155e75", "#cffafe"),
    }
    fg, bg = colors.get(low, ("#334155", "#e2e8f0"))
    lbl = label_severity(sev, "ar" if is_ar else "en")
    return (
        f'<span class="badge" style="color:{fg};background:{bg};border:1px solid {fg}33;">'
        f"{escape_html(lbl)}</span>"
    )


def _render_safe_link_html(url: str) -> str:
    safe = sanitize_safe_href(url)
    if safe is None:
        return f'<span class="muted">[UNSAFE_LINK_BLOCKED: {escape_html(url[:80])}]</span>'
    esc = escape_html(safe)
    return f'<a href="{esc}" rel="noopener noreferrer nofollow" target="_blank">{esc}</a>'


def _render_claims_list_html(claims: Sequence[ReportClaimEntry], empty_text: str, is_ar: bool, *, compact_executive: bool = False) -> str:
    if not claims:
        return f'<p class="muted">{escape_html(empty_text)}</p>'
    lang = "ar" if is_ar else "en"
    items: List[str] = []
    seen_ids: set[str] = set()
    for c in claims:
        if c.claim_id in seen_ids:
            continue
        seen_ids.add(c.claim_id)
        id_display = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
        subj_str = ", ".join(c.subject_refs) if c.subject_refs else ("—" if is_ar else "None")
        asset_str = ", ".join(c.affected_asset_aliases) if c.affected_asset_aliases else ""
        prio = (
            f' | <strong>{"الأولوية" if is_ar else "Priority"}:</strong> {escape_html(label_priority(c.remediation_priority, lang))}'
            if c.remediation_priority
            else ""
        )
        ev_str = ", ".join(c.evidence_refs) if c.evidence_refs else ("—" if is_ar else "None")
        enr_str = ", ".join(c.enrichment_refs) if c.enrichment_refs else ""
        kb_str = ", ".join(c.knowledge_refs) if c.knowledge_refs else ("—" if is_ar else "None")
        rationale_html = (
            f'<p class="muted" dir="auto"><strong>{"مبرر الأولوية" if is_ar else "Priority Rationale"}:</strong> {escape_html(c.priority_rationale)}</p>'
            if c.priority_rationale
            else ""
        )
        steps_html = ""
        if c.remediation_steps:
            step_lis = "".join(f'<li dir="auto">{escape_html(s)}</li>' for s in c.remediation_steps)
            steps_html = f'<ol class="sub-list">{step_lis}</ol>'
        lim_html = ""
        if c.limitations and not compact_executive:
            lim_items = "".join(f'<li dir="auto">{escape_html(x)}</li>' for x in c.limitations)
            lim_html = f'<ul class="sub-list">{lim_items}</ul>'
        asset_meta = f' | {"الأصول" if is_ar else "Assets"}: <code>{escape_html(asset_str)}</code>' if asset_str else ""
        enr_meta = f' | {"الإثراء" if is_ar else "Refs"}: <code>{escape_html(enr_str)}</code>' if enr_str else ""
        if compact_executive:
            meta_html = (
                f'<div class="claim-meta">'
                f'{"العناصر المتأثرة" if is_ar else "Affected"}: <code>{escape_html(subj_str)}</code>{asset_meta} | '
                f'{"الأدلة" if is_ar else "Evidence"}: <code>{escape_html(ev_str)}</code> | '
                f'{"مستوى التحقق" if is_ar else "Verification"}: <span>{escape_html(label_verification_req(c.verification_requirement, lang))}</span>'
                f"</div>"
            )
            head_html = (
                f'<div class="claim-head"><code>{escape_html(id_display)}</code> '
                f'<span class="pill">{escape_html(label_claim_type(c.claim_type, lang))}</span>'
                f'<span class="pill">{escape_html(label_uncertainty(c.uncertainty_level, lang))}</span>{prio}</div>'
            )
        else:
            meta_html = (
                f'<div class="claim-meta">'
                f'{"العناصر المرتبطة" if is_ar else "Subjects"}: <code>{escape_html(subj_str)}</code>{asset_meta} | '
                f'{"الأدلة" if is_ar else "Evidence"}: <code>{escape_html(ev_str)}</code>{enr_meta} | '
                f'{"المعرفة" if is_ar else "Knowledge"}: <code>{escape_html(kb_str)}</code> | '
                f'{"التحقق البشري" if is_ar else "Verification"}: <span>{escape_html(label_verification_req(c.verification_requirement, lang))}</span>'
                f"</div>"
            )
            head_html = (
                f'<div class="claim-head"><code>{escape_html(id_display)}</code> '
                f'<span class="pill">{escape_html(label_claim_type(c.claim_type, lang))}</span> '
                f'<span class="pill">{escape_html(label_validation_status(c.claim_validation_status, lang))}</span>'
                f'<span class="pill">{escape_html(label_uncertainty(c.uncertainty_level, lang))}</span>{prio}</div>'
            )
        items.append(
            f'<div class="claim-card">{head_html}<p dir="auto">{escape_html(c.statement)}</p>{rationale_html}{steps_html}{meta_html}{lim_html}</div>'
        )
    return "".join(items)


def _render_evidence_entry_html(e: ReportEvidenceEntry, is_ar: bool) -> str:
    """Renders structured parsed evidence fields first, followed by the sanitized original excerpt & truncation provenance."""
    coll_txt = (
        ("نعم — مقتطع عند جمع بيانات الفحص" if is_ar else "Yes — truncated during scan collection")
        if e.collection_truncated
        else ("لا — مكتمل عند الجمع" if is_ar else "No — complete at collection")
    )
    disp_txt = (
        ("نعم — مقتطع لأغراض العرض" if is_ar else "Yes — display capped")
        if e.display_truncated
        else ("لا — معروض بالكامل دون اقتطاع عرض" if is_ar else "No — full stored excerpt rendered")
    )
    lang = "ar" if is_ar else "en"
    redacted_lbl = ("نعم" if e.redaction_applied else "لا") if is_ar else str(e.redaction_applied)
    meta_block = (
        f'<div class="ev-meta">'
        f'<strong>{"معرف الدليل" if is_ar else "Evidence ID"}:</strong> <code>{escape_html(e.evidence_alias)}</code> | '
        f'<strong>{"المصدر" if is_ar else "Source"}:</strong> {escape_html(e.evidence_source)} / {escape_html(label_evidence_type(e.evidence_type, lang))} | '
        f'<strong>SHA-256:</strong> <code>{escape_html(e.integrity_hash[:16])}...</code> | '
        f'<strong>{"التنقيح" if is_ar else "Redacted"}:</strong> {escape_html(redacted_lbl)}'
        f'<br/><strong>{"اقتطاع عند الجمع" if is_ar else "Collection-Time Truncation"}:</strong> {escape_html(coll_txt)} | '
        f'<strong>{"اقتطاع عند العرض" if is_ar else "Display Truncation"}:</strong> {escape_html(disp_txt)}'
        f"</div>"
    )
    parsed_html = ""
    if e.parsed_items:
        p_rows: List[str] = []
        for idx, it in enumerate(e.parsed_items, start=1):
            req_col = f"{it.method or '—'} {it.path or ''}".strip()
            if it.parameter:
                req_col += f" (param: {it.parameter})"
            std_col = ", ".join(it.wstg_tags) or (it.module or "—")
            obs_txt = it.info or it.subkey or "—"
            if it.partial_item:
                obs_txt += " [سجل جزئي مقتطع عند الجمع]" if is_ar else " [Partial entry truncated at collection]"
            repro = f"<code>{escape_html(it.curl_command)}</code>" if it.curl_command else "—"
            p_rows.append(
                f"<tr><td>{idx}</td><td><code>{escape_html(req_col)}</code></td>"
                f"<td><code>{escape_html(it.module or '—')}</code></td>"
                f"<td><code>{escape_html(std_col)}</code></td>"
                f"<td>{escape_html(str(it.status_code) if it.status_code is not None else '—')}</td>"
                f"<td>{escape_html(obs_txt)}</td><td>{repro}</td></tr>"
            )
        parsed_html = (
            f'<div class="table-wrap"><table><thead><tr><th>#</th><th>{"الطلب / المسار" if is_ar else "Method / Path"}</th>'
            f'<th>{"الوحدة" if is_ar else "Module"}</th><th>{"المعيار" if is_ar else "Standard"}</th>'
            f'<th>HTTP</th><th>{"الملاحظة المستخرجة" if is_ar else "Observed Signal"}</th>'
            f'<th>{"أمر التحقق" if is_ar else "Repro"}</th></tr></thead>'
            f"<tbody>{''.join(p_rows)}</tbody></table></div>"
        )
    excerpt_lbl = (
        "المقتطف الأصلي المنقّح (للتدقيق المرجعي)"
        if is_ar
        else "Sanitized Original Excerpt (Audit Reference)"
    )
    return (
        f"{meta_block}{parsed_html}"
        f'<div class="muted" style="margin-top:6px;"><strong>{escape_html(excerpt_lbl)}:</strong></div>'
        f'<pre dir="ltr"><code>{escape_html(e.sanitized_excerpt)}</code></pre>'
    )


def _render_obligation_status_table_html(
    findings: Sequence[ReportFindingEntry],
    *,
    attr: str,
    col_title: str,
    is_ar: bool,
) -> str:
    lang = "ar" if is_ar else "en"
    if not findings:
        return f'<p class="muted">{escape_html("لا توجد نتائج أمنية ضمن هذا النطاق." if is_ar else "No findings in scope.")}</p>'
    rows = "".join(
        f"<tr><td><code>{escape_html(f.finding_alias)}</code></td>"
        f"<td>{escape_html(label_category(f.finding_category, lang))}</td>"
        f"<td>{escape_html(label_obligation_status(getattr(f, attr), lang))}</td></tr>"
        for f in findings
    )
    return (
        f'<table><thead><tr><th>{"النتيجة" if is_ar else "Finding"}</th>'
        f'<th>{"الفئة" if is_ar else "Category"}</th>'
        f"<th>{escape_html(col_title)}</th></tr></thead><tbody>{rows}</tbody></table>"
    )


_REPORT_CSS: str = """
:root { --navy:#0f172a; --slate:#334155; --muted:#64748b; --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --accent:#0f766e; }
* { box-sizing:border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--navy); font-family:'Segoe UI',Tahoma,system-ui,-apple-system,'Noto Sans Arabic',Arial,sans-serif; line-height:1.68; }
[dir="rtl"] body { line-height:1.78; }
.container { max-width:1060px; margin:0 auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:32px 36px; box-shadow:0 4px 16px rgba(15,23,42,0.06); }
.header { border-bottom:3px solid var(--navy); padding-bottom:18px; margin-bottom:22px; }
.brand { display:inline-block; direction:ltr; unicode-bidi:isolate; font-size:12px; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; color:var(--accent); }
h1 { margin:6px 0 8px; font-size:24px; color:var(--navy); line-height:1.35; }
h2 { margin:28px 0 12px; font-size:17.5px; color:var(--navy); border-bottom:2px solid var(--border); padding-bottom:6px; page-break-after:avoid; }
h3 { margin:16px 0 8px; font-size:14.5px; color:var(--slate); }
.banner { padding:12px 16px; border-radius:8px; margin:12px 0; font-size:13px; border:1px solid #cbd5e1; border-inline-start:4px solid #64748b; background:#f1f5f9; }
.banner-warn { background:#fffbeb; border-color:#fcd34d; border-inline-start-color:#f59e0b; color:#92400e; }
.banner-nonai { background:#eff6ff; border-color:#93c5fd; border-inline-start-color:#3b82f6; color:#1e3a8a; }
.kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:14px 0; }
.kpi { border:1px solid var(--border); border-radius:8px; padding:12px 14px; background:#f8fafc; }
.kpi-label { font-size:11.5px; color:var(--muted); font-weight:600; }
.kpi-val { font-size:19px; font-weight:700; color:var(--navy); margin-top:4px; }
.ltr { direction:ltr; unicode-bidi:isolate; display:inline-block; }
.table-wrap { width:100%; overflow-x:auto; margin:12px 0; }
table { width:100%; border-collapse:collapse; margin:12px 0; font-size:13px; }
.table-wrap table { margin:0; }
th, td { border:1px solid var(--border); padding:8px 10px; vertical-align:top; text-align:start; overflow-wrap:anywhere; word-break:normal; }
th { background:#f1f5f9; font-weight:700; color:var(--navy); white-space:nowrap; }
tbody tr:nth-child(even) { background:#fafcff; }
.meta-table th { width:18%; white-space:normal; }
.meta-table td { width:32%; }
.kv-table th { width:32%; white-space:normal; }
.badge { display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; white-space:nowrap; }
.pill { display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:600; background:#e2e8f0; color:#1e293b; margin-inline-end:5px; margin-bottom:2px; white-space:nowrap; }
.claim-card, .finding-box { border:1px solid var(--border); border-radius:8px; padding:14px 16px; margin:12px 0; background:#ffffff; page-break-inside:avoid; }
.claim-card { border-inline-start:4px solid var(--accent); }
.claim-head { margin-bottom:8px; font-size:12px; display:flex; flex-wrap:wrap; align-items:center; gap:4px; }
.claim-meta, .ev-meta { font-size:11.5px; color:var(--muted); margin-top:8px; line-height:1.65; }
.ev-meta { background:#f8fafc; border:1px solid var(--border); border-radius:6px; padding:8px 12px; margin-bottom:8px; }
.chart-grid { display:grid; grid-template-columns:1fr; gap:14px; margin:14px 0; }
.appendix-box { border:1px dashed #cbd5e1; border-radius:8px; padding:14px 16px; background:#f8fafc; margin-top:14px; }
pre { direction:ltr; unicode-bidi:isolate; text-align:left; background:#0f172a; color:#e2e8f0; padding:12px 14px; border-radius:6px; overflow-x:auto; font-size:12px; line-height:1.55; white-space:pre-wrap; word-break:break-word; }
code { direction:ltr; unicode-bidi:isolate; display:inline-block; max-width:100%; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; background:#f1f5f9; color:#0f172a; padding:1px 6px; border-radius:4px; border:1px solid #e2e8f0; overflow-wrap:anywhere; word-break:break-word; vertical-align:baseline; }
pre code { display:inline; background:transparent; color:inherit; padding:0; border:none; border-radius:0; }
.muted { color:var(--muted); font-size:13px; }
.sub-list { margin:6px 0 0; padding-inline-start:22px; font-size:12.5px; color:var(--slate); }
.sub-list li { margin-bottom:3px; }
.footer { margin-top:28px; padding-top:14px; border-top:1px solid var(--border); font-size:11.5px; color:var(--muted); }
@page { size: A4; margin: 16mm 14mm; }
@media print {
  body { background:#fff; padding:0; }
  .container { box-shadow:none; border:none; padding:6px; max-width:none; }
  thead { display:table-header-group; }
  tr, .claim-card, .finding-box, .kpi { break-inside:avoid; page-break-inside:avoid; }
  h2, h3 { break-after:avoid; page-break-after:avoid; }
}
"""


def _render_provenance_banners_html(doc: ReportDocument) -> str:
    p = doc.provenance
    is_ar = doc.language == "ar"
    out: List[str] = []
    cls = "banner banner-nonai" if p.report_origin == "deterministic_rule_engine" else "banner"
    out.append(
        f'<div class="{cls}"><strong>{"مصدر التقرير" if is_ar else "Report Origin"}:</strong> '
        f"{escape_html(p.provenance_label)} (<code>{escape_html(p.report_origin)}</code>)</div>"
    )
    if not p.operational_production_eligible:
        out.append(
            f'<div class="banner banner-warn"><strong>{"تنبيه حوكمة التشغيل" if is_ar else "Operational Status Notice"}:</strong> '
            + (
                "هذا التقرير مولّد ضمن بيئة الاختبار المعزولة (غير مؤهل للنشر الإنتاجي حتى استكمال التوافق الحي مع Gemini واعتماد SKB ومنظومة التشفير المركزي ADR-007)."
                if is_ar
                else "Generated inside an isolated non-production test environment (NOT production-eligible pending live Gemini compatibility, SKB human sign-off, and ADR-007 Centralized Data Protection)."
            )
            + "</div>"
        )
    if doc.zero_findings_security_disclaimer:
        out.append(f'<div class="banner banner-warn">{escape_html(doc.zero_findings_security_disclaimer)}</div>')
    if doc.translation_disclosure:
        out.append(f'<div class="banner">{escape_html(doc.translation_disclosure)}</div>')
    if p.stale_enrichment_notice:
        out.append(f'<div class="banner banner-warn">{escape_html(p.stale_enrichment_notice)}</div>')
    return "".join(out)


def _ltr_span(text: str) -> str:
    return f'<span class="ltr">{escape_html(text)}</span>'


def _render_kpi_cards_html(doc: ReportDocument) -> str:
    st = doc.computed_statistics
    is_ar = doc.language == "ar"
    cvss_val = f"{st.cvss_coverage_percentage:.1f}% ({st.vulnerabilities_with_verified_cvss_count}/{st.vulnerability_count})" if st.vulnerability_count > 0 else ("غير منطبق" if is_ar else "N/A")
    cards = [
        ("الأصول المكتشفة" if is_ar else "Discovered Assets", str(len(doc.assets))),
        ("أصول بها نتائج" if is_ar else "Assets with Findings", str(doc.assets_with_findings_count)),
        ("النتائج الفريدة" if is_ar else "Unique Findings", str(doc.unique_finding_count)),
        ("أنواع المشكلات المميزة" if is_ar else "Distinct Issue Types", str(doc.distinct_issue_type_count or doc.unique_finding_count)),
        ("الثغرات الأمنية" if is_ar else "Vulnerabilities", str(st.vulnerability_count)),
        ("اكتشافات تقنية" if is_ar else "Tech Detections", str(st.technology_detection_count)),
        ("تغطية CVSS الرسمية" if is_ar else "Official CVSS Coverage", cvss_val),
    ]
    return '<div class="kpi-grid">' + "".join(
        f'<div class="kpi"><div class="kpi-label">{escape_html(lbl)}</div>'
        f'<div class="kpi-val">{escape_html(val) if has_arabic_content(val) else _ltr_span(val)}</div></div>'
        for lbl, val in cards
    ) + "</div>"


def _render_provenance_table_html(doc: ReportDocument) -> str:
    p = doc.provenance
    is_ar = doc.language == "ar"
    lang = doc.language
    anl_cell = (
        f"<code>{escape_html(p.analysis_id)}</code>"
        if p.analysis_id
        else escape_html("غير منطبق (تقرير حتمي بدون ذكاء اصطناعي)" if is_ar else "N/A (Non-AI)")
    )
    prod_cell = escape_html(
        ("نعم — مؤهل للإنتاج" if p.operational_production_eligible else "لا — غير مؤهل للإنتاج")
        if is_ar
        else str(p.operational_production_eligible)
    )
    prov_model_cell = (
        f"<code>{escape_html(p.provider_name)} / {escape_html(p.actual_model_id or '—')}</code>"
        if p.provider_name
        else escape_html("غير منطبق (تقرير حتمي بدون ذكاء اصطناعي)" if is_ar else "None (Non-AI) / None")
    )
    cov_cell = (
        f"{escape_html(label_coverage_status(p.coverage_status.value, lang))} (<code>{escape_html(p.coverage_status.value)}</code>)"
        if is_ar
        else f"<code>{escape_html(p.coverage_status.value)}</code>"
    )
    bp_cell = (
        (
            f"<code>{escape_html(p.binding_proof_validation_id)}</code> "
            f"({escape_html('متحقق منه تشفيرياً' if p.binding_proof_verified else 'غير متحقق منه')})"
            if is_ar
            else f"<code>{escape_html(p.binding_proof_validation_id)} (verified={escape_html(p.binding_proof_verified)})</code>"
        )
        if p.binding_proof_validation_id
        else escape_html("غير منطبق (بدون ذكاء اصطناعي)" if is_ar else "N/A (Non-AI)")
    )
    anl_hash_cell = (
        f"<code>{escape_html(p.analysis_content_hash)}</code>"
        if p.analysis_content_hash
        else escape_html("غير منطبق (بدون ذكاء اصطناعي)" if is_ar else "N/A (Non-AI)")
    )
    env_cell = (
        f"{escape_html(label_execution_env(p.execution_environment, lang))} (<code>{escape_html(p.execution_environment)}</code>)"
        if is_ar
        else f"<code>{escape_html(p.execution_environment)}</code>"
    )
    rows: List[Tuple[str, str]] = [
        ("معرف التقرير (Report ID)" if is_ar else "Report ID", f"<code>{escape_html(doc.report_id)}</code>"),
        ("معرف التحليل (Analysis ID)" if is_ar else "Analysis ID", anl_cell),
        ("مصدر التقرير (report_origin)" if is_ar else "Report Origin", f"<code>{escape_html(p.report_origin)}</code>"),
        ("بيئة التنفيذ" if is_ar else "Execution Environment", env_cell),
        ("الأهلية الإنتاجية" if is_ar else "Operational Production Eligible", prod_cell),
        ("المزود / النموذج" if is_ar else "Provider / Model", prov_model_cell),
        ("حالة التحقق" if is_ar else "Validation Status", escape_html(label_validation_status(p.validation_status.value if p.validation_status else None, lang))),
        ("حالة التغطية" if is_ar else "Coverage Status", cov_cell),
        ("إثبات التحقق (ValidationBindingProof)" if is_ar else "ValidationBindingProof", bp_cell),
        ("بصمة اللقطة المرجعية (Snapshot SHA-256)" if is_ar else "Reference Snapshot SHA-256", f"<code>{escape_html(p.reference_snapshot_digest)}</code>"),
        ("بصمة المدخلات (input_fingerprint)" if is_ar else "Input Fingerprint", f"<code>{escape_html(p.input_fingerprint)}</code>"),
        ("بصمة التحليل (analysis_content_hash)" if is_ar else "Analysis Content Hash", anl_hash_cell),
        ("إصدار محرك التقارير والقالب" if is_ar else "Reporting / Template Version", f"<code>{escape_html(p.reporting_engine_version)} / {escape_html(p.template_version)}</code>"),
        ("تاريخ الإنشاء (UTC)" if is_ar else "Generated At (UTC)", f"<code>{escape_html(p.generated_at.isoformat())}</code>"),
    ]
    if p.versions is not None:
        rows.append(
            (
                "إصدارات المعرفة والسياسات" if is_ar else "KB & Policy Versions",
                f"<code>PKB={escape_html(p.versions.project_kb_version)}, SKB={escape_html(p.versions.security_kb_version)}, "
                f"Prompt={escape_html(p.versions.system_prompt_version)}, Policy={escape_html(p.versions.policy_version)}</code>",
            )
        )
    trs = "".join(f"<tr><th>{escape_html(k)}</th><td>{v_html}</td></tr>" for k, v_html in rows)
    return f'<table class="kv-table">{trs}</table>'


def _render_executive_html_body(doc: ReportDocument) -> str:
    """Concise 10-section leadership Executive Report + compact Audit Reference Appendix."""
    is_ar = doc.language == "ar"
    lang = doc.language
    p = doc.provenance
    top_findings = doc.findings[: doc.executive_top_findings_limit]
    impact_claims = list(doc.dedup_impact_claims) or [c for f in doc.findings for c in f.accepted_impact_claims]
    tool_names = ", ".join(f"{t.tool_name} ({label_tool_status(t.status, lang)})" for t in doc.tool_executions) or ("—" if is_ar else "None")
    observed_techs = ", ".join(
        dict.fromkeys(
            tech
            for a in doc.assets
            for tech in (*a.technologies, *((a.webserver,) if a.webserver else ()))
            if tech
        )
    ) or ("—" if is_ar else "None")

    # 1. Report Information & Scan Scope
    anl_head_cell = (
        f"<code>{escape_html(p.analysis_id)}</code>"
        if p.analysis_id
        else escape_html("غير منطبق (بدون ذكاء اصطناعي)" if is_ar else "N/A (Non-AI)")
    )
    sec1 = (
        f'<h2>1. {"معلومات التقرير ونطاق الفحص" if is_ar else "Report Information & Scan Scope"}</h2>'
        f'<table class="meta-table">'
        f'<tr><th>{"الهدف" if is_ar else "Target"}</th><td><code>{escape_html(doc.target_display)}</code></td>'
        f'<th>{"معرف الفحص" if is_ar else "Scan ID"}</th><td><code>{escape_html(doc.scan_id)}</code></td></tr>'
        f'<tr><th>{"معرف التقرير" if is_ar else "Report ID"}</th><td><code>{escape_html(doc.report_id)}</code></td>'
        f'<th>{"معرف التحليل" if is_ar else "Analysis ID"}</th><td>{anl_head_cell}</td></tr>'
        f'<tr><th>{"وضع الفحص" if is_ar else "Scan Mode"}</th><td>{escape_html(label_scan_mode(doc.scan_mode, lang))}</td>'
        f'<th>{"حالة الفحص" if is_ar else "Scan Status"}</th><td>{escape_html(label_scan_status(doc.scan_status, lang))}</td></tr>'
        f'<tr><th>{"الأدوات المسجلة" if is_ar else "Recorded Tools"}</th><td>{escape_html(tool_names)}</td>'
        f'<th>{"التقنيات المرصودة" if is_ar else "Observed Technologies"}</th><td>{escape_html(observed_techs)}</td></tr>'
        f"</table>"
    )

    # 2. Executive Summary
    sum_lis = "".join(f"<li>{escape_html(pt)}</li>" for pt in doc.executive_summary_points)
    sec2 = f'<h2>2. {"الملخص التنفيذي" if is_ar else "Executive Summary"}</h2><ul>{sum_lis}</ul>'

    # 3. Key Security Metrics
    sec3 = (
        f'<h2>3. {"المؤشرات الأمنية الرئيسية" if is_ar else "Key Security Metrics"}</h2>'
        + _render_kpi_cards_html(doc)
        + f'<div class="chart-grid">{render_chart_svg(doc.charts.finding_categories, language=doc.language)}'
        + f"{render_chart_svg(doc.charts.enrichment_coverage, language=doc.language)}</div>"
    )

    # 4. Severity Distribution
    sev_note = (
        "ملاحظة: تعكس مستويات الشدة أدناه تصنيف أداة الفحص (Scanner Severity) وتُفصل صراحةً عن درجات CVSS الرسمية."
        if is_ar
        else "Note: Severity levels below reflect scanner-assigned severity and are explicitly separated from official CVSS scores."
    )
    sec4 = (
        f'<h2>4. {"توزيع النتائج حسب الشدة" if is_ar else "Severity Distribution"}</h2>'
        f'<p class="muted">{escape_html(sev_note)}</p>'
        + render_chart_svg(doc.charts.severity_distribution, language=doc.language)
    )

    # 5. Top Security Issues
    top_rows = "".join(
        f"<tr><td><code>{escape_html(f.finding_alias)}</code></td><td>{escape_html(f.title)}</td>"
        f"<td><code>{escape_html(f.asset_alias)}</code></td>"
        f"<td>{_severity_badge_html(f.effective_severity, is_ar=is_ar)}</td>"
        f"<td>{escape_html(label_verification_status(f.verification_status, lang))}</td>"
        f"<td>{escape_html(', '.join(_format_cvss(e, is_ar) for e in f.enrichment_references) or ('غير متوفرة' if is_ar else 'Unavailable'))}</td></tr>"
        for f in top_findings
    ) or f'<tr><td colspan="6" class="muted">{escape_html("لم تُرصد نتائج أمنية ضمن هذا النطاق." if is_ar else "No security findings observed in scope.")}</td></tr>'
    sec5 = (
        f'<h2>5. {"أهم المشكلات الأمنية" if is_ar else "Top Security Issues"}</h2>'
        f'<p class="muted">{escape_html(doc.executive_top_findings_policy_note)}</p>'
        f'<div class="table-wrap"><table><thead><tr><th>{"المعرف" if is_ar else "ID"}</th><th>{"المشكلة الأمنية" if is_ar else "Security Issue"}</th>'
        f'<th>{"الأصل" if is_ar else "Asset"}</th><th>{"شدة الأداة" if is_ar else "Scanner Severity"}</th>'
        f'<th>{"حالة التحقق" if is_ar else "Verification"}</th><th>{"CVSS الرسمية" if is_ar else "Official CVSS"}</th></tr></thead>'
        f"<tbody>{top_rows}</tbody></table></div>"
    )

    # 6. Supported Impacts & Risk Context
    sec6_note = (
        "ملاحظة منهجية: تقتصر التأثيرات المعروضة على ما تدعمه الأدلة المرصودة، دون اختلاق خسائر مالية أو أهمية مؤسسية لم تُجمع."
        if is_ar
        else "Methodology Note: Impacts are strictly grounded in observed evidence, with zero fabricated financial losses or uncollected business criticality."
    )
    sec6_content = (
        _render_claims_list_html(impact_claims, "", is_ar, compact_executive=True)
        if impact_claims
        else _render_obligation_status_table_html(
            doc.findings,
            attr="impact_status",
            col_title="حالة تقييم التأثيرات المحتملة" if is_ar else "Potential Impact Status",
            is_ar=is_ar,
        )
    )
    sec6 = (
        f'<h2>6. {"التأثيرات والمخاطر المدعومة" if is_ar else "Supported Impacts & Risk Context"}</h2>'
        f'<p class="muted">{escape_html(sec6_note)}</p>'
        + sec6_content
    )

    # 7. Remediation Priorities & Recommendations
    sec7 = (
        f'<h2>7. {"أولويات المعالجة والتوصيات" if is_ar else "Remediation Priorities & Recommendations"}</h2>'
        f'<h3>{"أولويات المعالجة المعتمدة" if is_ar else "Priorities"}</h3>'
        + _render_claims_list_html(
            doc.remediation_priorities,
            "راجع ترتيب الشدة والمراجع الرسمية في القسم 5." if is_ar else "Refer to severity and official reference ordering in Section 5.",
            is_ar,
            compact_executive=True,
        )
        + f'<h3>{"التوصيات التنفيذية الرئيسية" if is_ar else "Key Recommendations"}</h3>'
        + _render_claims_list_html(
            doc.key_recommendations,
            "تتوفر التوصيات التفصيلية في التقرير التقني." if is_ar else "Detailed remediation guidance is provided in the Technical Report.",
            is_ar,
            compact_executive=True,
        )
    )

    # 8. Scan & Analysis Coverage
    cov_note = (
        f'<div class="banner banner-warn">{escape_html(doc.tool_coverage_disclosure)}</div>'
        if doc.tool_coverage_disclosure
        else ""
    )
    sec8 = (
        f'<h2>8. {"تغطية الفحص والتحليل" if is_ar else "Scan & Analysis Coverage"}</h2>'
        + cov_note
        + f'<div class="chart-grid">{render_chart_svg(doc.charts.scan_coverage, language=doc.language)}'
        + f"{render_chart_svg(doc.charts.analysis_coverage, language=doc.language)}</div>"
    )

    # 9. Key Limitations (concise, semantically grouped — NEVER 59 repetitive items!)
    key_lim_list = list(doc.scan_wide_limitations)
    for dl in doc.data_limitations:
        txt = f"{dl.limitation_code} ({label_availability(dl.availability_state.value, lang)}): {dl.detail}"
        if dl.detail not in key_lim_list:
            key_lim_list.append(txt)
    if not key_lim_list:
        key_lim_list = list(doc.analysis_limitations)
    lim_lis = "".join(f"<li>{escape_html(x)}</li>" for x in key_lim_list) or "<li>—</li>"
    sec9 = f'<h2>9. {"القيود الرئيسية" if is_ar else "Key Limitations"}</h2><ul>{lim_lis}</ul>'

    # 10. Report Source & Compact Audit Reference Appendix
    prov_summary_cell = (
        f"<code>{escape_html(p.provider_name)} / {escape_html(p.actual_model_id or '—')}</code>"
        if p.provider_name
        else escape_html("غير منطبق (تقرير حتمي)" if is_ar else "Non-AI / None")
    )
    cov_summary_cell = (
        f"{escape_html(label_coverage_status(p.coverage_status.value, lang))} (<code>{escape_html(p.coverage_status.value)}</code>)"
        if is_ar
        else f"<code>{escape_html(p.coverage_status.value)}</code>"
    )
    summary_src = (
        f'<table class="meta-table">'
        f'<tr><th>{"مصدر التقرير" if is_ar else "Report Origin"}</th><td>{escape_html(p.provenance_label)}</td>'
        f'<th>{"المزود / النموذج" if is_ar else "Provider / Model"}</th><td>{prov_summary_cell}</td></tr>'
        f'<tr><th>{"حالة التحقق" if is_ar else "Validation Status"}</th><td>{escape_html(label_validation_status(p.validation_status.value if p.validation_status else None, lang))}</td>'
        f'<th>{"حالة التغطية" if is_ar else "Coverage Status"}</th><td>{cov_summary_cell}</td></tr>'
        f'<tr><th>{"تاريخ الإنشاء (UTC)" if is_ar else "Generated At (UTC)"}</th><td colspan="3"><code>{escape_html(p.generated_at.isoformat())}</code></td></tr>'
        f"</table>"
    )
    audit_appendix = (
        f'<div class="appendix-box">'
        f'<h3>{"ملحق التدقيق المرجعي (Audit Reference Appendix)" if is_ar else "Audit Reference Appendix"}</h3>'
        + _render_provenance_table_html(doc)
        + "</div>"
    )
    sec10 = (
        f'<h2>10. {"معلومات مصدر التقرير" if is_ar else "Report Source & Provenance"}</h2>'
        + summary_src
        + audit_appendix
    )
    return sec1 + sec2 + sec3 + sec4 + sec5 + sec6 + sec7 + sec8 + sec9 + sec10


def _render_technical_html_body(doc: ReportDocument) -> str:
    """Comprehensive 14-section Technical Security Report with structured evidence & 3-tier limitations."""
    is_ar = doc.language == "ar"
    lang = doc.language
    p = doc.provenance

    # 1. Scan Scope & Methodology
    anl_tech_cell = (
        f"<code>{escape_html(p.analysis_id)}</code>"
        if p.analysis_id
        else escape_html("غير منطبق (بدون ذكاء اصطناعي)" if is_ar else "N/A (Non-AI)")
    )
    is_independent = (doc.scan_mode or "").strip().lower() == "independent"
    methodology_text = (
        (
            "منهجية الفحص المستقل في YemScan: تشغيل أداة فحص مستقلة واحدة مباشرة على الهدف المحدد دون تنفيذ مراحل سلسلة الاستطلاع المتسلسلة، متبوعًا بمحرك الإثراء المرجعي ومحرك التحليل الأمني وبوابة التحقق الدلالي (VG-01..VG-15)، مع حصر التغطية في نطاق الأداة المنفَّذة فقط والتمييز الصريح بين ملاحظة الأداة والادعاء التحليلي المعتمد والثغرة المؤكدة."
            if is_ar
            else "YemScan Independent Scan methodology executes a single standalone tool directly against the specified target without prior sequential discovery stages, followed by authoritative reference enrichment and VG-01..VG-15 validated security analysis, with coverage explicitly bounded to the executed tool and clear separation between scanner observations, accepted AI claims, and confirmed vulnerabilities."
        )
        if is_independent
        else (
            "منهجية الفحص المتسلسل المعيارية في YemScan: فصل الاستطلاع واكتشاف سطح الهجوم وفحص الثغرات عبر مراحل متسلسلة عن محرك الإثراء المرجعي وعن محرك التحليل الأمني وبوابة التحقق الدلالي (VG-01..VG-15)، مع التمييز الصريح بين ملاحظة أداة الفحص والادعاء التحليلي المعتمد والثغرة المؤكدة."
            if is_ar
            else "YemScan Sequential layered methodology separates multi-stage recon/attack-surface discovery/vulnerability scanning, authoritative reference enrichment, and VG-01..VG-15 validated security analysis, explicitly distinguishing scanner observations, accepted AI claims, and confirmed vulnerabilities."
        )
    )
    sec1 = (
        f'<h2>1. {"نطاق الفحص والمنهجية" if is_ar else "Scan Scope & Methodology"}</h2>'
        f'<table class="meta-table">'
        f'<tr><th>{"الهدف" if is_ar else "Target"}</th><td><code>{escape_html(doc.target_display)}</code></td>'
        f'<th>{"معرف الفحص" if is_ar else "Scan ID"}</th><td><code>{escape_html(doc.scan_id)}</code></td></tr>'
        f'<tr><th>{"معرف التقرير" if is_ar else "Report ID"}</th><td><code>{escape_html(doc.report_id)}</code></td>'
        f'<th>{"معرف التحليل" if is_ar else "Analysis ID"}</th><td>{anl_tech_cell}</td></tr>'
        f'<tr><th>{"وضع الفحص" if is_ar else "Scan Mode"}</th><td>{escape_html(label_scan_mode(doc.scan_mode, lang))}</td>'
        f'<th>{"حالة الفحص" if is_ar else "Scan Status"}</th><td>{escape_html(label_scan_status(doc.scan_status, lang))}</td></tr>'
        f"</table>"
        f"<p>{escape_html(methodology_text)}</p>"
    )

    # 2. Tool Execution Status
    tool_rows = "".join(
        f"<tr><td><code>{escape_html(t.tool_name)}</code></td><td>{escape_html(label_tool_status(t.status, lang))}</td>"
        f"<td>{_ltr_span(f'{t.duration_sec:.2f}s') if t.duration_sec is not None else '—'}</td>"
        f"<td>{f'<code>{escape_html(t.error_code)}</code>' if t.error_code else '—'}</td></tr>"
        for t in doc.tool_executions
    ) or f'<tr><td colspan="4" class="muted">—</td></tr>'
    cov_banner = (
        f'<div class="banner banner-warn">{escape_html(doc.tool_coverage_disclosure)}</div>'
        if doc.tool_coverage_disclosure
        else ""
    )
    sec2 = (
        f'<h2>2. {"حالة تنفيذ الأدوات" if is_ar else "Tool Execution Status"}</h2>'
        + cov_banner
        + f'<table><thead><tr><th>{"الأداة" if is_ar else "Tool"}</th><th>{"الحالة" if is_ar else "Status"}</th>'
        f'<th>{"المدة" if is_ar else "Duration"}</th><th>{"رمز الخطأ" if is_ar else "Error Code"}</th></tr></thead>'
        f"<tbody>{tool_rows}</tbody></table>"
        + render_chart_svg(doc.charts.scan_coverage, language=doc.language)
    )

    # 3. Assets & Technologies
    asset_rows = "".join(
        f"<tr><td><code>{escape_html(a.asset_alias)}</code></td><td>{escape_html(label_asset_type(a.asset_type, lang))}</td>"
        f"<td><code>{escape_html(a.display_value)}</code></td><td>{escape_html(label_scope_status(a.scope_status, lang))}</td>"
        f"<td>{_ltr_span(', '.join(map(str, a.open_ports))) if a.open_ports else '—'}</td>"
        f"<td>{escape_html(a.webserver or '—')}</td>"
        f"<td>{escape_html(', '.join(a.technologies) or '—')}</td>"
        f"<td>{escape_html(('واجهة API' if a.is_api else 'خدمة ويب / مضيف') if is_ar else ('API' if a.is_api else 'Web/Host'))}</td></tr>"
        for a in doc.assets
    ) or f'<tr><td colspan="8" class="muted">—</td></tr>'
    sec3 = (
        f'<h2>3. {"الأصول والتقنيات المكتشفة" if is_ar else "Assets & Technologies"} ({len(doc.assets)})</h2>'
        + render_chart_svg(doc.charts.asset_service_distribution, language=doc.language)
        + f'<div class="table-wrap"><table><thead><tr><th>{"المعرف" if is_ar else "Alias"}</th><th>{"النوع" if is_ar else "Type"}</th>'
        f'<th>{"القيمة" if is_ar else "Value"}</th><th>{"النطاق" if is_ar else "Scope"}</th>'
        f'<th>{"المنافذ" if is_ar else "Ports"}</th><th>{"الخادم" if is_ar else "Webserver"}</th>'
        f'<th>{"التقنيات" if is_ar else "Technologies"}</th><th>{"السياق" if is_ar else "Context"}</th></tr></thead>'
        f"<tbody>{asset_rows}</tbody></table></div>"
    )

    # 4. Security Findings (KPIs + charts + ALL in-scope findings, zero silent omission!)
    all_f_rows = "".join(
        f"<tr><td><code>{escape_html(f.finding_alias)}</code></td><td><code>{escape_html(f.asset_alias)}</code></td>"
        f"<td>{escape_html(label_category(f.finding_category, lang))}</td><td>{escape_html(f.title)}</td>"
        f"<td>{_severity_badge_html(f.effective_severity, is_ar=is_ar)}</td><td>{escape_html(label_verification_status(f.verification_status, lang))}</td>"
        f"<td><code>{escape_html(f.source_tool)} / {escape_html(f.source_rule)}</code></td>"
        f"<td><code>{escape_html(f.affected_location)}</code></td></tr>"
        for f in doc.findings
    ) or f'<tr><td colspan="8" class="muted">{escape_html("لم تُرصد نتائج أمنية ضمن هذا النطاق." if is_ar else "No findings observed.")}</td></tr>'
    sec4 = (
        f'<h2>4. {"النتائج الأمنية" if is_ar else "Security Findings"} ({len(doc.findings)})</h2>'
        + _render_kpi_cards_html(doc)
        + '<div class="chart-grid">'
        + render_chart_svg(doc.charts.severity_distribution, language=doc.language)
        + render_chart_svg(doc.charts.finding_categories, language=doc.language)
        + render_chart_svg(doc.charts.enrichment_coverage, language=doc.language)
        + "</div>"
        + f'<p class="muted">{escape_html("يُعرض كل سجل نتيجة فريد بالكامل دون أي إسقاط صامت، مع التمييز الصريح بين شدة أداة الفحص ودرجة CVSS الرسمية وحالة التحقق." if is_ar else "Every unique in-scope finding is listed with zero silent omission, explicitly separating scanner severity, official CVSS, and verification status.")}</p>'
        + f'<div class="table-wrap"><table><thead><tr><th>{"المعرف" if is_ar else "Alias"}</th><th>{"الأصل" if is_ar else "Asset"}</th>'
        f'<th>{"الفئة" if is_ar else "Category"}</th><th>{"العنوان" if is_ar else "Title"}</th>'
        f'<th>{"الشدة" if is_ar else "Severity"}</th><th>{"حالة التحقق" if is_ar else "Status"}</th>'
        f'<th>{"الأداة / القاعدة" if is_ar else "Tool / Rule"}</th><th>{"الموقع المتأثر" if is_ar else "Affected Location"}</th></tr></thead>'
        f"<tbody>{all_f_rows}</tbody></table></div>"
    )

    # 5. Evidence (Structured Parsed Table FIRST + Sanitized Original Excerpt + Truncation Distinction!)
    ev_blocks: List[str] = []
    for f in doc.findings:
        if not f.evidence_entries:
            ev_blocks.append(f'<div class="finding-box"><h3><code>{escape_html(f.finding_alias)}</code> — {escape_html(f.title)}</h3><p class="muted">—</p></div>')
            continue
        inner = "".join(_render_evidence_entry_html(e, is_ar) for e in f.evidence_entries)
        ev_blocks.append(f'<div class="finding-box"><h3><code>{escape_html(f.finding_alias)}</code> — {escape_html(f.title)}</h3>{inner}</div>')
    sec5 = f'<h2>5. {"الأدلة المنقّحة" if is_ar else "Evidence"}</h2>' + ("".join(ev_blocks) or '<p class="muted">—</p>')

    # 6. Authoritative References (CVE/CWE/CVSS/EPSS/KEV/OWASP + Provenance + PKB/SKB)
    enr_rows: List[str] = []
    prov_rows: List[str] = []
    seen_prov_erefs: set[str] = set()
    for f in doc.findings:
        for e in f.enrichment_references:
            owasp_all = ", ".join((*e.owasp_2025_categories, *e.owasp_2021_categories, *e.owasp_api_2023_categories)) or "—"
            cwe_disp = f"{e.cwe_id} ({e.cwe_name})" if (e.cwe_id and e.cwe_name) else (e.cwe_id or "—")
            enr_rows.append(
                f"<tr><td><code>{escape_html(f.finding_alias)}</code></td><td><code>{escape_html(e.enrichment_ref_alias)}</code></td>"
                f"<td>{f'<code>{escape_html(e.cve_id)}</code>' if e.cve_id else '—'}</td><td>{f'<code>{escape_html(cwe_disp)}</code>' if cwe_disp != '—' else '—'}</td>"
                f"<td>{escape_html(_format_cvss(e, is_ar))}</td><td>{f'<code>{escape_html(e.cvss_vector)}</code>' if e.cvss_vector else '—'}</td>"
                f"<td>{escape_html(_format_epss(e, is_ar))}</td><td>{escape_html(_format_kev(e, is_ar))}</td>"
                f"<td>{escape_html(owasp_all)}</td></tr>"
            )
            if e.enrichment_ref_alias not in seen_prov_erefs:
                seen_prov_erefs.add(e.enrichment_ref_alias)
                links_html = "<br/>".join(_render_safe_link_html(u) for u in e.official_source_urls) or "—"
                if is_ar:
                    ar_flag_list: List[str] = []
                    if e.is_stale:
                        ar_flag_list.append("قديم (Stale)")
                    if e.is_disputed:
                        ar_flag_list.append("محل خلاف (Disputed)")
                    if e.has_source_divergence:
                        ar_flag_list.append("تباين في المصادر")
                    flags_cell = escape_html("، ".join(ar_flag_list) if ar_flag_list else "سليم (لا يوجد تقادم أو تعارض)")
                else:
                    flags_cell = f"<code>{escape_html(f'stale={e.is_stale}, disputed={e.is_disputed}, divergence={e.has_source_divergence}')}</code>"
                src_disp = e.enrichment_source or e.cvss_source or "—"
                ver_disp = e.enrichment_version or (f"CVSS v{e.cvss_version}" if e.cvss_version else "—")
                prov_rows.append(
                    f"<tr><td><code>{escape_html(e.enrichment_ref_alias)}</code></td><td>{escape_html(src_disp)}</td>"
                    f"<td>{escape_html(ver_disp)}</td><td>{escape_html(label_enrichment_status(e.enrichment_status, lang))}</td>"
                    f"<td>{flags_cell}</td><td>{links_html}</td></tr>"
                )
    kb_rows = "".join(
        f"<tr><td><code>{escape_html(k.knowledge_id)}</code></td><td>{escape_html(label_knowledge_type(k.knowledge_type, lang))}</td>"
        f"<td>{escape_html(k.title)}</td><td>{escape_html(k.source_name)} ({escape_html(k.source_version)})</td>"
        f"<td>{_render_safe_link_html(k.source_url) if k.source_url else escape_html('داخلي موثق بالمستودع (بدون رابط HTTP عام)' if is_ar else 'Repository-backed (no public HTTP URL)')}</td></tr>"
        for k in doc.knowledge_citations
    ) or f'<tr><td colspan="5" class="muted">{"لا توجد استشهادات معرفية مسجلة." if is_ar else "No knowledge citations referenced."}</td></tr>'
    sec6 = (
        f'<h2>6. {"المراجع الأمنية الرسمية" if is_ar else "Authoritative References"}</h2>'
        f'<h3>{"مراجع CVE وCWE وCVSS وEPSS وKEV وOWASP" if is_ar else "CVE, CWE, CVSS, EPSS, KEV & OWASP"}</h3>'
        f'<div class="table-wrap"><table><thead><tr><th>{"النتيجة" if is_ar else "Finding"}</th><th>{"المرجع" if is_ar else "Ref"}</th>'
        f'<th>CVE</th><th>CWE</th><th>CVSS</th><th>{"متجه CVSS" if is_ar else "Vector"}</th><th>EPSS</th><th>KEV</th><th>OWASP</th></tr></thead>'
        f'<tbody>{"".join(enr_rows) or "<tr><td colspan=9 class=muted>—</td></tr>"}</tbody></table></div>'
        f'<h3>{"مصادر المراجع وإصداراتها والروابط الرسمية" if is_ar else "Reference Provenance, Versions & Official URLs"}</h3>'
        f'<div class="table-wrap"><table><thead><tr><th>{"المرجع" if is_ar else "Ref"}</th><th>{"المصدر" if is_ar else "Source"}</th>'
        f'<th>{"الإصدار" if is_ar else "Version"}</th><th>{"الحالة" if is_ar else "Status"}</th>'
        f'<th>{"مؤشرات الجودة" if is_ar else "Quality Flags"}</th><th>{"الروابط الرسمية" if is_ar else "Official URLs"}</th></tr></thead>'
        f'<tbody>{"".join(prov_rows) or "<tr><td colspan=6 class=muted>—</td></tr>"}</tbody></table></div>'
        f'<h3>{"المراجع المعرفية (PKB / SKB)" if is_ar else "Knowledge References (PKB / SKB)"}</h3>'
        f'<div class="table-wrap"><table><thead><tr><th>{"المعرف" if is_ar else "ID"}</th><th>{"النوع" if is_ar else "Type"}</th><th>{"العنوان" if is_ar else "Title"}</th>'
        f'<th>{"المصدر والإصدار" if is_ar else "Source & Version"}</th><th>{"الرابط" if is_ar else "Reference URL"}</th></tr></thead>'
        f"<tbody>{kb_rows}</tbody></table></div>"
    )

    # 7. Finding Analysis
    interp_claims = list(doc.dedup_analysis_claims) or [c for f in doc.findings for c in f.accepted_analysis_claims]
    sec7 = (
        f'<h2>7. {"تحليل النتائج وتفسير الأدلة" if is_ar else "Finding Analysis"}</h2>'
        + _render_claims_list_html(interp_claims, "لا توجد ادعاءات تفسير معتمدة." if is_ar else "No accepted finding analysis claims.", is_ar)
    )

    # 8. Preconditions
    risk_claims = list(doc.dedup_risk_claims) or [c for f in doc.findings for c in f.accepted_precondition_claims]
    sec8_body = (
        _render_obligation_status_table_html(
            doc.findings,
            attr="preconditions_status",
            col_title="حالة شروط الانطباق" if is_ar else "Preconditions Status",
            is_ar=is_ar,
        )
        + (
            f'<p class="muted">{escape_html("تفاصيل شروط الانطباق موثقة ضمن ادعاءات تفسير المخاطر المعتمدة في القسم 10، ولا يتم اختلاق شروط غير مرصودة." if is_ar else "Precondition constraints are documented inside the accepted risk interpretation claims in Section 10; uncollected preconditions are explicitly marked unknown.")}</p>'
            if risk_claims
            else ""
        )
    )
    sec8 = f'<h2>8. {"شروط الانطباق" if is_ar else "Preconditions"}</h2>' + sec8_body

    # 9. Potential Impact (Deduplicated!)
    imp_claims = list(doc.dedup_impact_claims) or [c for f in doc.findings for c in f.accepted_impact_claims]
    sec9_body = (
        _render_claims_list_html(imp_claims, "", is_ar)
        if imp_claims
        else _render_obligation_status_table_html(
            doc.findings,
            attr="impact_status",
            col_title="حالة تقييم التأثيرات المحتملة" if is_ar else "Potential Impact Status",
            is_ar=is_ar,
        )
    )
    sec9 = f'<h2>9. {"التأثيرات المحتملة المدعومة" if is_ar else "Potential Impact"}</h2>' + sec9_body

    # 10. Risk Interpretation (Deduplicated!)
    sec10_body = (
        _render_claims_list_html(risk_claims, "", is_ar)
        if risk_claims
        else _render_obligation_status_table_html(
            doc.findings,
            attr="preconditions_status",
            col_title="حالة تفسير المخاطر" if is_ar else "Risk Interpretation Status",
            is_ar=is_ar,
        )
    )
    sec10 = f'<h2>10. {"تفسير المخاطر" if is_ar else "Risk Interpretation"}</h2>' + sec10_body

    # 11. Remediation (Deduplicated, Read-only!)
    rem_only = list(doc.key_recommendations) or [c for f in doc.findings for c in f.accepted_remediation_claims]
    sec11 = (
        f'<h2>11. {"توصيات المعالجة" if is_ar else "Remediation"}</h2>'
        f'<p class="muted">{escape_html("تنبيه أمان: جميع توصيات المعالجة معروضة للقراءة والمراجعة الهندسية اليدوية فقط ولا يتم تنفيذ أي أوامر أو شيفرات برمجية تلقائيًا." if is_ar else "Security Notice: All remediation guidance is read-only for manual engineering review and never auto-executed.")}</p>'
        + _render_claims_list_html(rem_only, "لا توجد توصيات معالجة معتمدة إضافية." if is_ar else "No additional accepted remediation claims.", is_ar)
    )

    # 12. Remediation Priorities (Deduplicated!)
    prio_only = list(doc.remediation_priorities) or [c for f in doc.findings for c in f.accepted_priority_claims]
    sec12 = (
        f'<h2>12. {"أولويات المعالجة" if is_ar else "Remediation Priorities"}</h2>'
        + _render_claims_list_html(prio_only, "لا توجد أولويات معالجة إضافية معتمدة." if is_ar else "No separate accepted remediation priority claims.", is_ar)
    )

    # 13. Limitations (Cleanly Separated: Scan-Wide / Finding-Specific / Batch-Scoped!)
    sw_texts = list(doc.scan_wide_limitations or doc.analysis_limitations)
    sw_items = [f"<li>{escape_html(u)}</li>" for u in sw_texts]
    for dl in doc.data_limitations:
        if dl.detail not in sw_texts:
            sw_items.append(
                f"<li><strong>{escape_html(dl.limitation_code)}</strong> ({escape_html(label_availability(dl.availability_state.value, lang))}): {escape_html(dl.detail)}</li>"
            )
    fs_items = [f"<li>{escape_html(u)}</li>" for u in doc.finding_specific_limitations]
    bs_items = [f"<li>{escape_html(u)}</li>" for u in doc.batch_scoped_notes]
    sec13 = (
        f'<h2>13. {"القيود وعدم اليقين" if is_ar else "Limitations"}</h2>'
        f'<h3>{"قيود الفحص العامة" if is_ar else "Scan-Wide Limitations"}</h3><ul>{"".join(sw_items) or "<li>—</li>"}</ul>'
        + (
            f'<h3>{"قيود خاصة بالنتائج" if is_ar else "Finding-Specific Limitations"}</h3><ul>{"".join(fs_items)}</ul>'
            if fs_items
            else ""
        )
        + (
            f'<h3>{"ملاحظات خاصة بدفعات التحليل (ليست غيابًا عامًا للأدلة)" if is_ar else "Batch-Scoped Notes (Not Scan-Wide Evidence Absence)"}</h3><ul>{"".join(bs_items)}</ul>'
            if bs_items
            else ""
        )
    )

    # 14. Validation & Provenance
    sec14 = (
        f'<h2>14. {"التحقق ومصدر التقرير" if is_ar else "Validation & Provenance"}</h2>'
        + render_chart_svg(doc.charts.analysis_coverage, language=doc.language)
        + _render_provenance_table_html(doc)
    )

    return (
        sec1 + sec2 + sec3 + sec4 + sec5 + sec6 + sec7
        + sec8 + sec9 + sec10 + sec11 + sec12 + sec13 + sec14
    )


def render_html_report(doc: ReportDocument) -> str:
    """Renders a self-contained, CSP-hardened, XSS-escaped YemScan HTML5 Executive or Technical report."""
    is_ar = doc.language == "ar"
    direction = "rtl" if is_ar else "ltr"
    body_html = _render_executive_html_body(doc) if doc.audience == "executive" else _render_technical_html_body(doc)
    footer_html = (
        f"محرك تقارير YemScan ISAE (<code>{escape_html(doc.provenance.reporting_engine_version)}</code>) | "
        f"القالب (<code>{escape_html(doc.provenance.template_version)}</code>) | "
        f"المصدر: <code>{escape_html(doc.provenance.report_origin)}</code> | "
        f"بصمة اللقطة المرجعية: <code>{escape_html(doc.provenance.reference_snapshot_digest[:16])}...</code>"
        if is_ar
        else f"YemScan ISAE Reporting Engine {escape_html(doc.provenance.reporting_engine_version)} | "
        f"Template {escape_html(doc.provenance.template_version)} | "
        f"Origin: {escape_html(doc.provenance.report_origin)} | "
        f"Snapshot: {escape_html(doc.provenance.reference_snapshot_digest[:16])}..."
    )
    return (
        f'<!DOCTYPE html>\n<html lang="{escape_html(doc.language)}" dir="{direction}">\n<head>\n'
        f'<meta charset="UTF-8"/>\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1.0"/>\n'
        f'<meta http-equiv="Content-Security-Policy" content="{escape_html(ISAE_REPORT_HTML_META_CSP)}"/>\n'
        f"<title>{escape_html(doc.title)}</title>\n"
        f"<style>{_REPORT_CSS}</style>\n</head>\n<body>\n"
        f'<main class="container">\n'
        f'<header class="header">'
        f'<div class="brand">YemScan Intelligent Security Analysis Engine (ISAE)</div>'
        f"<h1>{escape_html(doc.title)}</h1>"
        f"{_render_provenance_banners_html(doc)}"
        f"</header>\n"
        f"{body_html}\n"
        f'<footer class="footer">{footer_html}</footer>\n</main>\n</body>\n</html>\n'
    )


def render_markdown_report(doc: ReportDocument) -> str:
    """Renders a clean, untrusted-HTML-neutralized GFM Markdown Executive or Technical report."""
    is_ar = doc.language == "ar"
    p = doc.provenance
    st = doc.computed_statistics
    lines: List[str] = []
    if is_ar:
        lines.append('<div dir="rtl">')
        lines.append("")
    lines.append(f"# {escape_markdown_untrusted(doc.title)}")
    lines.append("")
    lines.append(f"> **{'مصدر التقرير' if is_ar else 'Report Origin'}:** {escape_markdown_untrusted(p.provenance_label)} (`{p.report_origin}`)")
    if not p.operational_production_eligible:
        lines.append(
            f"> **{'حالة الإنتاج' if is_ar else 'Production Status'}:** "
            + ("غير مؤهل للتشغيل الإنتاجي (بيئة اختبار اصطناعي معزولة)." if is_ar else "NON-PRODUCTION (Isolated synthetic test environment).")
        )
    if doc.zero_findings_security_disclaimer:
        lines.append(f"> **{'تنبيه تغطية' if is_ar else 'Coverage Notice'}:** {escape_markdown_untrusted(doc.zero_findings_security_disclaimer)}")
    lines.append("")

    if doc.audience == "executive":
        lines.append(f"## 1. {'معلومات التقرير ونطاق الفحص' if is_ar else 'Report Information & Scan Scope'}")
        lines.append(f"- **{'الهدف' if is_ar else 'Target'}:** `{escape_markdown_untrusted(doc.target_display)}`")
        lines.append(f"- **{'معرف التقرير' if is_ar else 'Report ID'}:** `{doc.report_id}` | **{'معرف التحليل' if is_ar else 'Analysis ID'}:** `{p.analysis_id or 'N/A (Non-AI)'}`")
        lines.append(f"- **{'معرف الفحص' if is_ar else 'Scan ID'}:** `{doc.scan_id}` | **{'وضع الفحص' if is_ar else 'Mode'}:** `{doc.scan_mode}` | **{'الحالة' if is_ar else 'Status'}:** `{doc.scan_status}`")
        lines.append(f"- **{'الأدوات المسجلة' if is_ar else 'Recorded Tools'}:** {', '.join(f'`{t.tool_name}` ({t.status})' for t in doc.tool_executions) or '—'}")
        obs_techs_md = ", ".join(dict.fromkeys(tech for a in doc.assets for tech in (*a.technologies, *((a.webserver,) if a.webserver else ())) if tech)) or "—"
        lines.append(f"- **{'التقنيات المرصودة' if is_ar else 'Observed Technologies'}:** {escape_markdown_untrusted(obs_techs_md)}")
        lines.append("")
        lines.append(f"## 2. {'الملخص التنفيذي' if is_ar else 'Executive Summary'}")
        for pt in doc.executive_summary_points:
            lines.append(f"- {escape_markdown_untrusted(pt)}")
        lines.append("")
        lines.append(f"## 3. {'المؤشرات الأمنية الرئيسية' if is_ar else 'Key Security Metrics'}")
        cvss_txt = f"{st.cvss_coverage_percentage:.1f}% ({st.vulnerabilities_with_verified_cvss_count}/{st.vulnerability_count})" if st.vulnerability_count > 0 else "N/A"
        lines.append(
            f"| {'المؤشر' if is_ar else 'Metric'} | {'القيمة' if is_ar else 'Value'} |\n|---|---|\n"
            f"| {'الأصول المكتشفة' if is_ar else 'Discovered Assets'} | {len(doc.assets)} |\n"
            f"| {'أصول بها نتائج أمنية' if is_ar else 'Assets with Findings'} | {doc.assets_with_findings_count} |\n"
            f"| {'النتائج الفريدة' if is_ar else 'Unique Findings'} | {doc.unique_finding_count} |\n"
            f"| {'أنواع المشكلات المميزة' if is_ar else 'Distinct Issue Types'} | {doc.distinct_issue_type_count or doc.unique_finding_count} |\n"
            f"| {'الثغرات الأمنية' if is_ar else 'Vulnerabilities'} | {st.vulnerability_count} |\n"
            f"| {'اكتشافات تقنية' if is_ar else 'Technology Detections'} | {st.technology_detection_count} |\n"
            f"| {'تغطية CVSS الرسمية' if is_ar else 'Official CVSS Coverage'} | {cvss_txt} |"
        )
        lines.append("")
        lines.append(f"## 4. {'توزيع النتائج حسب الشدة' if is_ar else 'Severity Distribution'}")
        for b in doc.charts.severity_distribution.bars:
            pct_s = f" ({b.percentage:.1f}%)" if b.percentage is not None else ""
            lines.append(f"- {escape_markdown_untrusted(b.label)}: **{b.count}**{pct_s}")
        lines.append("")
        lines.append(f"## 5. {'أهم المشكلات الأمنية' if is_ar else 'Top Security Issues'}")
        lines.append(f"*{escape_markdown_untrusted(doc.executive_top_findings_policy_note)}*")
        lines.append("")
        for f in doc.findings[: doc.executive_top_findings_limit]:
            cvss = ", ".join(_format_cvss(e, is_ar) for e in f.enrichment_references) or ("غير متوفرة" if is_ar else "Unavailable")
            lines.append(f"- **`{f.finding_alias}`** ({f.asset_alias}) [{f.effective_severity.upper()} | {f.verification_status}] {escape_markdown_untrusted(f.title)} — CVSS: {cvss}")
        lines.append("")
        lines.append(f"## 6. {'التأثيرات والمخاطر المدعومة' if is_ar else 'Supported Impacts & Risk Context'}")
        imp_claims = list(doc.dedup_impact_claims) or [c for f in doc.findings for c in f.accepted_impact_claims]
        if imp_claims:
            for c in imp_claims:
                ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
                lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        else:
            lines.append("- " + ("لا توجد خسائر مالية أو أهمية مؤسسية مختلقة." if is_ar else "No fabricated financial losses or business criticality scores."))
        lines.append("")
        lines.append(f"## 7. {'أولويات المعالجة والتوصيات' if is_ar else 'Remediation Priorities & Recommendations'}")
        for c in doc.remediation_priorities:
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            prio_tag = f" [{c.remediation_priority}]" if c.remediation_priority else ""
            lines.append(f"- `{ids_disp}`{prio_tag} ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        for c in doc.key_recommendations:
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
            for stp in c.remediation_steps:
                lines.append(f"  - {escape_markdown_untrusted(stp)}")
        lines.append("")
        lines.append(f"## 8. {'تغطية الفحص والتحليل' if is_ar else 'Scan & Analysis Coverage'}")
        lines.append(f"- **{'حالة التغطية' if is_ar else 'Coverage Status'}:** `{p.coverage_status.value}`")
        if doc.tool_coverage_disclosure:
            lines.append(f"- {escape_markdown_untrusted(doc.tool_coverage_disclosure)}")
        lines.append("")
        lines.append(f"## 9. {'القيود الرئيسية' if is_ar else 'Key Limitations'}")
        md_exec_sw = list(doc.scan_wide_limitations or doc.analysis_limitations)
        for u in md_exec_sw:
            lines.append(f"- {escape_markdown_untrusted(u)}")
        for dl in doc.data_limitations:
            if dl.detail not in md_exec_sw:
                lines.append(f"- `{dl.limitation_code}` ({dl.availability_state.value}): {escape_markdown_untrusted(dl.detail)}")
        lines.append("")
        lines.append(f"## 10. {'معلومات مصدر التقرير وملحق التدقيق' if is_ar else 'Report Source & Audit Reference'}")
    else:
        lines.append(f"## 1. {'نطاق الفحص والمنهجية' if is_ar else 'Scan Scope & Methodology'}")
        lines.append(f"- **{'الهدف' if is_ar else 'Target'}:** `{escape_markdown_untrusted(doc.target_display)}` | **Scan ID:** `{doc.scan_id}` | **Report ID:** `{doc.report_id}` | **Analysis ID:** `{p.analysis_id or 'N/A'}`")
        lines.append(f"- **Mode:** `{doc.scan_mode}` ({label_scan_mode(doc.scan_mode, doc.language)}) | **Status:** `{doc.scan_status}`")
        if (doc.scan_mode or "").strip().lower() == "independent":
            lines.append("- **Methodology:** Independent single-tool scan directly targeting the specified scope without prior sequential discovery stages, followed by reference enrichment and VG-01..VG-15 validated analysis.")
        else:
            lines.append("- **Methodology:** Sequential multi-stage pipeline separating discovery, probing, vulnerability scanning, reference enrichment, and VG-01..VG-15 validated analysis.")
        lines.append("")
        lines.append(f"## 2. {'حالة تنفيذ الأدوات' if is_ar else 'Tool Execution Status'}")
        if doc.tool_coverage_disclosure:
            lines.append(f"> {escape_markdown_untrusted(doc.tool_coverage_disclosure)}")
        for t in doc.tool_executions:
            lines.append(f"- `{t.tool_name}`: status=`{t.status}`, duration={t.duration_sec}s, error=`{t.error_code or 'none'}`")
        lines.append("")
        lines.append(f"## 3. {'الأصول والتقنيات المكتشفة' if is_ar else 'Assets & Technologies'}")
        for a in doc.assets:
            ws_safe = escape_markdown_untrusted(a.webserver or "—")
            tech_safe = ", ".join(escape_markdown_untrusted(t) for t in a.technologies) or "—"
            lines.append(f"- `{a.asset_alias}` ({a.asset_type}): `{escape_markdown_untrusted(a.display_value)}` | ports={list(a.open_ports)} | webserver=`{ws_safe}` | tech={tech_safe}")
        lines.append("")
        lines.append(f"## 4. {'النتائج الأمنية' if is_ar else 'Security Findings'} ({len(doc.findings)})")
        lines.append(f"- Assets={len(doc.assets)}, AssetsWithFindings={doc.assets_with_findings_count}, Unique={doc.unique_finding_count}, DistinctTypes={doc.distinct_issue_type_count or doc.unique_finding_count}, Vuln={st.vulnerability_count}, VerifiedCVSS={st.vulnerabilities_with_verified_cvss_count}/{st.vulnerability_count}")
        for f in doc.findings:
            lines.append(f"- **`{f.finding_alias}`** (`{f.asset_alias}` | {f.finding_category} | {f.effective_severity.upper()} | {f.verification_status}): {escape_markdown_untrusted(f.title)} @ `{escape_markdown_untrusted(f.affected_location)}`")
        lines.append("")
        lines.append(f"## 5. {'الأدلة المنقّحة' if is_ar else 'Evidence'}")
        for f in doc.findings:
            for e in f.evidence_entries:
                lines.append(f"- `{f.finding_alias}` -> `{e.evidence_alias}` ({escape_markdown_untrusted(e.evidence_source)}/{escape_markdown_untrusted(e.evidence_type)}, collection_truncated={e.collection_truncated}, display_truncated={e.display_truncated}, SHA-256 `{e.integrity_hash[:16]}...`)")
                for it in e.parsed_items:
                    std_tag = ", ".join(it.wstg_tags) if it.wstg_tags else (it.module or "—")
                    lines.append(f"  - `{escape_markdown_untrusted((it.method or '') + ' ' + (it.path or '')).strip()}` [{escape_markdown_untrusted(it.module or '')} | {escape_markdown_untrusted(std_tag)}] HTTP {it.status_code or '—'}: {escape_markdown_untrusted(it.info or it.subkey or '—')}")
                safe_excerpt = escape_markdown_untrusted(e.sanitized_excerpt).replace("```", "` ` `")
                lines.append("  ```text")
                for ex_ln in safe_excerpt.splitlines():
                    lines.append(f"  {ex_ln}")
                lines.append("  ```")
        lines.append("")
        lines.append(f"## 6. {'المراجع الأمنية الرسمية' if is_ar else 'Authoritative References'}")
        for f in doc.findings:
            for e in f.enrichment_references:
                lines.append(f"- `{f.finding_alias}` / `{e.enrichment_ref_alias}`: CVE=`{e.cve_id or '—'}`, CWE=`{e.cwe_id or '—'}`, CVSS=`{_format_cvss(e, is_ar)}`, EPSS=`{_format_epss(e, is_ar)}`, KEV=`{_format_kev(e, is_ar)}`, source=`{escape_markdown_untrusted(e.enrichment_source or '—')}`")
        for k in doc.knowledge_citations:
            lines.append(f"- `{k.knowledge_id}` ({k.knowledge_type}): {escape_markdown_untrusted(k.title)} — {escape_markdown_untrusted(k.source_name)} ({k.source_version})")
        lines.append("")
        lines.append(f"## 7. {'تحليل النتائج وتفسير الأدلة' if is_ar else 'Finding Analysis'}")
        for c in (doc.dedup_analysis_claims or tuple(cl for f in doc.findings for cl in f.accepted_analysis_claims)):
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        lines.append("")
        lines.append(f"## 8. {'شروط الانطباق' if is_ar else 'Preconditions'}")
        for f in doc.findings:
            lines.append(f"- `{f.finding_alias}`: `{f.preconditions_status}`")
        lines.append("")
        lines.append(f"## 9. {'التأثيرات المحتملة المدعومة' if is_ar else 'Potential Impact'}")
        for c in (doc.dedup_impact_claims or tuple(cl for f in doc.findings for cl in f.accepted_impact_claims)):
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        lines.append("")
        lines.append(f"## 10. {'تفسير المخاطر' if is_ar else 'Risk Interpretation'}")
        for c in (doc.dedup_risk_claims or tuple(cl for f in doc.findings for cl in f.accepted_precondition_claims)):
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        lines.append("")
        lines.append(f"## 11. {'توصيات المعالجة' if is_ar else 'Remediation'}")
        for c in (doc.key_recommendations or tuple(cl for f in doc.findings for cl in f.accepted_remediation_claims)):
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            lines.append(f"- `{ids_disp}` ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
            for stp in c.remediation_steps:
                lines.append(f"  - {escape_markdown_untrusted(stp)}")
        lines.append("")
        lines.append(f"## 12. {'أولويات المعالجة' if is_ar else 'Remediation Priorities'}")
        for c in (doc.remediation_priorities or tuple(cl for f in doc.findings for cl in f.accepted_priority_claims)):
            ids_disp = ", ".join(c.merged_claim_ids) if len(c.merged_claim_ids) > 1 else c.claim_id
            prio_tag = f" [{c.remediation_priority}]" if c.remediation_priority else ""
            lines.append(f"- `{ids_disp}`{prio_tag} ({', '.join(c.subject_refs)}): {escape_markdown_untrusted(c.statement)}")
        lines.append("")
        lines.append(f"## 13. {'القيود وعدم اليقين' if is_ar else 'Limitations'}")
        md_sw = list(doc.scan_wide_limitations or doc.analysis_limitations)
        for u in md_sw:
            lines.append(f"- {escape_markdown_untrusted(u)}")
        for dl in doc.data_limitations:
            if dl.detail not in md_sw:
                lines.append(f"- `{dl.limitation_code}` ({dl.availability_state.value}): {escape_markdown_untrusted(dl.detail)}")
        for u in doc.finding_specific_limitations:
            lines.append(f"- [Finding-Specific] {escape_markdown_untrusted(u)}")
        for u in doc.batch_scoped_notes:
            lines.append(f"- [Batch-Scoped] {escape_markdown_untrusted(u)}")
        lines.append("")
        lines.append(f"## 14. {'التحقق ومصدر التقرير' if is_ar else 'Validation & Provenance'}")

    lines.append(f"- **Report ID:** `{doc.report_id}` | **Analysis ID:** `{p.analysis_id or 'N/A (Non-AI)'}`")
    lines.append(f"- **Origin:** `{p.report_origin}` | **Provider/Model:** `{p.provider_name or 'Non-AI'} / {p.actual_model_id or 'None'}`")
    lines.append(f"- **Validation:** `{p.validation_status.value if p.validation_status else 'NOT_APPLICABLE'}` | **Coverage:** `{p.coverage_status.value}` | **BindingProof Verified:** `{p.binding_proof_verified}`")
    lines.append(f"- **Snapshot SHA-256:** `{p.reference_snapshot_digest}` | **Input Fingerprint:** `{p.input_fingerprint}`")
    lines.append(f"- **Analysis Hash:** `{p.analysis_content_hash or 'N/A'}` | **Engine/Template:** `{p.reporting_engine_version} / {p.template_version}`")
    if is_ar:
        lines.append("")
        lines.append("</div>")
    return "\n".join(lines) + "\n"


def render_pdf_report(doc: ReportDocument) -> bytes:
    """
    Renders a unified, publication-grade multi-page PDF 1.4 document directly from `ReportDocument`
    with native TrueType Unicode RTL Arabic & LTR English support, Cover Page, formatted tables,
    vector bar charts, running headers/footers with Page X of Y, and ZERO silent truncation.
    """
    return render_unified_pdf_report(doc)


def render_report(
    doc: ReportDocument,
    report_format: ReportFormat,
    *,
    now: Optional[datetime] = None,
) -> RenderedReportArtifact:
    """Renders `doc` into the requested format (`html` supports `ar`/`en`; `markdown`/`json`/`pdf` support `en` only)."""
    if doc.language == "ar" and report_format != "html":
        from core.ai_analysis.exceptions import ContractViolationError

        raise ContractViolationError(
            f"LANGUAGE_FORMAT_UNSUPPORTED: Arabic ('ar') is supported only for 'html' reports (got {report_format!r}); "
            "other formats ('markdown', 'json', 'pdf') support English ('en') only."
        )
    ts = now if now is not None else datetime.now(timezone.utc)
    if report_format == "html":
        raw_bytes = render_html_report(doc).encode("utf-8")
        media_type = "text/html; charset=utf-8"
        ext = "html"
        csp = ISAE_REPORT_HTML_CSP_HEADER
    elif report_format == "markdown":
        raw_bytes = render_markdown_report(doc).encode("utf-8")
        media_type = "text/markdown; charset=utf-8"
        ext = "md"
        csp = None
    elif report_format == "json":
        raw_bytes = canonical_dumps(doc.model_dump(mode="json")).encode("utf-8")
        media_type = "application/json; charset=utf-8"
        ext = "json"
        csp = None
    elif report_format == "pdf":
        raw_bytes = render_pdf_report(doc)
        media_type = "application/pdf"
        ext = "pdf"
        csp = None
    else:
        raise ValueError(f"Unsupported report_format: {report_format!r}")

    report_type = f"{doc.audience}_{ext}"
    digest = hashlib.sha256(raw_bytes).hexdigest()
    filename = sanitize_download_filename(report_type, doc.report_id, ext)
    return RenderedReportArtifact(
        report_id=doc.report_id,
        audience=doc.audience,
        report_format=report_format,
        report_type=report_type,
        report_origin=doc.provenance.report_origin,
        media_type=media_type,
        filename=filename,
        content_bytes=raw_bytes,
        content_hash=digest,
        size_bytes=len(raw_bytes),
        template_version=REPORT_TEMPLATE_VERSION,
        csp_header=csp,
        rendered_at=ts,
    )
