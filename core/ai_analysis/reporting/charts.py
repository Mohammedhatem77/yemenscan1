"""
Deterministic Statistics Charts & Offline Inline SVG Generator (Phase 12 — Section 7).

Guarantees:
- Uses ONLY system-computed authoritative numbers (`ComputedStatistics`, `ToolExecutionSummary`,
  `CoverageDetails`, `InternalAssetRecord`, `EnrichmentReference`).
- ZERO fabricated risk percentages, ZERO fabricated scores, ZERO conversion of missing CVSS to 0.0.
- Explicitly distinguishes missing/uncollected data from zero values.
- Generates 100% self-contained, escaped inline SVG charts (ZERO JavaScript, ZERO external URLs/CDNs).
"""

from __future__ import annotations

import html
from collections import Counter
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.contracts.inputs import ComputedStatistics, InternalAssetRecord, ToolExecutionSummary
from core.ai_analysis.contracts.lifecycle import CoverageDetails
from core.ai_analysis.reporting.contracts import (
    ReportChartBar,
    ReportChartDataset,
    ReportChartsBundle,
    ReportLanguage,
)
from core.ai_analysis.reporting.i18n import label_asset_type


def _pct(count: int, denom: int) -> Optional[float]:
    if denom <= 0:
        return None
    return round((count / denom) * 100.0, 1)


def build_charts_bundle(
    *,
    stats: ComputedStatistics,
    assets: Sequence[InternalAssetRecord],
    tool_executions: Sequence[ToolExecutionSummary],
    coverage_details: Optional[CoverageDetails],
    language: ReportLanguage = "ar",
    scan_mode: str = "sequential",
) -> ReportChartsBundle:
    """Computes all 6 required deterministic chart datasets from authoritative facts."""
    is_ar = language == "ar"

    # 1. Severity Distribution (system-computed severity counts; unknown stays distinct!)
    sev = stats.severity_counts
    sev_denom = stats.total_observations
    sev_specs = (
        ("critical", "حرج (Critical)" if is_ar else "Critical", sev.critical, "#dc2626"),
        ("high", "عالٍ (High)" if is_ar else "High", sev.high, "#ea580c"),
        ("medium", "متوسط (Medium)" if is_ar else "Medium", sev.medium, "#d97706"),
        ("low", "منخفض (Low)" if is_ar else "Low", sev.low, "#2563eb"),
        ("informational", "معلوماتي (Info)" if is_ar else "Informational", sev.informational, "#0891b2"),
        ("unknown", "غير مصنّف (Unknown)" if is_ar else "Unknown", sev.unknown, "#64748b"),
    )
    severity_chart = ReportChartDataset(
        chart_id="severity_distribution",
        title="توزيع النتائج حسب الشدة (Severity Distribution)" if is_ar else "Severity Distribution",
        subtitle=(
            "قيم محسوبة نظاميًا من اللقطة المرجعية (الشدة غير المصنّفة معروضة بشكل مستقل)."
            if is_ar
            else "System-computed counts from the authoritative snapshot (unknown severity separated)."
        ),
        total_denominator=sev_denom,
        data_available=sev_denom > 0,
        availability_note=(
            "لم تُسجّل ملاحظات أمنية ضمن هذا النطاق؛ غياب النتائج لا يثبت أمان الهدف."
            if (sev_denom == 0 and is_ar)
            else ("No observations recorded; zero findings does not prove target security." if sev_denom == 0 else None)
        ),
        bars=tuple(
            ReportChartBar(key=k, label=lbl, count=cnt, percentage=_pct(cnt, sev_denom), color_hex=col)
            for k, lbl, cnt, col in sev_specs
        ),
    )

    # 2. Finding Categories (Vulnerabilities vs Technology Detections vs Informational)
    cat_denom = stats.total_observations
    cat_chart = ReportChartDataset(
        chart_id="finding_categories",
        title="تصنيف النتائج الأمنية" if is_ar else "Finding Categories",
        subtitle=(
            "فصل صريح بين الثغرات واكتشافات التقنيات والملاحظات المعلوماتية."
            if is_ar
            else "Explicit separation between vulnerabilities, technology detections, and informational findings."
        ),
        total_denominator=cat_denom,
        data_available=cat_denom > 0,
        availability_note=(
            "لا توجد ملاحظات مصنّفة ضمن هذا الفحص."
            if (cat_denom == 0 and is_ar)
            else ("No categorized findings in this scan." if cat_denom == 0 else None)
        ),
        bars=(
            ReportChartBar(
                key="vulnerability",
                label="ثغرات أمنية" if is_ar else "Vulnerabilities",
                count=stats.vulnerability_count,
                percentage=_pct(stats.vulnerability_count, cat_denom),
                color_hex="#b91c1c",
            ),
            ReportChartBar(
                key="technology_detection",
                label="اكتشافات تقنية" if is_ar else "Technology Detections",
                count=stats.technology_detection_count,
                percentage=_pct(stats.technology_detection_count, cat_denom),
                color_hex="#0284c7",
            ),
            ReportChartBar(
                key="informational",
                label="ملاحظات معلوماتية" if is_ar else "Informational",
                count=stats.informational_count,
                percentage=_pct(stats.informational_count, cat_denom),
                color_hex="#475569",
            ),
        ),
    )

    # 3. Asset & Service Distribution
    asset_counts = Counter(a.asset_type for a in assets)
    asset_denom = len(assets)
    palette = ("#0f766e", "#1d4ed8", "#7c3aed", "#0369a1", "#4338ca", "#334155")
    asset_bars: List[ReportChartBar] = []
    for idx, (atype, cnt) in enumerate(sorted(asset_counts.items())):
        asset_bars.append(
            ReportChartBar(
                key=f"asset_{atype}",
                label=label_asset_type(atype, language),
                count=cnt,
                percentage=_pct(cnt, asset_denom),
                color_hex=palette[idx % len(palette)],
            )
        )
    api_count = sum(1 for a in assets if a.is_api)
    if asset_denom > 0:
        asset_bars.append(
            ReportChartBar(
                key="api_tagged_assets",
                label="أصول مصنّفة كـ API" if is_ar else "API-Tagged Assets",
                count=api_count,
                percentage=_pct(api_count, asset_denom),
                color_hex="#0d9488",
            )
        )
    asset_chart = ReportChartDataset(
        chart_id="asset_service_distribution",
        title="توزيع الأصول والخدمات المكتشفة" if is_ar else "Asset & Service Distribution",
        subtitle=(
            "الأصول المكتشفة ضمن نطاق الفحص حسب النوع وسياق واجهات API."
            if is_ar
            else "Discovered in-scope assets grouped by type and API context."
        ),
        total_denominator=asset_denom,
        data_available=asset_denom > 0,
        availability_note=(
            "لم تُسجّل أصول مكتشفة في اللقطة المرجعية."
            if (asset_denom == 0 and is_ar)
            else ("No discovered assets recorded in snapshot." if asset_denom == 0 else None)
        ),
        bars=tuple(asset_bars),
    )

    # 4. Enrichment CVSS Coverage (NEVER turns unavailable CVSS into 0.0!)
    vuln_denom = stats.vulnerability_count
    enrich_chart = ReportChartDataset(
        chart_id="enrichment_coverage",
        title="تغطية درجات CVSS الموثقة" if is_ar else "Enrichment CVSS Coverage",
        subtitle=(
            "يميز بين الثغرات ذات درجة CVSS الموثقة والثغرات التي لا تتوفر لها درجة CVSS (دون تحويلها إلى صفر)."
            if is_ar
            else "Distinguishes verified CVSS scores from unavailable CVSS (never coerced to 0.0)."
        ),
        total_denominator=vuln_denom,
        data_available=vuln_denom > 0,
        availability_note=(
            "لا توجد ثغرات مصنفة لحساب تغطية CVSS (غير منطبق)."
            if (vuln_denom == 0 and is_ar)
            else ("No vulnerability findings to compute CVSS coverage (NOT_APPLICABLE)." if vuln_denom == 0 else None)
        ),
        bars=(
            ReportChartBar(
                key="verified_cvss",
                label="CVSS موثقة" if is_ar else "Verified CVSS",
                count=stats.vulnerabilities_with_verified_cvss_count,
                percentage=_pct(stats.vulnerabilities_with_verified_cvss_count, vuln_denom),
                color_hex="#15803d",
            ),
            ReportChartBar(
                key="without_verified_cvss",
                label="بدون CVSS رسمية (غير متوفرة)" if is_ar else "Without Verified CVSS",
                count=stats.vulnerabilities_without_verified_cvss_count,
                percentage=_pct(stats.vulnerabilities_without_verified_cvss_count, vuln_denom),
                color_hex="#b45309",
            ),
            ReportChartBar(
                key="stale_cvss",
                label="مراجع CVSS قديمة" if is_ar else "Stale CVSS References",
                count=stats.vulnerabilities_with_stale_cvss_count,
                percentage=_pct(stats.vulnerabilities_with_stale_cvss_count, vuln_denom),
                color_hex="#64748b",
            ),
        ),
    )

    # 5. Scan Tool Coverage
    tool_denom = len(tool_executions)
    t_success = sum(1 for t in tool_executions if t.status in ("success", "empty"))
    t_failed = sum(1 for t in tool_executions if t.status in ("failed", "timeout"))
    t_skipped = sum(1 for t in tool_executions if t.status in ("skipped", "not_run"))
    recorded_names = ", ".join(t.tool_name for t in tool_executions)
    is_independent = (scan_mode or "").strip().lower() == "independent"
    partial_tool_note: Optional[str] = None
    if tool_denom == 0:
        partial_tool_note = (
            "بيانات تنفيذ الأدوات غير متوفرة في اللقطة."
            if is_ar
            else "Tool execution summaries unavailable in snapshot."
        )
    elif tool_denom == 1:
        if is_independent:
            partial_tool_note = (
                f"نطاق الفحص المستقل: تم تنفيذ أداة واحدة مستقلة ({recorded_names}) حسب طلب المستخدم؛ النسبة المئوية تعكس تنفيذ هذه الأداة فقط ولا تمثل سلسلة فحص متسلسل متعددة المراحل."
                if is_ar
                else f"Independent scan scope: Executed single standalone tool ({recorded_names}) by design; percentages reflect this standalone tool only and not a multi-stage sequential pipeline."
            )
        else:
            partial_tool_note = (
                f"ملاحظة تغطية: سجّل الفحص أداة واحدة فقط في سجل التنفيذ ({recorded_names})؛ النسبة المئوية تخص الأدوات المسجلة فقط ولا تعني اكتمال بقية أدوات السلسلة غير المسجلة."
                if is_ar
                else f"Coverage note: Only 1 tool ({recorded_names}) is recorded in tool_executions; percentages reflect recorded tools only and do not verify unrecorded upstream pipeline tools."
            )
    scan_cov_chart = ReportChartDataset(
        chart_id="scan_coverage",
        title=(
            ("تغطية الأداة المستقلة" if is_ar else "Independent Tool Execution Coverage")
            if is_independent
            else ("تغطية أدوات الفحص المسجلة" if is_ar else "Recorded Scan Tool Coverage")
        ),
        subtitle=(
            (
                "حالة تنفيذ الأداة المستقلة المسجلة فعليًا في جلسة الفحص المستقل."
                if is_ar
                else "Execution status of the standalone tool recorded in this independent scan session."
            )
            if is_independent
            else (
                "حالة تنفيذ الأدوات المسجلة فعليًا في سجل تنفيذ جلسة الفحص."
                if is_ar
                else "Execution status of tools explicitly recorded in this scan session."
            )
        ),
        total_denominator=tool_denom,
        data_available=tool_denom > 0,
        availability_note=partial_tool_note,
        bars=(
            ReportChartBar(
                key="tools_completed",
                label="مكتملة بنجاح" if is_ar else "Completed (Success/Empty)",
                count=t_success,
                percentage=_pct(t_success, tool_denom),
                color_hex="#15803d",
            ),
            ReportChartBar(
                key="tools_failed",
                label="فاشلة أو منتهية المهلة" if is_ar else "Failed / Timeout",
                count=t_failed,
                percentage=_pct(t_failed, tool_denom),
                color_hex="#dc2626",
            ),
            ReportChartBar(
                key="tools_skipped",
                label="متجاوزة أو لم تُشغّل" if is_ar else "Skipped / Not Run",
                count=t_skipped,
                percentage=_pct(t_skipped, tool_denom),
                color_hex="#64748b",
            ),
        ),
    )

    # 6. Analysis Coverage
    if coverage_details is not None:
        a_total = len(coverage_details.expected_finding_ids)
        a_proc = len(coverage_details.processed_finding_ids)
        a_miss = len(coverage_details.missing_finding_ids)
        b_total = coverage_details.batches_total
        analysis_cov_chart = ReportChartDataset(
            chart_id="analysis_coverage",
            title="تغطية التحليل الأمني والتحقق (Analysis Coverage)" if is_ar else "Analysis & Validation Coverage",
            subtitle=(
                f"الدفعات الناجحة: {coverage_details.batches_succeeded}/{b_total} | التجميع النهائي: {'مكتمل' if coverage_details.synthesis_completed else 'غير مكتمل'}."
                if is_ar
                else f"Batches succeeded: {coverage_details.batches_succeeded}/{b_total} | Final synthesis: {'completed' if coverage_details.synthesis_completed else 'incomplete'}."
            ),
            total_denominator=max(a_total, b_total),
            data_available=(a_total > 0 or b_total > 0),
            availability_note=None,
            bars=(
                ReportChartBar(
                    key="processed_findings",
                    label="نتائج محللة ومعتمدة" if is_ar else "Analyzed Findings",
                    count=a_proc,
                    percentage=_pct(a_proc, a_total) if a_total > 0 else None,
                    color_hex="#0f766e",
                ),
                ReportChartBar(
                    key="missing_findings",
                    label="نتائج غير مغطاة" if is_ar else "Missing Findings",
                    count=a_miss,
                    percentage=_pct(a_miss, a_total) if a_total > 0 else None,
                    color_hex="#dc2626",
                ),
                ReportChartBar(
                    key="batches_succeeded",
                    label="دفعات التحليل الناجحة" if is_ar else "Succeeded Batches",
                    count=coverage_details.batches_succeeded,
                    percentage=_pct(coverage_details.batches_succeeded, b_total) if b_total > 0 else None,
                    color_hex="#1d4ed8",
                ),
            ),
        )
    else:
        analysis_cov_chart = ReportChartDataset(
            chart_id="analysis_coverage",
            title="تغطية التحليل الأمني (Analysis Coverage)" if is_ar else "Analysis Coverage",
            subtitle=(
                "ملخص حتمي غير مدعوم بالذكاء الاصطناعي (Non-AI — لم يُشغّل محرك تحليل AI)."
                if is_ar
                else "Deterministic Non-AI summary (no AI analysis batches executed)."
            ),
            total_denominator=0,
            data_available=False,
            availability_note=(
                "هذا التقرير مولّد بواسطة محرك الملخص الحتمي فقط (deterministic_rule_engine) دون تشغيل تحليل ذكاء اصطناعي."
                if is_ar
                else "Generated strictly by deterministic_rule_engine without AI analysis."
            ),
            bars=(),
        )

    return ReportChartsBundle(
        severity_distribution=severity_chart,
        finding_categories=cat_chart,
        asset_service_distribution=asset_chart,
        enrichment_coverage=enrich_chart,
        scan_coverage=scan_cov_chart,
        analysis_coverage=analysis_cov_chart,
    )


def _wrap_svg_label(label: str, max_chars: int = 38) -> List[str]:
    """Word-wraps long SVG chart labels across lines instead of silently truncating."""
    words = (label or "").split()
    if not words:
        return [""]
    lines: List[str] = []
    cur = ""
    for w in words:
        cand = f"{cur} {w}".strip() if cur else w
        if len(cand) <= max_chars or not cur:
            cur = cand
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def render_chart_svg(chart: ReportChartDataset, *, language: ReportLanguage = "ar") -> str:
    """
    Renders a deterministic, zero-JS, zero-external-resource inline horizontal bar chart SVG.
    - ZERO silent label truncation (word-wraps long labels cleanly with `<tspan>`).
    - Full RTL layout for Arabic (`language == 'ar'`) and LTR layout for English.
      Note: In SVG/CSS `direction="rtl"`, `text-anchor="start"` anchors the RIGHT edge of RTL text,
      while numeric LTR counters explicitly set `direction="ltr" unicode-bidi="isolate"` with `text-anchor="end"`.
    - Every text value is strictly HTML-escaped via `html.escape(..., quote=True)`.
    """
    is_ar = language == "ar"
    svg_dir = "rtl" if is_ar else "ltr"
    svg_w = 720
    esc_title = html.escape(chart.title, quote=True)

    if not chart.bars or not chart.data_available:
        note = chart.availability_note or ("البيانات غير متوفرة" if is_ar else "Data unavailable")
        empty_note_lines = _wrap_svg_label(note, max_chars=86)
        empty_h = max(86, 48 + len(empty_note_lines) * 16 + 14)
        note_els = "".join(
            f'<text x="{svg_w // 2}" y="{54 + idx * 16}" direction="{svg_dir}" text-anchor="middle" '
            f'font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="11.5" fill="#64748b">'
            f"{html.escape(nln, quote=True)}</text>"
            for idx, nln in enumerate(empty_note_lines)
        )
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {empty_h}" direction="{svg_dir}" '
            f'role="img" aria-label="{esc_title}" style="width:100%;max-width:{svg_w}px;height:auto;display:block;direction:{svg_dir};">'
            f'<rect x="1" y="1" width="{svg_w - 2}" height="{empty_h - 2}" rx="8" fill="#f8fafc" stroke="#cbd5e1"/>'
            f'<text x="{svg_w // 2}" y="30" direction="{svg_dir}" text-anchor="middle" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="13" font-weight="700" fill="#0f172a">{esc_title}</text>'
            f"{note_els}"
            f"</svg>"
        )

    sub_lines = _wrap_svg_label(chart.subtitle, max_chars=94)
    wrapped_bars = [(bar, _wrap_svg_label(bar.label, max_chars=36)) for bar in chart.bars]
    row_heights = [max(30, 14 * len(lines) + 14) for _, lines in wrapped_bars]
    note_lines = _wrap_svg_label(chart.availability_note, max_chars=90) if chart.availability_note else []
    note_h = (len(note_lines) * 15 + 10) if note_lines else 0
    top_pad = 36 + len(sub_lines) * 14 + 8
    height = top_pad + sum(row_heights) + note_h + 14
    max_val = max((b.count for b in chart.bars), default=1)
    if max_val <= 0:
        max_val = 1

    # Layout columns: generous 260px label column + 310px bar + 100px value -> ZERO clipping!
    # In `direction="rtl"`, `text-anchor="start"` places the RIGHT edge at x = svg_w - 18.
    bar_max_w = 310
    if is_ar:
        title_x, title_anchor = svg_w - 18, "start"
        lbl_x, lbl_anchor = svg_w - 18, "start"
        bar_x = 122
        val_x, val_anchor = 110, "end"
    else:
        title_x, title_anchor = 18, "start"
        lbl_x, lbl_anchor = 18, "start"
        bar_x = 286
        val_x, val_anchor = bar_x + bar_max_w + 12, "start"

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {height}" direction="{svg_dir}" '
        f'role="img" aria-label="{esc_title}" style="width:100%;max-width:{svg_w}px;height:auto;display:block;direction:{svg_dir};">',
        f'<rect x="1" y="1" width="{svg_w - 2}" height="{height - 2}" rx="8" fill="#ffffff" stroke="#e2e8f0"/>',
        f'<text x="{title_x}" y="24" direction="{svg_dir}" text-anchor="{title_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="13.5" font-weight="700" fill="#0f172a">{esc_title}</text>',
    ]
    for s_idx, sln in enumerate(sub_lines):
        parts.append(
            f'<text x="{title_x}" y="{40 + s_idx * 14}" direction="{svg_dir}" text-anchor="{title_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="10.5" fill="#64748b">{html.escape(sln, quote=True)}</text>'
        )
    cur_y = top_pad
    for (bar, lines), rh in zip(wrapped_bars, row_heights):
        fill_w = max(3, int((bar.count / max_val) * bar_max_w)) if bar.count > 0 else 0
        pct_str = f" ({bar.percentage:.1f}%)" if bar.percentage is not None else ""
        val_txt = html.escape(f"{bar.count}{pct_str}", quote=True)
        col = html.escape(bar.color_hex, quote=True)

        # Render full wrapped label with zero truncation
        if len(lines) == 1:
            parts.append(
                f'<text x="{lbl_x}" y="{cur_y + 16}" direction="{svg_dir}" text-anchor="{lbl_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="11.5" fill="#334155">{html.escape(lines[0], quote=True)}</text>'
            )
        else:
            tspans = "".join(
                f'<tspan x="{lbl_x}" dy="{"0" if i == 0 else "14"}">{html.escape(ln, quote=True)}</tspan>'
                for i, ln in enumerate(lines)
            )
            parts.append(
                f'<text x="{lbl_x}" y="{cur_y + 13}" direction="{svg_dir}" text-anchor="{lbl_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="11" fill="#334155">{tspans}</text>'
            )

        bar_y = cur_y + (rh - 14) // 2
        parts.append(
            f'<rect x="{bar_x}" y="{bar_y}" width="{bar_max_w}" height="14" rx="4" fill="#f1f5f9"/>'
        )
        if fill_w > 0:
            fx = (bar_x + bar_max_w - fill_w) if is_ar else bar_x
            parts.append(
                f'<rect x="{fx}" y="{bar_y}" width="{fill_w}" height="14" rx="4" fill="{col}"/>'
            )
        parts.append(
            f'<text x="{val_x}" y="{bar_y + 11}" direction="ltr" unicode-bidi="isolate" text-anchor="{val_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="11.5" font-weight="600" fill="#0f172a">{val_txt}</text>'
        )
        cur_y += rh

    if note_lines:
        ny = cur_y + 14
        for nln in note_lines:
            parts.append(
                f'<text x="{title_x}" y="{ny}" direction="{svg_dir}" text-anchor="{title_anchor}" font-family="\'Segoe UI\',Tahoma,system-ui,Arial,sans-serif" font-size="10.5" fill="#b45309">{html.escape(nln, quote=True)}</text>'
            )
            ny += 15
    parts.append("</svg>")
    return "".join(parts)
