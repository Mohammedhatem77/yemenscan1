"""
Phase 12 — YemScan ISAE Reporting Engine (`core/ai_analysis/reporting/`).

Pure, model-independent, zero-DB, zero-Web, zero-network reporting domain layer:
- Typed immutable reporting contracts (`contracts.py`)
- Fail-closed Report Eligibility Verification (`eligibility.py`)
- Deterministic system-computed statistics charts & offline inline SVG (`charts.py`)
- Unified Executive & Technical Report Data Builder (`builder.py`)
- Secure context-aware HTML/Markdown/JSON/PDF renderers (`renderers.py`)
"""

from core.ai_analysis.reporting.builder import ReportDataBuilder
from core.ai_analysis.reporting.charts import build_charts_bundle, render_chart_svg
from core.ai_analysis.reporting.contracts import (
    DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    REPORT_TEMPLATE_VERSION,
    REPORTING_ENGINE_VERSION,
    RenderedReportArtifact,
    ReportAssetEntry,
    ReportAudience,
    ReportChartBar,
    ReportChartDataset,
    ReportChartsBundle,
    ReportClaimEntry,
    ReportDocument,
    ReportEligibilityResult,
    ReportEnrichmentEntry,
    ReportEvidenceEntry,
    ReportExecutionEnv,
    ReportFindingEntry,
    ReportFormat,
    ReportKnowledgeCitationEntry,
    ReportLanguage,
    ReportOrigin,
    ReportProvenanceBlock,
)
from core.ai_analysis.reporting.eligibility import (
    PHASE_12_PRODUCTION_REPORTING_BLOCKED,
    ReportEligibilityError,
    ReportEligibilityVerifier,
)
from core.ai_analysis.reporting.renderers import (
    ISAE_REPORT_HTML_CSP_HEADER,
    ISAE_REPORT_HTML_META_CSP,
    escape_html,
    escape_markdown_untrusted,
    render_html_report,
    render_markdown_report,
    render_pdf_report,
    render_report,
    sanitize_download_filename,
    sanitize_safe_href,
)

__all__ = [
    "REPORTING_ENGINE_VERSION",
    "REPORT_TEMPLATE_VERSION",
    "DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT",
    "PHASE_12_PRODUCTION_REPORTING_BLOCKED",
    "ISAE_REPORT_HTML_CSP_HEADER",
    "ISAE_REPORT_HTML_META_CSP",
    "ReportAudience",
    "ReportFormat",
    "ReportOrigin",
    "ReportLanguage",
    "ReportExecutionEnv",
    "ReportEligibilityResult",
    "ReportEligibilityError",
    "ReportEligibilityVerifier",
    "ReportChartBar",
    "ReportChartDataset",
    "ReportChartsBundle",
    "ReportEvidenceEntry",
    "ReportEnrichmentEntry",
    "ReportClaimEntry",
    "ReportAssetEntry",
    "ReportFindingEntry",
    "ReportKnowledgeCitationEntry",
    "ReportProvenanceBlock",
    "ReportDocument",
    "RenderedReportArtifact",
    "ReportDataBuilder",
    "build_charts_bundle",
    "render_chart_svg",
    "escape_html",
    "escape_markdown_untrusted",
    "sanitize_safe_href",
    "sanitize_download_filename",
    "render_html_report",
    "render_markdown_report",
    "render_pdf_report",
    "render_report",
]
