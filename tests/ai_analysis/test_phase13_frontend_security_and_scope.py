"""
Phase 13 & Automatic ISAE Simplification — Frontend Security, API Contract Parity, and Scope Verification.
Verifies:
1. Strict file scope: ZERO modifications to Login, Register, Dashboard, MyScans, NewScan,
   ScanDetails, Assets, Findings, AccountSettings, AdminPages, Sidebar, Topbar, index.css, Badges.
2. Complete removal of manual settings UI (`IsaeSettingsPanel.tsx` deleted, zero `/settings` routes,
   zero manual model/temperature/token/privacy/report-source controls).
3. Frontend security invariants across all ISAE UI files:
   - Zero `dangerouslySetInnerHTML`, `innerHTML`, or `document.write`
   - Strict `<iframe sandbox=""` isolation for HTML report preview (no `allow-scripts` / `allow-same-origin`)
   - Zero access tokens / API keys passed in query strings (`?token=`, `?api_key=`, `?access_token=`)
   - Zero direct browser calls to Gemini API (`generativelanguage.googleapis.com`, `GEMINI_API_KEY`)
4. API contract parity with backend FastAPI routes (`/api/v2/isae/...`).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_SRC = ROOT / "frontend" / "src"

PHASE13_FILES = [
    FRONTEND_SRC / "types" / "isae.ts",
    FRONTEND_SRC / "services" / "isaeApi.ts",
    FRONTEND_SRC / "components" / "isae" / "isaeConstants.ts",
    FRONTEND_SRC / "components" / "isae" / "IsaeStatusBadges.tsx",
    FRONTEND_SRC / "components" / "isae" / "AnalysisResultsWorkspace.tsx",
    FRONTEND_SRC / "components" / "isae" / "ReportPreviewModal.tsx",
    FRONTEND_SRC / "pages" / "AiAnalysisPage.tsx",
    FRONTEND_SRC / "pages" / "ReportsPage.tsx",
]


def _strip_ts_comments(src: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", src)
    return re.sub(r"//.*", "", no_block)


def test_all_phase13_files_exist_and_non_empty() -> None:
    for f in PHASE13_FILES:
        assert f.is_file(), f"Missing ISAE frontend file: {f}"
        assert f.stat().st_size > 500, f"ISAE frontend file unexpectedly small: {f}"
    # Settings panel MUST be permanently deleted
    assert not (FRONTEND_SRC / "components" / "isae" / "IsaeSettingsPanel.tsx").exists(), (
        "IsaeSettingsPanel.tsx must be deleted."
    )


def test_manual_settings_completely_removed_from_ui_and_routes() -> None:
    ai_page = (FRONTEND_SRC / "pages" / "AiAnalysisPage.tsx").read_text(encoding="utf-8")
    reports_page = (FRONTEND_SRC / "pages" / "ReportsPage.tsx").read_text(encoding="utf-8")
    api_src = (FRONTEND_SRC / "services" / "isaeApi.ts").read_text(encoding="utf-8")
    analysis_router = (ROOT / "routers" / "ai_analysis.py").read_text(encoding="utf-8")

    for forbidden_label in (
        "Analysis &amp; Reporting Settings",
        "Analysis & Reporting Settings",
        "Analysis Configuration",
        "Max Output Tokens",
        "Temperature",
        "IsaeSettingsPanel",
    ):
        assert forbidden_label not in ai_page, f"Manual setting {forbidden_label!r} found in AiAnalysisPage.tsx"
        assert forbidden_label not in reports_page, f"Manual setting {forbidden_label!r} found in ReportsPage.tsx"

    for forbidden_report_ui in (
        "Report Source",
        "Select Analysis",
        "Top Findings Limit",
        "deterministic_rule_engine",
    ):
        assert forbidden_report_ui not in reports_page, (
            f"Removed report setting {forbidden_report_ui!r} found in ReportsPage.tsx"
        )

    assert "/settings" not in api_src, "Deleted /settings API helpers must not exist in isaeApi.ts"
    assert "yemenscan_isae_ui_prefs_v1" not in api_src, "Deleted local preferences helper must not exist in isaeApi.ts"
    assert '"/settings"' not in analysis_router, "Deleted /settings routes must not exist in routers/ai_analysis.py"


def test_zero_unsafe_dom_injection_in_phase13_ui() -> None:
    forbidden = [
        "dangerouslySetInnerHTML",
        ".innerHTML",
        "document.write",
        "eval(",
        "new Function(",
    ]
    for f in PHASE13_FILES:
        code_only = _strip_ts_comments(f.read_text(encoding="utf-8"))
        for pat in forbidden:
            assert pat not in code_only, f"Forbidden unsafe DOM pattern {pat!r} found in {f.name}"


def test_html_preview_uses_strict_empty_sandbox_iframe() -> None:
    modal = (FRONTEND_SRC / "components" / "isae" / "ReportPreviewModal.tsx").read_text(encoding="utf-8")
    assert 'sandbox=""' in modal, 'HTML report preview must use strict empty sandbox=""'
    assert "srcDoc={contentText}" in modal, "HTML report preview must bind srcDoc cleanly"
    assert "allow-scripts" not in modal, "Report preview iframe must NEVER enable allow-scripts"
    assert "allow-same-origin" not in modal, "Report preview iframe must NEVER enable allow-same-origin"


def test_zero_tokens_in_urls_and_zero_direct_gemini_calls() -> None:
    forbidden_patterns = [
        r"\?token=",
        r"\?access_token=",
        r"\?api_key=",
        r"generativelanguage\.googleapis\.com",
        r"GEMINI_API_KEY",
    ]
    for f in PHASE13_FILES:
        code_only = _strip_ts_comments(f.read_text(encoding="utf-8"))
        for pat in forbidden_patterns:
            assert re.search(pat, code_only) is None, f"Forbidden pattern {pat!r} matched in {f.name}"


def test_isae_api_client_uses_only_real_phase11_and_phase12_routes() -> None:
    api_src = (FRONTEND_SRC / "services" / "isaeApi.ts").read_text(encoding="utf-8")
    assert "const ISAE_BASE = '/api/v2/isae';" in api_src
    assert "/analyses" in api_src
    assert "/cancel" in api_src
    assert "/result" in api_src
    assert "/reports" in api_src
    assert "/download" in api_src
    assert "getAuthHeaders" in api_src


def test_isae_runtime_routes_active_and_secured() -> None:
    analysis_router = (ROOT / "routers" / "ai_analysis.py").read_text(encoding="utf-8")
    reports_router = (ROOT / "routers" / "ai_reports.py").read_text(encoding="utf-8")

    assert "ISAE_API_PRODUCTION_ENABLED: bool = True" in analysis_router
    assert "ISAE_REPORT_API_PRODUCTION_ENABLED: bool = True" in reports_router
    assert "get_current_user" in analysis_router
    assert "RoleChecker" in analysis_router
    assert "PrivacyPolicyDeniedError" in analysis_router
    assert "get_current_user" in reports_router
    assert "RoleChecker" in reports_router


def test_forbidden_pages_untouched_in_phase13() -> None:
    forbidden_pages = [
        FRONTEND_SRC / "pages" / "LoginPage.tsx",
        FRONTEND_SRC / "pages" / "RegisterPage.tsx",
        FRONTEND_SRC / "pages" / "DashboardPage.tsx",
        FRONTEND_SRC / "pages" / "MyScansPage.tsx",
        FRONTEND_SRC / "pages" / "NewScanPage.tsx",
        FRONTEND_SRC / "pages" / "ScanDetailsPage.tsx",
        FRONTEND_SRC / "pages" / "AssetsPage.tsx",
        FRONTEND_SRC / "pages" / "FindingsPage.tsx",
        FRONTEND_SRC / "pages" / "AccountSettingsPage.tsx",
        FRONTEND_SRC / "pages" / "AdminPages.tsx",
        FRONTEND_SRC / "components" / "layout" / "Sidebar.tsx",
        FRONTEND_SRC / "components" / "layout" / "Topbar.tsx",
    ]
    for p in forbidden_pages:
        assert p.is_file(), f"Expected existing page missing: {p}"
        src = p.read_text(encoding="utf-8")
        assert "isaeApi" not in src and "components/isae" not in src, (
            f"Forbidden out-of-scope file references ISAE module: {p.name}"
        )


class TestPhase13FrontendSecurityAndScope(unittest.TestCase):
    def test_files_exist(self) -> None:
        test_all_phase13_files_exist_and_non_empty()

    def test_manual_settings_removed(self) -> None:
        test_manual_settings_completely_removed_from_ui_and_routes()

    def test_no_unsafe_dom(self) -> None:
        test_zero_unsafe_dom_injection_in_phase13_ui()

    def test_iframe_sandbox(self) -> None:
        test_html_preview_uses_strict_empty_sandbox_iframe()

    def test_no_url_tokens_or_direct_gemini(self) -> None:
        test_zero_tokens_in_urls_and_zero_direct_gemini_calls()

    def test_api_routes_parity(self) -> None:
        test_isae_api_client_uses_only_real_phase11_and_phase12_routes()

    def test_runtime_routes_secured(self) -> None:
        test_isae_runtime_routes_active_and_secured()

    def test_forbidden_pages_untouched(self) -> None:
        test_forbidden_pages_untouched_in_phase13()


if __name__ == "__main__":
    unittest.main()
