"""
Comprehensive Frontend UI Tests (All 12 Section 17 Frontend Requirements + Regression):
Covers DOM structure, all 6 filters, multi-value OR logic, server pagination,
single/page/catalog-wide selection, preservation, deduplication, preview,
5-dimension incompatibility & readiness display, staging lock, loading/empty/error states,
XSS escaping, and preservation of all other 6 standalone security tools.
"""

from __future__ import annotations

import os
import re
import sys

from fastapi.testclient import TestClient

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from main import app

_TEMPLATE_PATH = os.path.join(_PROJECT_ROOT, "templates", "index.html")


def _load_html() -> str:
    with open(_TEMPLATE_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


def _extract_inline_scripts(html: str) -> str:
    blocks = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
    return "\n".join(blocks)


def test_01_display_eligible_templates_and_all_fields():
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    js = _extract_inline_scripts(html)

    assert "nucleiCatalogWorkspace" in html
    assert "nucCatalogTableBody" in html
    # Hardcoded template counts & legacy fixed dropdowns removed
    assert "10,972" not in html
    assert 'id="standaloneCategorySelect"' not in html
    assert 'id="standaloneSeveritySelect"' not in html
    assert "function loadNucleiInfo" not in js

    # Dynamic version & count elements plus full template row field rendering
    for field in (
        "tplStatusCount",
        "tplStatusVer",
        "nucStatEligible",
        "t.template_id",
        "t.name",
        "t.severity",
        "t.protocols",
        "t.tags",
        "t.cve_ids",
        "t.cwe_ids",
        "t.cvss_score",
        "t.description",
        "t.execution_requirements",
        "t.engine_validation_status",
        "t.selected",
    ):
        assert field in html or field in js


def test_02_six_filtering_criteria_supported():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for fid in (
        "nucFilterTemplateIds",
        "nucFilterName",
        "nucFilterCve",
        "nucFilterSeverityChips",
        "nucFilterProtocolChips",
        "nucSelectedTagsBar",
        "nucBtnOpenTagsModal",
        "nucTagsModal",
        "nucTagsSearchInput",
        "nucTagsModalBody",
    ):
        assert f'id="{fid}"' in html

    assert "/api/tools/nuclei/tags?" in js
    assert "/api/tools/nuclei/filters?" in js
    assert "function buildNucleiFilterPayload(" in js


def test_03_multi_value_filters_and_exclusions():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for excl_id in ("nucExcludeHeadless", "nucExcludeInteractsh", "nucExcludeAuth", "nucExcludeVars"):
        assert f'id="{excl_id}"' in html

    assert "function toggleNucleiFilterChip(" in js
    assert "function toggleNucleiTag(" in js
    assert "function parseTokenList(" in js
    for payload_key in (
        "payload.template_ids",
        "payload.name_search",
        "payload.cve_ids",
        "payload.tags",
        "payload.severities",
        "payload.protocols",
        "payload.exclude_requires_headless",
        "payload.exclude_requires_interactsh",
        "payload.exclude_requires_authentication",
        "payload.exclude_requires_variables",
    ):
        assert payload_key in js


def test_04_server_pagination_and_no_bulk_loading():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for pid in ("nucPageSize", "nucCatalogPageInfo", "nucCatalogPrevBtn", "nucCatalogNextBtn", "nucTagsPrevBtn", "nucTagsNextBtn"):
        assert f'id="{pid}"' in html

    assert "function goNucleiCatalogPage(" in js
    assert "async function queryNucleiCatalogPage(" in js
    assert "async function fetchNucleiTagsPage(" in js
    assert "/api/tools/nuclei/templates/query" in js
    assert "payload.page = page" in js
    assert "payload.page_size = nucleiState.pageSize" in js


def test_05_single_template_selection():
    js = _extract_inline_scripts(_load_html())
    assert "async function toggleSingleTemplate(" in js
    assert "callManageSelection" in js
    assert "{ add_ids: [templateId] }" in js
    assert "{ remove_ids: [templateId] }" in js


def test_06_multi_and_current_page_selection():
    html = _load_html()
    js = _extract_inline_scripts(html)
    assert 'id="nucSelectPageCheckbox"' in html
    assert "async function toggleSelectCurrentPage(" in js
    assert "{ add_ids: ids }" in js
    assert "{ remove_ids: ids }" in js


def test_07_select_all_matching_across_catalog():
    html = _load_html()
    js = _extract_inline_scripts(html)
    assert 'id="nucSelectAllMatchingBtn"' in html
    assert "async function selectAllMatchingCatalog(" in js
    assert "select_all_matching: true" in js
    assert "filters: buildNucleiFilterPayload()" in js


def test_08_selection_preservation_across_filters_and_pages():
    js = _extract_inline_scripts(_load_html())
    # Query preserves server selection_id across filters and page transitions
    assert "payload.selection_id = nucleiState.selectionId" in js
    # Version change isolates versions strictly by resetting selection
    assert "function onNucleiVersionChange(" in js
    on_ver_block = re.search(r"function onNucleiVersionChange\(.*?loadNucleiVersionContext\(\);", js, re.DOTALL)
    assert on_ver_block is not None
    assert "nucleiState.selectionId = null" in on_ver_block.group(0)
    assert "nucleiState.totalSelected = 0" in on_ver_block.group(0)


def test_09_deduplication_and_selection_management():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for sid in ("nucStatSelected", "nucSelBtnCount", "nucViewSelectedBtn", "nucClearSelectionBtn", "nucSelectedModal"):
        assert f'id="{sid}"' in html

    assert "/api/tools/nuclei/selections/manage" in js
    assert "/api/tools/nuclei/selections/" in js
    assert "async function clearAllNucleiSelections(" in js
    assert "async function openSelectedTemplatesModal(" in js
    assert "clear_all: true" in js


def test_10_scan_preview_and_paginated_summary():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for pid in ("nucPreviewSection", "nucPreviewSummaryBox", "nucPreviewWarningsBox", "nucPreviewTableBody", "nucPreviewPrevBtn", "nucPreviewNextBtn"):
        assert f'id="{pid}"' in html

    assert "async function runNucleiPreviewAndEvaluate(" in js
    assert "/api/tools/nuclei/preview" in js
    for key in ("prevData.by_severity", "prevData.by_protocol", "prevData.execution_requirements_summary", "prevData.incompatible_templates", "prevData.warnings"):
        assert key in js


def test_11_incompatibility_five_dimensions_and_staging_guard():
    html = _load_html()
    js = _extract_inline_scripts(html)

    for eid in ("nucStagingBanner", "nucPartialConfirmBox", "nucAllowPartialCheckbox", "nucVersionStatusPill", "nucPolicyBadge"):
        assert f'id="{eid}"' in html

    assert "/api/tools/nuclei/evaluate" in js
    for dim_key in (
        "ev.policy_eligible",
        "ev.engine_validation_status",
        "ev.target_compatible",
        "ev.in_scope",
        "ev.execution_ready",
        "ev.blocking_reasons",
    ):
        assert dim_key in js

    assert "function syncNucleiScanButtonState(" in js
    assert "vInfo.status !== 'active'" in js

    # Scan submission must never pass spoofable client readiness flags
    scan_fn_match = re.search(
        r"async function executeStandaloneNucleiScan\(.*?\n        async function executeStandaloneScan",
        js,
        flags=re.DOTALL,
    )
    assert scan_fn_match is not None
    scan_fn_src = scan_fn_match.group(0)
    for forbidden_client_flag in ("policy_eligible", "target_compatible", "execution_ready", "overall_ready", "in_scope"):
        assert forbidden_client_flag not in scan_fn_src


def test_12_loading_empty_error_xss_lifecycle_and_other_tools_intact():
    html = _load_html()
    js = _extract_inline_scripts(html)

    # Loading, empty state with filter reset, and structured API error parser
    assert "جاري تحميل القوالب المؤهلة" in js
    assert "لا توجد قوالب مطابقة لمعايير البحث الحالية" in js
    assert "resetNucleiFilters()" in js
    assert "function extractApiError(" in js
    assert "function escapeHtml(" in js

    # 7-state lifecycle tracking keys
    for key in ("selected", "compatible", "ready", "dispatched", "executed", "failed", "with_findings"):
        assert f"'{key}'" in js

    # All DOM IDs referenced by JS (nuc*) exist in HTML
    all_html_ids = set(re.findall(r'\bid=["\']([A-Za-z0-9_\-]+)["\']', html))
    referenced_nuc_ids = set(re.findall(r"document\.getElementById\(['\"](nuc[A-Za-z0-9_]+)['\"]\)", js))
    missing_refs = sorted(rid for rid in referenced_nuc_ids if rid not in all_html_ids)
    assert not missing_refs, f"Missing DOM IDs referenced in JS: {missing_refs}"

    # All other 6 standalone tools remain untouched
    for tool_id, endpoint in [
        ("toolBtn_origin", "/api/tools/origin-ip"),
        ("toolBtn_subfinder", "/api/tools/subfinder"),
        ("toolBtn_naabu", "/api/tools/naabu"),
        ("toolBtn_httpx", "/api/tools/httpx"),
        ("toolBtn_kiterunner", "/api/tools/kiterunner"),
        ("toolBtn_wapiti", "/api/tools/wapiti"),
    ]:
        assert tool_id in html
        assert endpoint in js
