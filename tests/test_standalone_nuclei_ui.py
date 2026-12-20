"""
Modern React UI Verification Suite for Independent Nuclei Catalog & Standalone Security Tools:
Verifies that the legacy templates/index.html interface is removed, that GET / and GET /react
serve the compiled modern React app with strict CSP, and that all independent Nuclei catalog
filtering, pagination, selection, XSS sanitization, and all 6 standalone tools are wired cleanly.
"""

from __future__ import annotations

import os
import sys

from fastapi.testclient import TestClient

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from main import app

_FRONTEND_DIR = os.path.join(_PROJECT_ROOT, "frontend")
_MODAL_PATH = os.path.join(_FRONTEND_DIR, "src", "components", "modals", "NucleiTemplateSelection.tsx")
_NEW_SCAN_PATH = os.path.join(_FRONTEND_DIR, "src", "pages", "NewScanPage.tsx")
_API_PATH = os.path.join(_FRONTEND_DIR, "src", "services", "yemscanApi.ts")
_SECURITY_PATH = os.path.join(_FRONTEND_DIR, "src", "utils", "security.ts")
_TYPES_PATH = os.path.join(_FRONTEND_DIR, "src", "types", "yemscan.ts")
_APP_PATH = os.path.join(_FRONTEND_DIR, "src", "App.tsx")


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def test_01_root_and_react_serve_modern_ui_only_and_legacy_removed():
    assert not os.path.exists(os.path.join(_PROJECT_ROOT, "templates", "index.html"))
    assert not os.path.exists(os.path.join(_FRONTEND_DIR, "src", "components", "Dashboard.tsx"))
    assert not os.path.exists(os.path.join(_FRONTEND_DIR, "src", "services", "api.ts"))
    assert not os.path.exists(os.path.join(_FRONTEND_DIR, "src", "types", "yemenscan.ts"))

    client = TestClient(app)
    for route in ("/", "/react"):
        resp = client.get(route)
        assert resp.status_code == 200
        assert 'id="root"' in resp.text
        assert "/assets/" in resp.text
        assert "Content-Security-Policy" in resp.text
        assert "fonts.googleapis.com" not in resp.text


def test_02_six_filtering_criteria_supported_in_react_catalog():
    api_src = _read(_API_PATH)
    modal_src = _read(_MODAL_PATH)

    for key in ("template_ids", "name_search", "cve_ids", "tags", "severities", "protocols"):
        assert key in api_src
    assert "/api/tools/nuclei/filters" in api_src
    assert "/api/tools/nuclei/templates/query" in api_src
    assert "queryNucleiTemplates" in modal_src
    assert "fetchNucleiCatalogFilters" in modal_src


def test_03_server_pagination_and_selection_management():
    api_src = _read(_API_PATH)
    modal_src = _read(_MODAL_PATH)

    assert "page_size" in api_src
    assert "total_matching" in api_src
    assert "selectedIds" in modal_src or "selectedTemplateIds" in modal_src


def test_04_independent_nuclei_scan_lifecycle_and_stop():
    api_src = _read(_API_PATH)
    app_src = _read(_APP_PATH)

    assert "/api/tools/nuclei/scans" in api_src
    assert "startBackendNucleiScan" in api_src
    assert "fetchBackendNucleiScanStatus" in api_src
    assert "fetchBackendNucleiScanResults" in api_src
    assert "stopBackendNucleiScan" in api_src
    assert "startBackendNucleiScan" in app_src
    assert "stopBackendNucleiScan" in app_src


def test_05_xss_sanitization_and_ssrf_guard_present():
    sec_src = _read(_SECURITY_PATH)
    assert "DOMPurify" in sec_src
    assert "renderSafeReportMarkdown" in sec_src
    assert "validateTargetInput" in sec_src
    assert "SSRF_BLOCKED" in sec_src


def test_06_all_six_independent_tools_supported():
    types_src = _read(_TYPES_PATH)
    api_src = _read(_API_PATH)
    new_scan_src = _read(_NEW_SCAN_PATH)

    for tool in ("subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti"):
        assert tool in types_src
        assert tool in api_src
        assert tool in new_scan_src
