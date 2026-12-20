"""
Legacy AI Analysis & Reporting REMOVAL verification (DB-independent static checks).

Proves that:
- No legacy AI / report-generation routes remain in main.py (AST decorator scan).
- No legacy Gemini helpers, prompts, fallbacks, or `LEGACY_EXTERNAL_AI_TRANSMISSION_BLOCKED` switches remain.
- No operational caller of legacy AI exists in backend or frontend (no silent fallback).
- ISAE (/api/v2/isae) routers remain mounted and production-locked.
- Historical `ai_reports` ORM model/table is preserved (no data deletion).
- The frontend never calls legacy endpoints and no browser code talks to Gemini.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REMOVED_FUNCTIONS = {
    "get_gemini_api_key",
    "_build_legacy_gemini_request_spec",
    "generate_ai_report",
    "get_executive_report",
    "export_scan_markdown",
    "export_scan_html",
    "generate_fallback_report",
    "build_standalone_html",
    "markdown_to_html",
    "sanitize_executive_report",
    "sanitize_technical_report",
    "audit_ai_report_reference_fidelity",
    "_load_stored_report_with_provenance",
    "_resolve_report_provenance",
}

REMOVED_TOKENS = (
    "SYSTEM_PROMPT_EXECUTIVE",
    "SYSTEM_PROMPT_TECHNICAL",
    "LEGACY_EXTERNAL_AI_TRANSMISSION_BLOCKED",
    "deterministic_offline",
    "generativelanguage.googleapis.com",
    "google.generativeai",
    "save_ai_report",
)


def _route_paths(src: str) -> set[str]:
    tree = ast.parse(src)
    paths: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.Constant):
                    if isinstance(dec.args[0].value, str):
                        paths.add(dec.args[0].value)
    return paths


class TestLegacyAiRemoval(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.main_src = (ROOT / "main.py").read_text(encoding="utf-8")
        cls.db_src = (ROOT / "core" / "db_service.py").read_text(encoding="utf-8")

    def test_01_legacy_routes_are_gone(self) -> None:
        paths = _route_paths(self.main_src)
        for p in paths:
            self.assertFalse(p.endswith("/ai-report"), p)
            self.assertFalse(p.endswith("/export/markdown"), p)
            self.assertFalse(p.endswith("/export/html"), p)
            self.assertFalse(re.search(r"/api/scans?/\{scan_id\}/report$", p), p)
        # Non-AI scan data JSON export is a scan-data feature and remains.
        self.assertIn("/api/scans/{scan_id}/export/json", paths)

    def test_02_legacy_functions_and_tokens_removed(self) -> None:
        tree = ast.parse(self.main_src)
        defined = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertFalse(defined & REMOVED_FUNCTIONS, defined & REMOVED_FUNCTIONS)
        for tok in REMOVED_TOKENS:
            self.assertNotIn(tok, self.main_src, tok)
            self.assertNotIn(tok, self.db_src, tok)

    def test_03_db_service_no_longer_generates_or_ingests_legacy_ai_reports(self) -> None:
        tree = ast.parse(self.db_src)
        defined = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("save_ai_report", defined)
        self.assertNotIn("ai_report_executive.md", self.db_src)
        self.assertNotIn("AIReports(", self.db_src)

    def test_04_no_silent_fallback_or_legacy_dependency(self) -> None:
        req = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        self.assertNotIn("google-generativeai", req)
        for py in list((ROOT / "core").rglob("*.py")) + list((ROOT / "routers").rglob("*.py")):
            if "ai_analysis" in py.parts:
                continue
            text = py.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("import google.generativeai", text, py)
            self.assertNotIn("from main import generate_ai_report", text, py)

    def test_05_isae_routers_still_mounted_and_active(self) -> None:
        self.assertIn("app.include_router(ai_analysis_router)", self.main_src)
        self.assertIn("app.include_router(ai_reports_router)", self.main_src)
        analysis = (ROOT / "routers" / "ai_analysis.py").read_text(encoding="utf-8")
        reports = (ROOT / "routers" / "ai_reports.py").read_text(encoding="utf-8")
        self.assertIn("ISAE_API_PRODUCTION_ENABLED: bool = True", analysis)
        self.assertIn("ISAE_REPORT_API_PRODUCTION_ENABLED: bool = True", reports)
        self.assertIn('prefix="/api/v2/isae"', analysis)
        self.assertIn('prefix="/api/v2/isae"', reports)

    def test_06_historical_ai_reports_model_preserved_not_dropped(self) -> None:
        scan_model = (ROOT / "models" / "scan.py").read_text(encoding="utf-8")
        self.assertIn('__tablename__ = "ai_reports"', scan_model)
        self.assertIn("LEGACY / DEPRECATED", scan_model)

    def test_07_frontend_has_no_legacy_calls_and_no_browser_gemini(self) -> None:
        legacy_markers = (
            "/ai-report",
            "fetchBackendAiReport",
            "fetchBackendReportBlob",
            "downloadBackendReport",
            "openBackendHtmlReport",
            "deterministic_offline",
            "generativelanguage",
            "GEMINI_API_KEY",
        )
        for f in (ROOT / "frontend" / "src").rglob("*.ts*"):
            text = f.read_text(encoding="utf-8", errors="replace")
            for m in legacy_markers:
                self.assertNotIn(m, text, f"{m} found in {f.name}")
        app_src = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
        self.assertNotIn("onGenerateAnalysis", app_src)
        self.assertNotIn("onGenerateReport", app_src)

    def test_08_active_frontend_csp_and_xss_controls_preserved(self) -> None:
        """Retained security invariant from deleted browser hardening tests: CSP + DOMPurify + sandboxed iframe."""
        index_html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", index_html)
        self.assertIn("default-src 'self'", index_html)
        self.assertIn("script-src 'self'", index_html)
        self.assertNotIn("cdn.jsdelivr", index_html)
        self.assertNotIn("googleapis.com", index_html)

        sec_ts = (ROOT / "frontend" / "src" / "utils" / "security.ts").read_text(encoding="utf-8")
        self.assertIn("DOMPurify", sec_ts)
        self.assertIn("renderSafeReportMarkdown", sec_ts)
        self.assertIn("isSafeHttpUrl", sec_ts)

        modal_tsx = (ROOT / "frontend" / "src" / "components" / "isae" / "ReportPreviewModal.tsx").read_text(
            encoding="utf-8"
        )
        self.assertIn('sandbox=""', modal_tsx)
        self.assertNotIn("allow-scripts", modal_tsx)
        self.assertNotIn("allow-same-origin", modal_tsx)

    def test_09_bearer_header_downloads_and_no_auto_ai_triggers(self) -> None:
        """Retained security invariant: Authorization header-only downloads & zero automatic AI triggers."""
        isae_api = (ROOT / "frontend" / "src" / "services" / "isaeApi.ts").read_text(encoding="utf-8")
        self.assertIn("getAuthHeaders", isae_api)
        self.assertIn("URL.createObjectURL", isae_api)
        self.assertNotIn("?token=", re.sub(r"/\*[\s\S]*?\*/|//.*", "", isae_api))

        reports_router = (ROOT / "routers" / "ai_reports.py").read_text(encoding="utf-8")
        self.assertIn("_reject_token_in_query", reports_router)

        app_src = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
        app_code_only = re.sub(r"/\*[\s\S]*?\*/|//.*", "", app_src)
        self.assertNotIn("createIsaeAnalysis", app_code_only)
        self.assertNotIn("/api/v2/isae", app_code_only)

    def test_10_export_json_omits_legacy_reports_and_enforces_access(self) -> None:
        """Verifies export_scan_json remains pure scan-data JSON with access control and zero legacy reports."""
        idx = self.main_src.index("def export_scan_json(")
        next_route = self.main_src.find("\n@app.", idx)
        fn_body = self.main_src[idx:next_route] if next_route != -1 else self.main_src[idx:]
        self.assertIn("_check_scan_read_access", fn_body)
        self.assertIn('"assessment_meta"', fn_body)
        self.assertIn('"waf_bypass"', fn_body)
        self.assertIn('"vulnerabilities"', fn_body)
        self.assertNotIn('"report_provenance"', fn_body)
        self.assertNotIn('"reports": reports', fn_body)


class _ASGITestClient:
    """Zero-dependency pure-Python ASGI client for FastAPI/Starlette runtime verification."""

    def __init__(self, app) -> None:
        self.app = app

    def request(self, method: str, path: str, headers: dict[str, str] | None = None):
        import asyncio
        import json as _json
        from urllib.parse import urlsplit

        parsed = urlsplit(path)
        raw_headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in (headers or {}).items()
        ]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": parsed.path,
            "raw_path": parsed.path.encode("latin-1"),
            "query_string": parsed.query.encode("latin-1"),
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8000),
        }

        async def _call():
            status_code = 500
            resp_headers: dict[str, str] = {}
            chunks: list[bytes] = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                    for k, v in message.get("headers", []):
                        resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
                elif message["type"] == "http.response.body":
                    chunks.append(message.get("body", b""))

            await self.app(scope, receive, send)
            body = b"".join(chunks)

            class _Resp:
                def __init__(self) -> None:
                    self.status_code = status_code
                    self.headers = resp_headers
                    self.content = body
                    self.text = body.decode("utf-8", errors="replace")

                def json(self):
                    return _json.loads(self.text)

            return _Resp()

        return asyncio.run(_call())

    def get(self, path: str, headers: dict[str, str] | None = None):
        return self.request("GET", path, headers=headers)


class TestLegacyAiRemovalRuntime(unittest.TestCase):
    """Live FastAPI runtime verification (executed against isolated PostgreSQL in Docker)."""

    @classmethod
    def setUpClass(cls) -> None:
        import os
        if not os.environ.get("RUN_RUNTIME_REMOVAL_TESTS"):
            raise unittest.SkipTest("Set RUN_RUNTIME_REMOVAL_TESTS=1 with isolated PostgreSQL to run runtime checks.")
        import main
        from database import Base, SessionLocal, engine
        from core.dependencies import get_current_user
        from models.user import User

        Base.metadata.create_all(bind=engine)
        cls.main = main
        cls.app = main.app
        cls.client = _ASGITestClient(main.app)
        cls.SessionLocal = SessionLocal
        cls.get_current_user = get_current_user
        cls.User = User

    def tearDown(self) -> None:
        self.app.dependency_overrides.pop(self.get_current_user, None)

    def test_11_runtime_routes_exclude_legacy_and_include_locked_isae(self) -> None:
        raw_paths = {getattr(r, "path", "") for r in self.app.routes}
        openapi_paths = set(self.app.openapi().get("paths", {}).keys())
        all_paths = raw_paths | openapi_paths

        for gone in (
            "/api/scans/{scan_id}/ai-report",
            "/api/scan/{scan_id}/ai-report",
            "/api/scans/{scan_id}/report",
            "/api/scan/{scan_id}/report",
            "/api/scans/{scan_id}/export/markdown",
            "/api/scan/{scan_id}/export/markdown",
            "/api/scans/{scan_id}/export/html",
            "/api/scan/{scan_id}/export/html",
        ):
            self.assertNotIn(gone, all_paths, f"Removed legacy route still mounted: {gone}")

        for expected_isae in (
            "/api/v2/isae/scans/{scan_id}/analyses",
            "/api/v2/isae/scans/{scan_id}/analyses/{analysis_id}",
            "/api/v2/isae/scans/{scan_id}/analyses/{analysis_id}/cancel",
            "/api/v2/isae/scans/{scan_id}/analyses/{analysis_id}/result",
            "/api/v2/isae/scans/{scan_id}/reports",
            "/api/v2/isae/scans/{scan_id}/reports/{report_id}",
            "/api/v2/isae/scans/{scan_id}/reports/{report_id}/download",
        ):
            self.assertIn(expected_isae, openapi_paths, f"Expected ISAE route missing: {expected_isae}")

    def test_12_runtime_legacy_404_and_isae_active_routes(self) -> None:
        from core.security import create_access_token, get_password_hash

        db = self.SessionLocal()
        try:
            u = db.query(self.User).filter_by(username="verify_isae_user").first()
            if not u:
                u = self.User(
                    username="verify_isae_user",
                    email="verify_isae_user@example.test",
                    hashed_password=get_password_hash("StrongPass!123"),
                    role="analyst",
                    is_active=True,
                )
                db.add(u)
                db.commit()
                db.refresh(u)
            tok = create_access_token({"sub": u.username, "user_id": u.id, "role": u.role, "email": u.email})
            auth_hdr = {"Authorization": f"Bearer {tok}"}

            for path in (
                "/api/scans/any-scan-1/ai-report",
                "/api/scan/any-scan-1/ai-report",
                "/api/scans/any-scan-1/report",
                "/api/scan/any-scan-1/report",
                "/api/scans/any-scan-1/export/markdown",
                "/api/scan/any-scan-1/export/markdown",
                "/api/scans/any-scan-1/export/html",
                "/api/scan/any-scan-1/export/html",
            ):
                self.assertEqual(self.client.get(path, headers=auth_hdr).status_code, 404, path)

            r_anl = self.client.get("/api/v2/isae/scans/any-scan-1/analyses", headers=auth_hdr)
            self.assertEqual(r_anl.status_code, 404)
            self.assertIn("not found", str(r_anl.json()).lower())

            r_rep = self.client.get("/api/v2/isae/scans/any-scan-1/reports", headers=auth_hdr)
            self.assertEqual(r_rep.status_code, 404)
            self.assertIn("not found", str(r_rep.json()).lower())

            # Anonymous requests to ISAE and export/json must still be rejected with 401
            self.assertEqual(self.client.get("/api/v2/isae/scans/any-scan-1/analyses").status_code, 401)
            self.assertEqual(self.client.get("/api/v2/isae/scans/any-scan-1/reports").status_code, 401)
            self.assertEqual(self.client.get("/api/scans/any-scan-1/export/json").status_code, 401)
        finally:
            db.close()

    def test_13_runtime_export_json_owner_isolation_and_historical_preservation(self) -> None:
        """Verifies export/json works cleanly without legacy reports while preserving historical ai_reports rows."""
        from core.security import create_access_token, get_password_hash
        from core.db_service import create_target_and_session, ingest_vulnerabilities
        from models.scan import AIReports

        db = self.SessionLocal()
        try:
            owner = self.User(
                username="rt_owner",
                email="rt_owner@example.test",
                hashed_password=get_password_hash("StrongPass!123"),
                role="analyst",
                is_active=True,
            )
            other = self.User(
                username="rt_other",
                email="rt_other@example.test",
                hashed_password=get_password_hash("StrongPass!123"),
                role="analyst",
                is_active=True,
            )
            admin = self.User(
                username="rt_admin",
                email="rt_admin@example.test",
                hashed_password=get_password_hash("StrongPass!123"),
                role="admin",
                is_active=True,
            )
            db.add_all([owner, other, admin])
            db.commit()
            for u in (owner, other, admin):
                db.refresh(u)

            scan_id = "rt_verify_scan_001"
            create_target_and_session(db, "verify.example.test", scan_id, owner_id=owner.id)
            ingest_vulnerabilities(
                db,
                scan_id,
                [
                    {
                        "id": "CVE-2024-0204",
                        "title": "Sample Enriched Finding",
                        "severity": "CRITICAL",
                        "source": "nuclei",
                        "url": "https://verify.example.test/login",
                        "cve_id": "CVE-2024-0204",
                        "cwe_id": "CWE-425",
                    }
                ],
            )
            # Pre-existing historical legacy AIReports row MUST remain intact in DB!
            hist = AIReports(
                scan_id=scan_id,
                executive_report="# Legacy Historical Report",
                model_used="historical-legacy",
            )
            db.add(hist)
            db.commit()

            def _hdr(u):
                tok = create_access_token({"sub": u.username, "user_id": u.id, "role": u.role, "email": u.email})
                return {"Authorization": f"Bearer {tok}"}

            # Anonymous -> 401; Other user & Admin -> 403
            self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export/json").status_code, 401)
            self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export/json", headers=_hdr(other)).status_code, 403)
            self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export/json", headers=_hdr(admin)).status_code, 403)

            # Owner -> 200 with scan data & ZERO legacy `reports` / `report_provenance`
            resp = self.client.get(f"/api/scans/{scan_id}/export/json", headers=_hdr(owner))
            self.assertEqual(resp.status_code, 200)
            payload = resp.json()
            self.assertEqual(payload["assessment_meta"]["scan_id"], scan_id)
            self.assertIn("waf_bypass", payload)
            self.assertIn("vulnerabilities", payload)
            self.assertEqual(len(payload["vulnerabilities"]["findings"]), 1)
            self.assertNotIn("reports", payload)
            self.assertNotIn("report_provenance", payload)

            # Historical DB row remains untouched
            kept = db.query(AIReports).filter_by(scan_id=scan_id).first()
            self.assertIsNotNone(kept)
            self.assertEqual(kept.executive_report, "# Legacy Historical Report")

            # Legacy AI endpoints return 404 even with valid owner JWT
            self.assertEqual(self.client.get(f"/api/scans/{scan_id}/ai-report", headers=_hdr(owner)).status_code, 404)
            self.assertEqual(self.client.get(f"/api/scans/{scan_id}/export/html", headers=_hdr(owner)).status_code, 404)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
