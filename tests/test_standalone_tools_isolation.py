"""
Phase 10 Architectural Guard & End-to-End Isolation Test Suite for YemenScan.

Permanently enforces architectural separation between all standalone independent
security tools (`core/standalone_tools/*`, `core/nuclei_standalone.py`,
`core/tasks.py`, `routers/standalone/*`, `routers/standalone_tools.py`,
`routers/standalone_nuclei.py`) and the sequential pipeline (`stage1/2/3`,
`origin_recon`, `scope_classifier`, `security_scan_planner`,
`sequential_execution_planner`, `waf_evasion`, `pipeline`, `execution_engine`).

Compatible with both `pytest` and `python3 -m unittest`.
"""

import ast
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from fastapi import FastAPI

import core.standalone_tools as standalone_pkg
import routers.standalone_tools as standalone_router_facade
from core.standalone_tools.common import update_standalone_status
from core.tasks import ALLOWED_STANDALONE_TOOLS

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_SEQUENTIAL_MODULES = (
    "core.stage1_discovery",
    "core.stage2_web_probing",
    "core.stage3_vulnerabilities",
    "core.origin_recon",
    "core.scope_classifier",
    "core.security_scan_planner",
    "core.sequential_execution_planner",
    "core.waf_evasion",
    "core.pipeline",
    "core.execution_engine",
)

FORBIDDEN_SHORT_NAMES = frozenset(m.split(".", 1)[1] for m in FORBIDDEN_SEQUENTIAL_MODULES)

LEGACY_REMOVED_ENGINE_FUNCTIONS = (
    "run_standalone_subfinder",
    "run_standalone_naabu",
    "run_standalone_httpx",
    "run_standalone_kiterunner",
    "run_standalone_nuclei_engine",
    "run_standalone_wapiti",
    "get_tools_readiness_status",
)


def _run_clean_import_probe(modules_to_import):
    """Imports modules in a fresh Python subprocess and returns loaded forbidden modules."""
    imports_stmt = "; ".join(f"import {mod}" for mod in modules_to_import)
    probe = (
        f"import json, sys; {imports_stmt}; "
        f"forbidden = {list(FORBIDDEN_SEQUENTIAL_MODULES)!r}; "
        "loaded = [m for m in forbidden if m in sys.modules]; "
        "print(json.dumps(loaded))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def _collect_forbidden_ast_imports(file_path):
    """Parses a Python file via AST and returns any forbidden sequential imports (top-level or nested)."""
    with open(file_path, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=file_path)

    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name or ""
                if any(mod == f or mod.startswith(f + ".") for f in FORBIDDEN_SEQUENTIAL_MODULES):
                    violations.append((node.lineno, f"import {mod}"))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if any(mod == f or mod.startswith(f + ".") for f in FORBIDDEN_SEQUENTIAL_MODULES):
                violations.append((node.lineno, f"from {mod} import ..."))
            elif mod == "core":
                for alias in node.names:
                    if alias.name in FORBIDDEN_SHORT_NAMES:
                        violations.append((node.lineno, f"from core import {alias.name}"))
    return violations


class TestStandaloneToolsArchitecturalIsolation(unittest.TestCase):
    def test_01_all_standalone_engines_and_tasks_import_zero_sequential_modules(self):
        loaded = _run_clean_import_probe(
            [
                "core.standalone_tools",
                "core.standalone_tools.common",
                "core.standalone_tools.subfinder_standalone",
                "core.standalone_tools.naabu_standalone",
                "core.standalone_tools.httpx_standalone",
                "core.standalone_tools.kiterunner_standalone",
                "core.standalone_tools.wapiti_standalone",
                "core.standalone_tools.origin_standalone",
                "core.nuclei_standalone",
                "core.tasks",
            ]
        )
        self.assertEqual(
            loaded,
            [],
            f"Standalone core engines/tasks pulled in forbidden sequential modules: {loaded}",
        )

    def test_02_all_standalone_routers_import_zero_sequential_modules(self):
        loaded = _run_clean_import_probe(
            [
                "routers.standalone_tools",
                "routers.standalone",
                "routers.standalone.schemas",
                "routers.standalone.subfinder_router",
                "routers.standalone.naabu_router",
                "routers.standalone.httpx_router",
                "routers.standalone.kiterunner_router",
                "routers.standalone.wapiti_router",
                "routers.standalone.origin_router",
                "routers.standalone.hub_router",
                "routers.standalone_nuclei",
            ]
        )
        self.assertEqual(
            loaded,
            [],
            f"Standalone API routers pulled in forbidden sequential modules: {loaded}",
        )

    def test_03_static_ast_guard_no_forbidden_imports_anywhere_in_standalone_files(self):
        scan_dirs = [
            os.path.join(PROJECT_ROOT, "core", "standalone_tools"),
            os.path.join(PROJECT_ROOT, "routers", "standalone"),
        ]
        target_files = [
            os.path.join(PROJECT_ROOT, "routers", "standalone_tools.py"),
        ]
        for directory in scan_dirs:
            self.assertTrue(os.path.isdir(directory), f"Expected standalone directory missing: {directory}")
            for entry in sorted(os.listdir(directory)):
                if entry.endswith(".py"):
                    target_files.append(os.path.join(directory, entry))

        # Guard against silently scanning an empty or incomplete tree
        # (8 core/standalone_tools/*.py + 9 routers/standalone/*.py + 1 facade = 18 files)
        self.assertGreaterEqual(len(target_files), 18)

        all_violations = {}
        for path in target_files:
            rel_path = os.path.relpath(path, PROJECT_ROOT)
            violations = _collect_forbidden_ast_imports(path)
            if violations:
                all_violations[rel_path] = violations

        self.assertEqual(
            all_violations,
            {},
            f"Static AST guard detected forbidden sequential imports in standalone files: {all_violations}",
        )

    def test_04_execution_engine_contains_no_legacy_standalone_wrappers(self):
        engine_path = os.path.join(PROJECT_ROOT, "core", "execution_engine.py")
        with open(engine_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=engine_path)

        defined_funcs = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        leftovers = sorted(fn for fn in LEGACY_REMOVED_ENGINE_FUNCTIONS if fn in defined_funcs)
        self.assertEqual(
            leftovers,
            [],
            f"core/execution_engine.py still defines legacy standalone wrappers: {leftovers}",
        )

    def test_05_full_standalone_contract_seven_tools_and_eleven_api_routes(self):
        expected_tools = {
            "subfinder",
            "naabu",
            "httpx",
            "kiterunner",
            "nuclei",
            "wapiti",
            "origin",
        }
        self.assertEqual(set(ALLOWED_STANDALONE_TOOLS), expected_tools)

        required_exports = (
            "run_standalone_subfinder",
            "run_standalone_naabu",
            "run_standalone_httpx",
            "run_standalone_kiterunner",
            "run_standalone_wapiti",
            "run_standalone_origin_recon",
            "run_standalone_nuclei_task",
            "get_tools_readiness_status",
        )
        for export_name in required_exports:
            self.assertTrue(
                callable(getattr(standalone_pkg, export_name, None)),
                f"core.standalone_tools missing callable export: {export_name}",
            )

        test_app = FastAPI()
        test_app.include_router(standalone_router_facade.router)
        openapi_paths = test_app.openapi().get("paths", {})
        route_methods = {
            path: {method.upper() for method in ops.keys()}
            for path, ops in openapi_paths.items()
        }
        expected_routes = {
            "/api/tools/subfinder": "POST",
            "/api/tools/naabu": "POST",
            "/api/tools/httpx": "POST",
            "/api/tools/kiterunner": "POST",
            "/api/tools/wapiti": "POST",
            "/api/tools/origin-ip": "POST",
            "/api/tools/nuclei": "POST",
            "/api/tools/status": "GET",
            "/api/tools/{scan_id}/status": "GET",
            "/api/tools/{scan_id}/results": "GET",
            "/api/tools/save-to-db": "POST",
        }
        self.assertEqual(set(route_methods.keys()), set(expected_routes.keys()))
        for path, method in expected_routes.items():
            self.assertIn(method, route_methods[path], f"Route {path} missing {method}")

    @patch("core.standalone_tools.common.update_status")
    def test_06_standalone_status_guard_blocks_all_sequential_phase_stages(self, mock_update_status):
        forbidden_stages = (
            "phase0_origin_recon",
            "phase1_discovery",
            "phase2_web_probing",
            "phase3_vulnerabilities",
        )
        for bad_stage in forbidden_stages:
            mock_update_status.reset_mock()
            update_standalone_status(
                "standalone_guard_test_001",
                "wapiti",
                status="running",
                stage=bad_stage,
                progress=50,
            )
            mock_update_status.assert_called_once()
            forwarded_stage = mock_update_status.call_args.kwargs.get("stage")
            self.assertNotEqual(forwarded_stage, bad_stage)
            self.assertFalse(
                str(forwarded_stage).startswith("phase"),
                f"Forbidden sequential stage leaked into standalone status: {forwarded_stage}",
            )
            self.assertEqual(forwarded_stage, "running_wapiti")


if __name__ == "__main__":
    unittest.main()
