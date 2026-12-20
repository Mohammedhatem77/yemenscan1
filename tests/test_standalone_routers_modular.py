"""
Phase 9 Router Modularization & Isolation Tests for `routers/standalone/`
and the `routers/standalone_tools.py` compatibility facade.

Compatible with both `pytest` and `python3 -m unittest`.
"""

import os
import subprocess
import sys
import unittest

from fastapi import FastAPI

import routers.standalone as standalone_pkg
import routers.standalone_tools as facade_mod
from routers.standalone import schemas


class TestStandaloneRoutersModular(unittest.TestCase):
    def test_01_all_eleven_api_tools_routes_registered_with_exact_methods(self):
        test_app = FastAPI()
        test_app.include_router(facade_mod.router)
        openapi_paths = test_app.openapi().get("paths", {})
        route_methods = {
            path: {method.upper() for method in ops.keys()}
            for path, ops in openapi_paths.items()
        }

        expected = {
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
        self.assertEqual(set(route_methods.keys()), set(expected.keys()))
        for path, method in expected.items():
            self.assertIn(path, route_methods, f"Missing route: {path}")
            self.assertIn(method, route_methods[path], f"Route {path} missing method {method}")

    def test_02_facade_reexports_all_eight_schemas_identically(self):
        schema_names = (
            "StandaloneSubfinderReq",
            "StandaloneNaabuReq",
            "StandaloneHttpxReq",
            "StandaloneKiterunnerReq",
            "StandaloneNucleiReq",
            "StandaloneWapitiReq",
            "OriginReconReq",
            "SaveStandaloneReq",
        )
        for name in schema_names:
            self.assertIs(getattr(facade_mod, name), getattr(schemas, name))
            self.assertIs(getattr(standalone_pkg, name), getattr(schemas, name))

        self.assertIs(facade_mod.router, standalone_pkg.router)

    def test_03_all_modular_standalone_routers_import_zero_sequential_modules(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        probe = (
            "import json, sys; "
            "import routers.standalone; "
            "import routers.standalone_tools; "
            "import routers.standalone.subfinder_router; "
            "import routers.standalone.naabu_router; "
            "import routers.standalone.httpx_router; "
            "import routers.standalone.kiterunner_router; "
            "import routers.standalone.wapiti_router; "
            "import routers.standalone.origin_router; "
            "import routers.standalone.hub_router; "
            "forbidden = ["
            "'core.stage1_discovery', "
            "'core.stage2_web_probing', "
            "'core.stage3_vulnerabilities', "
            "'core.origin_recon', "
            "'core.scope_classifier', "
            "'core.security_scan_planner', "
            "'core.sequential_execution_planner', "
            "'core.pipeline', "
            "'core.execution_engine'"
            "]; "
            "loaded = [m for m in forbidden if m in sys.modules]; "
            "print(json.dumps(loaded))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        self.assertEqual(
            proc.stdout.strip(),
            "[]",
            f"Forbidden sequential modules loaded by routers/standalone: {proc.stdout}",
        )


if __name__ == "__main__":
    unittest.main()
