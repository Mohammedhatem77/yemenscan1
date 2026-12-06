"""
YemScan Comprehensive System Verification Script (PostgreSQL + JWT RBAC + API + Enrichment + SSRF Guards).

Requires JWT authentication (via `--token` / `YEMENSCAN_TOKEN` or `--username` / `YEMENSCAN_USERNAME` +
`YEMENSCAN_PASSWORD` / interactive prompt) — never hardcodes secrets or bypasses RBAC.
"""

import argparse
import getpass
import os
import re
import shutil
import sys
from typing import Any, Dict, Optional

import requests
from dotenv import load_dotenv
from sqlalchemy import text

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

_LEGACY_PRIORITY_RE = re.compile(r"\bP[1-5]\b")


def resolve_jwt_token(
    base_url: str,
    cli_token: Optional[str] = None,
    cli_username: Optional[str] = None,
) -> Optional[str]:
    """Resolves a JWT bearer token via CLI flags, env vars, or /api/auth/login."""
    token = (cli_token or os.getenv("YEMENSCAN_TOKEN", "")).strip()
    if token:
        return token

    username = (cli_username or os.getenv("YEMENSCAN_USERNAME", "")).strip()
    if not username:
        return None

    password = os.getenv("YEMENSCAN_PASSWORD", "")
    if not password and sys.stdin.isatty():
        password = getpass.getpass(f"Password for {username}: ")
    if not password:
        return None

    resp = requests.post(
        f"{base_url.rstrip('/')}/api/auth/login",
        json={"username_or_email": username, "password": password},
        timeout=10,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Login failed with HTTP {resp.status_code}: {resp.text[:200]}")
    access_token = str(resp.json().get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Login response did not include an access_token")
    return access_token


def main() -> int:
    parser = argparse.ArgumentParser(description="YemScan Comprehensive System Verification")
    parser.add_argument("--base-url", default=os.getenv("YEMENSCAN_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=None, help="JWT access token (or set YEMENSCAN_TOKEN)")
    parser.add_argument("--username", default=None, help="Username/email for login (or set YEMENSCAN_USERNAME)")
    parser.add_argument("--scan-id", default=None, help="Specific owned scan_id to verify")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    results: Dict[str, Any] = {
        "database": {},
        "rbac": {},
        "api_endpoints": {},
        "security_validation": {},
        "enrichment_normalization": {},
        "nuclei_templates": {},
    }
    failures = []

    print("=" * 80)
    print("             YEMENSCAN COMPREHENSIVE SYSTEM VERIFICATION")
    print("=" * 80)

    # 1. Database Verification
    print("\n[1] VERIFYING DATABASE (PostgreSQL)...")
    load_dotenv(os.path.join(BASE_DIR, ".env"))
    try:
        from database import engine

        with engine.connect() as conn:
            tables = [
                r[0]
                for r in conn.execute(
                    text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;")
                ).fetchall()
            ]
            table_stats = {}
            for t in tables:
                table_stats[t] = conn.execute(text(f'SELECT COUNT(*) FROM "{t}"')).scalar_one()
        results["database"]["status"] = "OK"
        results["database"]["tables"] = table_stats
        print(f"  [PASS] PostgreSQL database is connected and readable: {len(tables)} tables")
        for t, cnt in table_stats.items():
            print(f"    - {t}: {cnt} records")
    except Exception as e:
        results["database"]["status"] = f"FAIL: {e}"
        failures.append(f"Database error: {e}")
        print(f"  [FAIL] Database error: {e}")

    # 2. JWT Authentication & RBAC Deny-by-Default Check
    print("\n[2] VERIFYING RBAC & JWT AUTHENTICATION...")
    try:
        r_unauth = requests.get(f"{base_url}/api/scans", timeout=10)
        unauth_ok = r_unauth.status_code == 401
        results["rbac"]["unauthenticated_scans_401"] = unauth_ok
        print(f"  {'[PASS]' if unauth_ok else '[FAIL]'} Unauthenticated GET /api/scans -> {r_unauth.status_code} (Expected 401)")
        if not unauth_ok:
            failures.append(f"Expected 401 on unauthenticated /api/scans, got {r_unauth.status_code}")
    except Exception as e:
        failures.append(f"RBAC check failed: {e}")
        print(f"  [FAIL] RBAC check exception: {e}")

    try:
        token = resolve_jwt_token(base_url, cli_token=args.token, cli_username=args.username)
    except Exception as e:
        print(f"  [FAIL] Authentication failed: {e}")
        return 1

    if not token:
        print("  [FAIL] Missing JWT credentials. Pass --token / YEMENSCAN_TOKEN or --username + YEMENSCAN_PASSWORD.")
        return 1

    auth_headers = {"Authorization": f"Bearer {token}"}

    # 3. REST API Endpoints Verification
    print("\n[3] VERIFYING REST API ENDPOINTS...")
    endpoints_to_test = [
        ("GET", "/", "Dashboard UI Home", 200, "text/html", False, None),
        ("GET", "/docs", "Swagger UI Docs", 200, "text/html", False, None),
        ("GET", "/openapi.json", "OpenAPI Specification", 200, "application/json", False, None),
        ("GET", "/api/scans", "List Owned Scans", 200, "application/json", True, None),
        ("GET", "/api/nuclei/info", "Nuclei Engine Info", 200, "application/json", True, None),
        ("GET", "/api/enrichment/status", "Enrichment Sources Status", 200, "application/json", True, None),
        ("POST", "/api/target/validate", "Target Validator (Valid domain)", 200, "application/json", False, {"domain": "google.com"}),
        ("POST", "/api/target/validate", "Target Validator (Disallow localhost IP)", 200, "application/json", False, {"domain": "127.0.0.1"}),
    ]

    for method, path, desc, expected_code, content_type, needs_auth, body in endpoints_to_test:
        try:
            url = base_url + path
            hdrs = auth_headers if needs_auth else {}
            if method == "GET":
                r = requests.get(url, headers=hdrs, timeout=10)
            else:
                r = requests.post(url, headers=hdrs, json=body, timeout=10)
            status_ok = r.status_code == expected_code
            ctype_ok = content_type in r.headers.get("content-type", "")
            extra_ok = True
            if path == "/api/target/validate" and body == {"domain": "google.com"} and status_ok:
                extra_ok = bool(r.json().get("valid") is True)
            elif path == "/api/target/validate" and body == {"domain": "127.0.0.1"} and status_ok:
                extra_ok = bool(r.json().get("valid") is False)
            passed = status_ok and ctype_ok and extra_ok
            print(f"  {'[PASS]' if passed else '[FAIL]'} {desc} ({method} {path}) -> {r.status_code} (Expected {expected_code})")
            results["api_endpoints"][f"{method} {path}"] = {"passed": passed, "code": r.status_code}
            if not passed:
                failures.append(f"{method} {path} failed (HTTP {r.status_code})")
        except Exception as e:
            print(f"  [FAIL] {desc} ({method} {path}) -> Exception: {e}")
            results["api_endpoints"][f"{method} {path}"] = {"passed": False, "error": str(e)}
            failures.append(f"{method} {path} exception: {e}")

    # 4. Specific Owned Scan Details & Exports
    print("\n[4] VERIFYING OWNED SCAN DETAILS & EXPORTS...")
    try:
        r = requests.get(f"{base_url}/api/scans", headers=auth_headers, timeout=10)
        scans_data = r.json().get("scans", []) if r.status_code == 200 else []
        target_scan_id = (args.scan_id or "").strip() or None
        if not target_scan_id and scans_data:
            target_scan_id = scans_data[0]["scan_id"]
            for s in scans_data:
                st = s.get("stats") or {}
                if st.get("vulnerabilities_count", 0) > 0 or st.get("subdomains_count", 0) > 0:
                    target_scan_id = s["scan_id"]
                    break

        if target_scan_id:
            print(f"  Testing with Owned Scan ID: {target_scan_id}")
            scan_endpoints = [
                ("GET", f"/api/scan/{target_scan_id}/status", "Scan Status"),
                ("GET", f"/api/scan/{target_scan_id}/discovery", "Discovery Results"),
                ("GET", f"/api/scan/{target_scan_id}/endpoints", "Endpoints & Services"),
                ("GET", f"/api/scan/{target_scan_id}/vulnerabilities", "Vulnerability Findings"),
                ("GET", f"/api/scan/{target_scan_id}/report", "Unified Report (JSON)"),
                ("GET", f"/api/scan/{target_scan_id}/results", "Combined Results"),
                ("GET", f"/api/scan/{target_scan_id}/ai-report", "AI Security Report"),
                ("GET", f"/api/scan/{target_scan_id}/export/html", "Export HTML"),
                ("GET", f"/api/scan/{target_scan_id}/export/json", "Export JSON"),
                ("GET", f"/api/scan/{target_scan_id}/export/markdown", "Export Markdown"),
            ]

            for method, path, desc in scan_endpoints:
                try:
                    r = requests.get(base_url + path, headers=auth_headers, timeout=30)
                    passed = r.status_code == 200
                    extra = ""
                    if "export" in path:
                        extra = f"Content-Length: {len(r.content)} bytes"
                    elif "ai-report" in path and passed:
                        j = r.json()
                        audit = (j.get("reference_fidelity_audit") or {}).get("status", "N/A")
                        extra = f"Model: {j.get('model_used')}, Audit: {audit}"
                    elif "vulnerabilities" in path and passed:
                        extra = f"{len(r.json().get('vulnerabilities', []))} vulns"
                    print(f"  {'[PASS]' if passed else '[FAIL]'} {desc} ({path}) -> {r.status_code} {extra}")
                    results["api_endpoints"][path] = {"passed": passed, "code": r.status_code}
                    if not passed:
                        failures.append(f"{path} failed with {r.status_code}")
                except Exception as e:
                    print(f"  [FAIL] {desc} ({path}) -> Exception: {e}")
                    results["api_endpoints"][path] = {"passed": False, "error": str(e)}
                    failures.append(f"{path} exception: {e}")
        else:
            print("  [SKIP] Authenticated user owns 0 scans and --scan-id was omitted (legacy unowned scans remain isolated).")
    except Exception as e:
        failures.append(f"Failed to list owned scans: {e}")
        print(f"  [FAIL] Failed to list owned scans: {e}")

    # 5. Target Validator Security Check
    print("\n[5] VERIFYING TARGET VALIDATION & SECURITY SANITIZATION...")
    validation_tests = [
        ("google.com", True, "Valid domain"),
        ("test.co.uk", True, "Valid TLD domain"),
        ("http://google.com:8080", True, "URL with port"),
        ("127.0.0.1", False, "Loopback IPv4 (Security Disallowed)"),
        ("localhost", False, "Localhost (Security Disallowed)"),
        ("192.168.1.1", False, "Private RFC1918 IP (Security Disallowed)"),
        ("10.0.0.1", False, "Private RFC1918 Class A (Security Disallowed)"),
        ("example.com; cat /etc/passwd", False, "Command Injection attempt"),
        ("example.com && rm -rf /", False, "Command Chaining attempt"),
        ("<script>alert(1)</script>", False, "XSS Payload in domain"),
    ]

    for target, expected_valid, desc in validation_tests:
        try:
            r = requests.post(f"{base_url}/api/target/validate", json={"domain": target}, timeout=5)
            data = r.json()
            is_valid = data.get("valid", False)
            passed = is_valid == expected_valid
            print(f"  {'[PASS]' if passed else '[FAIL]'} {desc} ('{target}') -> Valid: {is_valid} (Expected: {expected_valid})")
            results["security_validation"][target] = passed
            if not passed:
                failures.append(f"Target validation mismatch for {target}")
        except Exception as e:
            print(f"  [FAIL] {desc} ('{target}') -> Exception: {e}")
            failures.append(f"Target validation error for {target}: {e}")

    # 6. Vulnerability Normalizer & Reference Policy Check
    print("\n[6] VERIFYING VULNERABILITY NORMALIZATION ENGINE...")
    try:
        sample_findings = {
            "nuclei": [
                {
                    "template-id": "cve-2021-44228",
                    "info": {
                        "name": "Apache Log4j RCE",
                        "severity": "critical",
                        "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
                        "remediation": "Upgrade Log4j to 2.15.0 or later",
                    },
                    "matched-at": "https://example.com/login",
                }
            ],
            "wapiti": [
                {
                    "category": "Cross Site Scripting",
                    "level": 3,
                    "info": "Reflected XSS in search parameter",
                    "solution": "Filter and encode output parameter",
                    "http_request": "GET /search?q=<script> HTTP/1.1",
                }
            ],
        }
        r = requests.post(
            f"{base_url}/api/vulnerabilities/normalize",
            headers=auth_headers,
            json=sample_findings,
            timeout=10,
        )
        if r.status_code == 200:
            norm_data = r.json()
            vulns = norm_data.get("vulnerabilities", [])
            has_findings = len(vulns) >= 2
            no_custom_priority = all(
                "risk_priority" not in v
                and "priority_tier" not in v
                and not _LEGACY_PRIORITY_RE.search(str(v.get("priority", "")))
                for v in vulns
            )
            wapiti_no_fake_cvss = all(
                v.get("cvss_score") is None
                for v in vulns
                if str(v.get("source", "")).lower() == "wapiti"
            )
            passed = has_findings and no_custom_priority and wapiti_no_fake_cvss
            results["enrichment_normalization"] = {
                "passed": passed,
                "count": len(vulns),
                "no_custom_priority": no_custom_priority,
                "wapiti_no_fake_cvss": wapiti_no_fake_cvss,
            }
            print(f"  {'[PASS]' if passed else '[FAIL]'} Normalize Engine POST -> 200 OK ({len(vulns)} findings, no fake CVSS/P1-P5)")
            for v in vulns:
                print(
                    f"    - [{str(v.get('effective_severity') or v.get('severity') or 'UNKNOWN').upper()}] "
                    f"{v.get('title') or v.get('name')} (Source: {v.get('source')}, CWE: {v.get('cwe_id')}, CVSS: {v.get('cvss_score')})"
                )
            if not passed:
                failures.append("Normalize engine violated reference policy")
        else:
            failures.append(f"Normalize engine returned HTTP {r.status_code}")
            print(f"  [FAIL] Normalize Engine failed with status {r.status_code}")
    except Exception as e:
        failures.append(f"Normalize engine exception: {e}")
        print(f"  [FAIL] Normalize Engine exception: {e}")

    # 7. Nuclei Templates Inspection
    print("\n[7] VERIFYING NUCLEI TEMPLATES INTEGRATION...")
    try:
        r = requests.get(f"{base_url}/api/nuclei/info", headers=auth_headers, timeout=5)
        if r.status_code == 200:
            data = r.json()
            total_tpl = data.get("total_templates", 0)
            categories = data.get("categories", {})
            results["nuclei_templates"] = {"total": total_tpl, "categories": categories}
            print(f"  [PASS] Nuclei Engine Active: {total_tpl} templates available")
            for cat, count in categories.items():
                print(f"    * {cat}: {count} templates")
        else:
            failures.append(f"Nuclei info failed with {r.status_code}")
            print(f"  [FAIL] Nuclei Info returned status {r.status_code}")
    except Exception as e:
        failures.append(f"Nuclei info exception: {e}")
        print(f"  [FAIL] Nuclei Info exception: {e}")

    # 8. Check Tools Availability on System
    print("\n[8] VERIFYING OS & SECURITY TOOLS AVAILABILITY...")
    tools = ["docker", "subfinder", "naabu", "httpx", "kiterunner", "kr", "nuclei", "wapiti"]
    for tool in tools:
        path = shutil.which(tool)
        if path:
            print(f"  [FOUND] {tool:12} -> {path}")
        else:
            print(f"  [CONTAINER/NOT IN PATH] {tool:12} (System uses containerized/docker runner)")

    print("\n" + "=" * 80)
    print(f"VERIFICATION SUMMARY COMPLETED — Failures: {len(failures)}")
    if failures:
        for f in failures:
            print(f"  * {f}")
    print("=" * 80)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
