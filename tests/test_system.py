"""
YemScan Manual End-to-End API Integration Verification Script.

Supports JWT authentication without hardcoding credentials in source:
  - Pass `--token` or set `YEMENSCAN_TOKEN`
  - Or pass `--username` / `YEMENSCAN_USERNAME` with `YEMENSCAN_PASSWORD`
    (or an interactive prompt when run in a terminal).
"""

import argparse
import getpass
import os
import sys
from typing import Dict, Optional

import requests

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def resolve_jwt_token(
    base_url: str,
    cli_token: Optional[str] = None,
    cli_username: Optional[str] = None,
) -> Optional[str]:
    """Resolves a JWT access token from CLI flags, environment variables, or login."""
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
    data = resp.json()
    access_token = str(data.get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Login response did not include an access_token")
    return access_token


def main() -> int:
    parser = argparse.ArgumentParser(description="YemScan API Integration Verification (JWT-authenticated)")
    parser.add_argument("--base-url", default=os.getenv("YEMENSCAN_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--token", default=None, help="JWT access token (or set YEMENSCAN_TOKEN)")
    parser.add_argument("--username", default=None, help="Username/email for /api/auth/login (or set YEMENSCAN_USERNAME)")
    parser.add_argument("--scan-id", default=None, help="Specific owned scan_id to verify")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    tests = []

    # 1. Dashboard HTML (public root asset)
    r = requests.get(f"{base_url}/", timeout=10)
    tests.append(("Dashboard HTML (GET /)", r.status_code == 200, f"Status {r.status_code}"))

    # 2. Enforce Deny-by-Default RBAC: unauthenticated /api/scans MUST return 401
    r_unauth = requests.get(f"{base_url}/api/scans", timeout=10)
    tests.append(("RBAC Unauth Guard (GET /api/scans -> 401)", r_unauth.status_code == 401, f"Status {r_unauth.status_code}"))

    try:
        token = resolve_jwt_token(base_url, cli_token=args.token, cli_username=args.username)
    except Exception as exc:
        print(f"[FAIL] Authentication error: {exc}")
        return 1

    if not token:
        print("[FAIL] Missing JWT credentials. Provide --token / YEMENSCAN_TOKEN or --username + YEMENSCAN_PASSWORD.")
        return 1

    headers: Dict[str, str] = {"Authorization": f"Bearer {token}"}

    # 3. Enrichment Registry Status
    r = requests.get(f"{base_url}/api/enrichment/status", headers=headers, timeout=10)
    enr_data = r.json() if r.status_code == 200 else {}
    tests.append(("Enrichment Status (GET /api/enrichment/status)", r.status_code == 200 and isinstance(enr_data.get("sources"), dict), f"Status {r.status_code}"))

    # 4. Scans History (strictly scoped to authenticated user)
    r = requests.get(f"{base_url}/api/scans", headers=headers, timeout=10)
    scans_data = r.json() if r.status_code == 200 else {}
    scans = scans_data.get("scans", [])
    tests.append(("List Owned Scans (GET /api/scans)", r.status_code == 200, f"{len(scans)} owned scans found"))

    scan_id = (args.scan_id or "").strip() or (scans[0]["scan_id"] if scans else None)
    if scan_id:
        r = requests.get(f"{base_url}/api/scan/{scan_id}/status", headers=headers, timeout=10)
        tests.append(("Scan Status (GET /api/scan/status)", r.status_code == 200, f"Status {r.status_code}"))

        r = requests.get(f"{base_url}/api/scan/{scan_id}/discovery", headers=headers, timeout=10)
        sub_count = len(r.json().get("subdomains", [])) if r.status_code == 200 else 0
        tests.append(("Discovery Results (GET /api/scan/discovery)", r.status_code == 200, f"{sub_count} subdomains"))

        r = requests.get(f"{base_url}/api/scan/{scan_id}/endpoints", headers=headers, timeout=10)
        ep_json = r.json() if r.status_code == 200 else {}
        web_count = len(ep_json.get("live_web_services", []))
        api_count = len(ep_json.get("api_endpoints", []))
        tests.append(("Endpoints & Web (GET /api/scan/endpoints)", r.status_code == 200, f"{web_count} web services, {api_count} APIs"))

        r = requests.get(f"{base_url}/api/scan/{scan_id}/vulnerabilities", headers=headers, timeout=10)
        vuln_json = r.json() if r.status_code == 200 else {}
        vulns = vuln_json.get("vulnerabilities", [])
        no_legacy_prio = all("risk_priority" not in v and "priority_tier" not in v for v in vulns)
        tests.append(("Vulnerabilities (GET /api/scan/vulnerabilities)", r.status_code == 200 and no_legacy_prio, f"{len(vulns)} findings"))

        r = requests.get(f"{base_url}/api/scan/{scan_id}/ai-report", headers=headers, timeout=30)
        d = r.json() if r.status_code == 200 else {}
        rep_len = len(d.get("ai_report_markdown", ""))
        audit_status = (d.get("reference_fidelity_audit") or {}).get("status", "N/A")
        ai_ok = r.status_code == 200 and d.get("status") == "success" and rep_len > 100
        tests.append(("AI Security Report (GET /api/scan/ai-report)", ai_ok, f"Model: {d.get('model_used')}, Audit: {audit_status}, Length: {rep_len} chars"))
    else:
        print("[SKIP] Authenticated user owns 0 scan sessions and --scan-id was not provided; skipping scan-specific checks.")

    # 5. Nuclei Info
    r = requests.get(f"{base_url}/api/nuclei/info", headers=headers, timeout=30)
    tpl_count = r.json().get("total_templates", 0) if r.status_code == 200 else 0
    tests.append(("Nuclei Engine Info (GET /api/nuclei/info)", r.status_code == 200, f"{tpl_count} templates available"))

    print("=" * 70)
    print("              YEMENSCAN SYSTEM INTEGRATION VERIFICATION")
    print("=" * 70)
    all_passed = True
    for name, passed, info in tests:
        status_str = "[PASS] [OK]" if passed else "[FAIL] [X]"
        if not passed:
            all_passed = False
        print(f"{status_str} {name:46} -> {info}")
    print("=" * 70)
    print("FINAL RESULT:", "ALL SYSTEMS OPERATIONAL & WORKING PERFECTLY!" if all_passed else "SOME ISSUES DETECTED")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
