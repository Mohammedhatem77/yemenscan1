"""
Comprehensive Test Suite for Stage 4: Eliminating Active Injection False Positives.

Covers:
  1. Exact reproduction of skyway-trave.onrender.com false positives:
     - GET /api/v1/flights?id=%2A%29%29%00nosuchvalue returning HTTP 500 with
       sqlite3.ProgrammingError (null character) + Python Traceback claimed as LDAP Injection.
     - GET /.git/config?%2A%29%29%00nosuchvalue returning HTTP 200 text/plain claimed as LDAP Injection.
  2. Family-strict has_real_engine_error(text, expected_family=...) and backward compatibility.
  3. Cross-family error contradiction detector (cross_family_error_contradiction) online and offline.
  4. Hardened HTTP 500 control probes (wrong_type + raw ys_null%00canary) and strict LDAP-500 proof.
  5. Static/non-executable resource guard (static_non_executable_resource_guard) while keeping
     non-injection findings (Information Disclosure / Exposed Configuration for /.git/config) 100% intact.
  6. Positive Controls (Zero False Negatives):
     OpenLDAP, Active Directory, JNDI LDAP errors, LDAP boolean differential, SQLi (SQLite/PostgreSQL/MySQL
     and Nuclei safe_signature_based_checks), HTTP 500 SQLi anomaly, DOM XSS, CRLF, Blind Time-Based SQLi,
     LFI, Command Injection, SSTI, and /.git/config Information Disclosure.
  7. Offline mode (allow_network_probes=False) verification with zero HTTP calls.
  8. Suppression transparency in triage_suppressed.json via unify_and_save_vulnerabilities.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from core import injection_verifier as inj_mod
from core.injection_verifier import (
    detect_cross_family_error_contradiction,
    filter_unverified_injection_false_positives,
    has_real_engine_error,
    verify_single_injection_finding,
)
from core.stage3_vulnerabilities import unify_and_save_vulnerabilities
from core.waf_false_positive_filter import is_real_database_error


SKYWAY_SQLITE_NULL_BODY = (
    '{"error":"SQL syntax or execution error",'
    '"query":"SELECT * FROM flights WHERE id = *))\\u0000nosuchvalue",'
    '"detail":"the query contains a null character",'
    '"traceback":"Traceback (most recent call last):\\n'
    '  File \\"/app/app/main.py\\", line 678, in api_get_flight\\n'
    '    rows = [dict(r) for r in conn.execute(query).fetchall()]\\n'
    '                             ^^^^^^^^^^^^^^^^^^^\\n'
    'sqlite3.ProgrammingError: the query contains a null character\\n"}'
)

SKYWAY_GIT_CONFIG_BODY = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    "\tbare = false\n"
    '[remote "origin"]\n'
    "\turl = https://git.skyway-travel.example.com/platform/skyway-web.git\n"
    "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    '[branch "main"]\n'
    "\tremote = origin\n"
    "\tmerge = refs/heads/main\n"
)


def _skyway_flights_ldap_fp(include_response_evidence: bool = True) -> dict:
    finding = {
        "finding_id": "b786aec795eb06e3",
        "id": "WAP-LDAP_INJ-B786",
        "title": "LDAP Injection",
        "severity": "CRITICAL",
        "coverage_family": "ldap_injection",
        "url": "https://skyway-trave.onrender.com/api/v1/flights",
        "description": "LDAP Injection via injection in the parameter id",
        "source": "Wapiti DAST",
        "sources": ["wapiti"],
        "source_rule": "LDAP Injection",
        "source_evidence": {
            "method": "GET",
            "path": "/api/v1/flights",
            "parameter": "id",
            "module": "ldap",
            "curl_command": 'curl "https://skyway-trave.onrender.com/api/v1/flights?id=%2A%29%29%00nosuchvalue"',
            "info": "LDAP Injection via injection in the parameter id",
        },
    }
    if include_response_evidence:
        finding["source_evidence"].update(
            {
                "response_status_code": 500,
                "response_content_type": "application/json",
                "response_body_excerpt": SKYWAY_SQLITE_NULL_BODY,
            }
        )
        finding["response_evidence"] = {
            "status_code": 500,
            "location": "",
            "content_type": "application/json",
            "headers": {"content-type": "application/json"},
            "body_excerpt": SKYWAY_SQLITE_NULL_BODY,
        }
    return finding


def _skyway_git_config_ldap_fp(include_response_evidence: bool = True) -> dict:
    finding = {
        "finding_id": "db44b40fe8e460fe",
        "id": "WAP-LDAP_INJ-DB44",
        "title": "LDAP Injection",
        "severity": "CRITICAL",
        "coverage_family": "ldap_injection",
        "url": "https://skyway-trave.onrender.com/.git/config",
        "description": "LDAP Injection in https://skyway-trave.onrender.com/.git/config via injection in the query string",
        "source": "Wapiti DAST",
        "sources": ["wapiti"],
        "source_rule": "LDAP Injection",
        "source_evidence": {
            "method": "GET",
            "path": "/.git/config",
            "parameter": "QUERY_STRING",
            "module": "ldap",
            "curl_command": 'curl "https://skyway-trave.onrender.com/.git/config?%2A%29%29%00nosuchvalue"',
            "info": "LDAP Injection in https://skyway-trave.onrender.com/.git/config via injection in the query string",
        },
    }
    if include_response_evidence:
        finding["source_evidence"].update(
            {
                "response_status_code": 200,
                "response_content_type": "text/plain; charset=utf-8",
                "response_body_excerpt": SKYWAY_GIT_CONFIG_BODY,
            }
        )
        finding["response_evidence"] = {
            "status_code": 200,
            "location": "",
            "content_type": "text/plain; charset=utf-8",
            "headers": {"content-type": "text/plain; charset=utf-8"},
            "body_excerpt": SKYWAY_GIT_CONFIG_BODY,
        }
    return finding


class TestStage4FalsePositiveFixes(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="yemenscan_stage4_")
        self.scan_id = "scan_stage4_test_001"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Family-strict has_real_engine_error & WAF DB helper
    # ------------------------------------------------------------------
    def test_is_real_database_error_recognizes_sqlite_programming_error(self):
        self.assertTrue(
            is_real_database_error("sqlite3.ProgrammingError: the query contains a null character")
        )
        self.assertTrue(
            is_real_database_error("sqlite3.OperationalError: near '*': syntax error")
        )

    def test_has_real_engine_error_backward_compatible_when_family_is_none(self):
        self.assertIsNotNone(has_real_engine_error(SKYWAY_SQLITE_NULL_BODY))
        self.assertIsNotNone(has_real_engine_error("Traceback (most recent call last):"))
        self.assertIsNotNone(has_real_engine_error("Invalid DN syntax"))
        self.assertIsNotNone(has_real_engine_error("root:x:0:0:root:/root:/bin/bash"))
        self.assertIsNotNone(has_real_engine_error("uid=33(www-data) gid=33(www-data)"))
        self.assertIsNotNone(has_real_engine_error("jinja2.exceptions.TemplateSyntaxError: unexpected"))
        self.assertIsNone(has_real_engine_error("<html><body>Hello World</body></html>"))

    def test_has_real_engine_error_strict_ldap_rejects_sql_and_generic_tracebacks(self):
        non_ldap_samples = [
            SKYWAY_SQLITE_NULL_BODY,
            "sqlite3.ProgrammingError: the query contains a null character",
            "sqlite3.OperationalError: no such column: foo",
            "psycopg2.errors.SyntaxError: syntax error at or near '",
            "Warning: mysql_fetch_array(): You have an error in your SQL syntax",
            "ORA-00933: SQL command not properly ended",
            "Microsoft OLE DB Provider for SQL Server: Unclosed quotation mark after the character string",
            "Traceback (most recent call last):\n  File 'app.py', line 1",
            "java.lang.NullPointerException: Cannot invoke method",
            "Fatal error: Uncaught Error: Call to undefined function foo()",
        ]
        for sample in non_ldap_samples:
            self.assertIsNone(
                has_real_engine_error(sample, expected_family="ldap_injection"),
                f"LDAP must NEVER be confirmed from non-LDAP error: {sample[:80]}",
            )

    def test_has_real_engine_error_strict_ldap_accepts_real_ldap_engines(self):
        real_ldap_samples = [
            "OpenLDAP: Invalid DN syntax",
            "Bad search filter: (*))",
            "javax.naming.NameNotFoundException: [LDAP: error code 32 - No Such Object]",
            "javax.naming.directory.InvalidSearchFilterException: Missing 'equals'",
            "com.sun.jndi.ldap.LdapCtx.search",
            "LDAPException: invalid filter",
            "The distinguished name has an invalid syntax",
            "The search filter is invalid",
            "Warning: ldap_search(): Search: Bad search filter",
            "Supplied argument is not a valid ldap link resource",
        ]
        for sample in real_ldap_samples:
            self.assertIsNotNone(
                has_real_engine_error(sample, expected_family="ldap_injection"),
                f"Authentic LDAP error must match ldap_injection: {sample}",
            )

    def test_has_real_engine_error_strict_ssti_and_cross_family_contradiction(self):
        self.assertIsNone(
            has_real_engine_error(SKYWAY_SQLITE_NULL_BODY, expected_family="ssti")
        )
        self.assertEqual(
            has_real_engine_error("jinja2.exceptions.TemplateSyntaxError: unexpected '}'", expected_family="ssti"),
            "Template Injection Error",
        )
        self.assertIsNotNone(
            detect_cross_family_error_contradiction("ssti", "sqlite3.OperationalError: syntax error")
        )
        self.assertIsNotNone(
            detect_cross_family_error_contradiction("command_execution", "You have an error in your SQL syntax")
        )
        # Authentic claimed-family proof alongside another error must NOT contradict
        mixed = SKYWAY_SQLITE_NULL_BODY + "\nOpenLDAP Invalid DN syntax"
        self.assertIsNone(detect_cross_family_error_contradiction("ldap_injection", mixed))

    # ------------------------------------------------------------------
    # 2. Exact SkyWay Reproduction — Case 1 (SQLite null-byte claimed as LDAP)
    # ------------------------------------------------------------------
    def test_skyway_flights_ldap_fp_suppressed_online_and_offline(self):
        for allow_net in (True, False):
            finding = _skyway_flights_ldap_fp(include_response_evidence=True)
            verified, suppressed = filter_unverified_injection_false_positives(
                [finding],
                probe_fn=lambda u: (_ for _ in ()).throw(AssertionError("Should not need probe when stored contradiction exists")),
                allow_network_probes=allow_net,
            )
            self.assertEqual(len(verified), 0)
            self.assertEqual(len(suppressed), 1)
            rec = suppressed[0]
            self.assertEqual(rec["rule_gate"], "cross_family_error_contradiction")
            self.assertEqual(rec["claimed_family"], "ldap_injection")
            self.assertEqual(rec["detected_engine_family"], "sql_injection")
            self.assertEqual(rec["detected_engine_error"], "SQLite Database Error")
            self.assertIn("SQLite", rec["reason"])
            self.assertIn("LDAP", rec["reason"])
            self.assertIn("Null-Byte", rec["reason"])

    def test_skyway_flights_ldap_fp_suppressed_from_live_probe_only(self):
        finding = _skyway_flights_ldap_fp(include_response_evidence=False)

        def fake_probe(url):
            if "%00" in url:
                return {
                    "url": url,
                    "status_code": 500,
                    "headers": {"content-type": "application/json"},
                    "body": SKYWAY_SQLITE_NULL_BODY,
                }
            return {
                "url": url,
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": '[{"id": 1, "origin": "SAH", "dest": "ADE"}]',
            }

        verified, suppressed = filter_unverified_injection_false_positives([finding], probe_fn=fake_probe)
        self.assertEqual(len(verified), 0)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["rule_gate"], "cross_family_error_contradiction")
        self.assertEqual(suppressed[0]["detected_engine_error"], "SQLite Database Error")

    # ------------------------------------------------------------------
    # 3. Hardened HTTP 500 control probes & strict LDAP-500 rule
    # ------------------------------------------------------------------
    def test_generic_http500_null_byte_control_preserves_raw_percent00_and_suppresses(self):
        seen_urls = []

        def fake_probe(url):
            seen_urls.append(url)
            if "ys_null%00canary" in url:
                return {
                    "url": url,
                    "status_code": 500,
                    "headers": {"content-type": "application/json"},
                    "body": '{"error": "Internal Server Error"}',
                }
            if "%2A%29%29%00nosuchvalue" in url:
                return {
                    "url": url,
                    "status_code": 500,
                    "headers": {"content-type": "application/json"},
                    "body": '{"error": "Internal Server Error"}',
                }
            return {
                "url": url,
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"flights": [{"id": 1}]}',
            }

        finding = _skyway_flights_ldap_fp(include_response_evidence=False)
        verified, suppressed = filter_unverified_injection_false_positives([finding], probe_fn=fake_probe)
        self.assertEqual(len(verified), 0)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["rule_gate"], "generic_http500_input_error")
        self.assertEqual(suppressed[0]["control_probe_type"], "null_byte")
        self.assertTrue(
            any("ys_null%00canary" in u and "ys_null%2500canary" not in u for u in seen_urls),
            f"Expected raw %00 null-byte canary probe, got URLs: {seen_urls}",
        )

    def test_ldap_generic_http500_without_ldap_error_or_boolean_diff_is_suppressed(self):
        def fake_probe(url):
            if "%2A%29%29%00nosuchvalue" in url:
                return {"url": url, "status_code": 500, "headers": {}, "body": "Internal Error"}
            # Neutral controls and LDAP boolean probes all return identical 200
            return {"url": url, "status_code": 200, "headers": {"content-type": "text/html"}, "body": "<html><body>Directory</body></html>"}

        finding = _skyway_flights_ldap_fp(include_response_evidence=False)
        verified, suppressed = filter_unverified_injection_false_positives([finding], probe_fn=fake_probe)
        self.assertEqual(len(verified), 0)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["rule_gate"], "generic_http500_input_error")
        self.assertIn("objectClass", suppressed[0]["reason"])

    # ------------------------------------------------------------------
    # 4. Exact SkyWay Reproduction — Case 2 (Static /.git/config claimed as LDAP)
    # ------------------------------------------------------------------
    def test_skyway_git_config_ldap_fp_suppressed_online_and_offline(self):
        for allow_net in (True, False):
            finding = _skyway_git_config_ldap_fp(include_response_evidence=True)
            verified, suppressed = filter_unverified_injection_false_positives(
                [finding],
                probe_fn=lambda u: (_ for _ in ()).throw(AssertionError("Static guard should suppress before probing")),
                allow_network_probes=allow_net,
            )
            self.assertEqual(len(verified), 0)
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(suppressed[0]["rule_gate"], "static_non_executable_resource_guard")
            self.assertIn("Information Disclosure", suppressed[0]["reason"])

    def test_static_non_executable_resources_suppressed_as_injection(self):
        cases = [
            ("https://target.test/.env", "text/plain", "APP_KEY=secret"),
            ("https://target.test/assets/style.css", "text/css", "body { color: black; }"),
            ("https://target.test/static/app.js", "application/javascript", "console.log(1);"),
            ("https://target.test/images/logo.png", "image/png", ""),
            ("https://target.test/fonts/inter.woff2", "font/woff2", ""),
        ]
        for url, ct, body in cases:
            finding = {
                "id": "WAP-LDAP-STATIC",
                "title": "LDAP Injection",
                "severity": "CRITICAL",
                "coverage_family": "ldap_injection",
                "url": url,
                "source_evidence": {"parameter": "QUERY_STRING"},
                "response_evidence": {"status_code": 200, "content_type": ct, "body_excerpt": body},
            }
            verified, suppressed = filter_unverified_injection_false_positives([finding], allow_network_probes=False)
            self.assertEqual(len(verified), 0, f"Static resource should be suppressed: {url}")
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(suppressed[0]["rule_gate"], "static_non_executable_resource_guard")

    def test_unify_suppresses_both_skyway_fps_and_preserves_git_info_disclosure_with_transparency(self):
        git_exposed = {
            "id": "git-config",
            "template_id": "git-config",
            "title": "Git Configuration - Detect",
            "severity": "MEDIUM",
            "coverage_family": "exposed_configuration",
            "url": "https://skyway-trave.onrender.com/.git/config",
            "source": "nuclei",
            "sources": ["nuclei"],
            "response": f"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{SKYWAY_GIT_CONFIG_BODY}",
        }
        git_info_disc = {
            "id": "info-disc-git",
            "title": "Information Disclosure - .git/config",
            "severity": "MEDIUM",
            "coverage_family": "information_disclosure",
            "url": "https://skyway-trave.onrender.com/.git/config",
            "source": "nuclei",
            "sources": ["nuclei"],
        }
        wapiti_fps = [
            _skyway_flights_ldap_fp(include_response_evidence=True),
            _skyway_git_config_ldap_fp(include_response_evidence=True),
        ]

        with patch("core.stage3_vulnerabilities.update_status"):
            unified = unify_and_save_vulnerabilities(
                self.test_dir,
                self.scan_id,
                [git_exposed, git_info_disc],
                wapiti_fps,
                allow_network_probes=False,
            )

        # Neither false LDAP Injection may survive; .git/config disclosure MUST survive!
        unified_titles = [f.get("title") for f in unified]
        self.assertNotIn("LDAP Injection", unified_titles)
        self.assertTrue(
            any("Git Configuration" in str(t) or "Information Disclosure" in str(t) for t in unified_titles),
            f"Expected /.git/config disclosure to survive, got: {unified_titles}",
        )

        triage_file = os.path.join(self.test_dir, "triage_suppressed.json")
        self.assertTrue(os.path.exists(triage_file))
        with open(triage_file, "r", encoding="utf-8") as tf:
            tdata = json.load(tf)

        self.assertEqual(tdata["injection_suppressed_count"], 2)
        self.assertEqual(
            tdata["injection_suppressed_by_gate"],
            {
                "cross_family_error_contradiction": 1,
                "static_non_executable_resource_guard": 1,
            },
        )
        self.assertEqual(len(tdata["suppressed_false_positives"]), 2)
        self.assertIn("تناقض محرك الخطأ بين العائلات", tdata["summary_ar"])
        self.assertIn("مورد ثابت غير تنفيذي", tdata["summary_ar"])

    # ------------------------------------------------------------------
    # 5. Positive Controls — Zero False Negatives
    # ------------------------------------------------------------------
    def test_positive_control_real_ldap_error_and_boolean_differential_preserved(self):
        real_openldap = {
            "id": "WAP-LDAP-OPENLDAP",
            "title": "LDAP Injection",
            "severity": "CRITICAL",
            "coverage_family": "ldap_injection",
            "url": "https://corp.local/directory?user=admin",
            "response_evidence": {"status_code": 500, "body_excerpt": "OpenLDAP: Invalid DN syntax"},
        }
        real_ad = {
            "id": "WAP-LDAP-AD",
            "title": "LDAP Injection",
            "severity": "CRITICAL",
            "coverage_family": "ldap_injection",
            "url": "https://corp.local/ad-search?q=*",
            "response_evidence": {
                "status_code": 500,
                "body_excerpt": "The distinguished name has an invalid syntax",
            },
        }
        verified, suppressed = filter_unverified_injection_false_positives([real_openldap, real_ad])
        self.assertEqual(len(verified), 2)
        self.assertEqual(len(suppressed), 0)
        self.assertEqual(verified[0]["verification_status"], "confirmed_error_proof")
        self.assertEqual(verified[1]["verification_status"], "confirmed_error_proof")

        # LDAP boolean differential *(objectClass=*) vs *(objectClass=nonexistent)
        ldap_bool = {
            "id": "WAP-LDAP-BOOL",
            "title": "LDAP Injection",
            "severity": "CRITICAL",
            "coverage_family": "ldap_injection",
            "url": "https://corp.local/directory?user=alice",
            "source_evidence": {
                "parameter": "user",
                "curl_command": 'curl "https://corp.local/directory?user=%2A%29%29%00nosuchvalue"',
            },
        }

        def fake_ldap_bool_probe(url):
            if "%2A%29%29%00nosuchvalue" in url:
                return {"url": url, "status_code": 500, "headers": {}, "body": "Server Error"}
            if "objectClass%3D%2A" in url or "objectClass=*" in url:
                rows = "".join(f"<tr><td>uid=user{i}</td><td>corp.local</td></tr>" for i in range(12))
                return {"url": url, "status_code": 200, "headers": {}, "body": f"<html><body><table>{rows}</table></body></html>"}
            if "nonexistent" in url:
                return {"url": url, "status_code": 200, "headers": {}, "body": "<html><body><p>No results found</p></body></html>"}
            return {"url": url, "status_code": 200, "headers": {}, "body": "<html><body><p>Alice</p></body></html>"}

        v_bool, s_bool = filter_unverified_injection_false_positives([ldap_bool], probe_fn=fake_ldap_bool_probe)
        self.assertEqual(len(v_bool), 1)
        self.assertEqual(len(s_bool), 0)
        self.assertEqual(v_bool[0]["verification_status"], "confirmed_ldap_boolean_differential")

    def test_positive_controls_sqli_nuclei_xss_crlf_timesql_lfi_cmd(self):
        sqli_nuclei = {
            "id": "sqli-error-based",
            "title": "Error based SQL Injection",
            "severity": "CRITICAL",
            "coverage_family": "safe_signature_based_checks",
            "url": "https://skyway-trave.onrender.com/api/v1/flights?id=1'",
            "response": f"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n{SKYWAY_SQLITE_NULL_BODY}",
        }
        sqli_pg = {
            "id": "WAP-SQLI-PG",
            "title": "SQL Injection Vulnerability",
            "severity": "CRITICAL",
            "coverage_family": "sql_injection",
            "url": "https://app.local/orders?id=1",
            "response_evidence": {"status_code": 500, "body_excerpt": "Warning: pg_query(): Query failed: syntax error"},
        }
        sqli_mysql = {
            "id": "WAP-SQLI-MY",
            "title": "SQL Injection Vulnerability",
            "severity": "CRITICAL",
            "coverage_family": "sql_injection",
            "url": "https://app.local/users?id=1",
            "response_evidence": {
                "status_code": 500,
                "body_excerpt": "You have an error in your SQL syntax; check the manual",
            },
        }
        lfi_plain = {
            "id": "WAP-LFI-REAL",
            "title": "Local File Inclusion",
            "severity": "HIGH",
            "coverage_family": "file_inclusion",
            "url": "https://app.local/brochures?file=../../../../etc/passwd",
            "response_evidence": {
                "status_code": 200,
                "content_type": "text/plain",
                "body_excerpt": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
            },
        }
        cmd_real = {
            "id": "WAP-CMD-REAL",
            "title": "OS Command Execution",
            "severity": "CRITICAL",
            "coverage_family": "command_execution",
            "url": "https://app.local/ping?host=127.0.0.1;id",
            "response_evidence": {"status_code": 200, "body_excerpt": "uid=33(www-data) gid=33(www-data) groups=33(www-data)"},
        }
        crlf_real = {
            "id": "WAP-CRLF-REAL",
            "title": "CRLF Injection",
            "severity": "HIGH",
            "coverage_family": "crlf_injection",
            "url": "https://app.local/redirect?next=foo",
            "response_evidence": {"status_code": 302, "body_excerpt": "Set-Cookie: wapiti=1"},
        }
        verified, suppressed = filter_unverified_injection_false_positives(
            [sqli_nuclei, sqli_pg, sqli_mysql, lfi_plain, cmd_real, crlf_real],
            allow_network_probes=False,
        )
        self.assertEqual(len(verified), 6)
        self.assertEqual(len(suppressed), 0)
        self.assertEqual(verified[0]["verification_status"], "confirmed_error_proof")
        self.assertEqual(verified[0]["verification_evidence"], "SQLite Database Error")
        self.assertEqual(verified[5]["verification_status"], "confirmed_crlf")

        # HTTP 500 SQLi anomaly where ONLY SQL quote payload triggers 500 (neutral control returns 200)
        sqli_500 = {
            "id": "WAP-SQLI-500",
            "title": "SQL Injection Vulnerability",
            "severity": "CRITICAL",
            "coverage_family": "sql_injection",
            "url": "https://legacy.test/item?id=1",
            "source_evidence": {"parameter": "id", "curl_command": 'curl "https://legacy.test/item?id=1%27"'},
        }
        v500, s500 = filter_unverified_injection_false_positives(
            [sqli_500],
            probe_fn=lambda u: (
                {"url": u, "status_code": 500, "headers": {}, "body": "Internal Error"}
                if "%27" in u
                else {"url": u, "status_code": 200, "headers": {}, "body": "<html><body>Item 1</body></html>"}
            ),
        )
        self.assertEqual(len(v500), 1)
        self.assertEqual(len(s500), 0)
        self.assertEqual(v500[0]["verification_status"], "confirmed_http500_anomaly")

        # DOM XSS + Blind Time-based SQLi
        dom_xss = {
            "id": "WAP-XSS-POS",
            "title": "Cross-Site Scripting (XSS)",
            "severity": "HIGH",
            "coverage_family": "cross_site_scripting",
            "url": "https://legacy.test/search?q=1",
            "source_evidence": {"parameter": "q", "curl_command": 'curl "https://legacy.test/search?q=<script>alert(1)</script>"'},
        }
        v_xss, s_xss = filter_unverified_injection_false_positives(
            [dom_xss],
            probe_fn=lambda u: {
                "url": u,
                "status_code": 200,
                "headers": {"content-type": "text/html"},
                "body": "<html><body><script>alert(1)</script></body></html>" if "<script>" in u else "<html><body>Search</body></html>",
            },
        )
        self.assertEqual(len(v_xss), 1)
        self.assertEqual(len(s_xss), 0)
        self.assertEqual(v_xss[0]["verification_status"], "confirmed_dom_xss")

        time_sqli = {
            "id": "WAP-TIME-POS",
            "title": "SQL Injection (Time-Based Blind)",
            "severity": "CRITICAL",
            "coverage_family": "sql_injection",
            "source_rule": "timesql",
            "url": "https://legacy.test/item?id=5",
            "source_evidence": {"parameter": "id"},
        }
        v_time, s_time = filter_unverified_injection_false_positives(
            [time_sqli],
            probe_fn=lambda u: {"url": u, "status_code": 200, "headers": {"content-type": "text/html"}, "body": "<html><body>Item 5</body></html>"},
        )
        self.assertEqual(len(v_time), 1)
        self.assertEqual(len(s_time), 0)
        self.assertEqual(v_time[0]["verification_status"], "candidate_time_based")

    # ------------------------------------------------------------------
    # 6. Offline Mode Guarantee (Zero Network Calls)
    # ------------------------------------------------------------------
    def test_offline_mode_makes_zero_network_calls_and_preserves_ambiguous_candidate(self):
        ambiguous_candidate = {
            "id": "WAP-LDAP-AMBIGUOUS",
            "title": "LDAP Injection",
            "severity": "CRITICAL",
            "coverage_family": "ldap_injection",
            "url": "https://f09.example.com/api/items",
            "source_evidence": {"parameter": "id", "http_request": "GET /api/items?id=%2A%29%29 HTTP/1.1"},
            "response_evidence": {"status_code": 200, "content_type": "text/html", "body_excerpt": "<html><body>Items</body></html>"},
        }
        findings = [
            _skyway_flights_ldap_fp(include_response_evidence=True),
            _skyway_git_config_ldap_fp(include_response_evidence=True),
            ambiguous_candidate,
        ]
        with patch.object(inj_mod.requests.Session, "get", side_effect=AssertionError("Network call forbidden offline!")):
            verified, suppressed = filter_unverified_injection_false_positives(findings, allow_network_probes=False)

        self.assertEqual(len(suppressed), 2)
        self.assertEqual({s["rule_gate"] for s in suppressed}, {"cross_family_error_contradiction", "static_non_executable_resource_guard"})
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["id"], "WAP-LDAP-AMBIGUOUS")
        self.assertEqual(verified[0]["verification_status"], "candidate_offline_finalization")


if __name__ == "__main__":
    unittest.main()
