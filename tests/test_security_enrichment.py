"""
Comprehensive Verification Suite for YemenScan's Reference-Based Security Enrichment Engine.

Tests all mandatory guarantees:
  1. Reference Accuracy (CVSS v2.0/v3.0/v3.1/v4.0 validation with ZERO local math,
     MITRE CWE v4.21 status & MappingNotes.Usage, OWASP Top 10:2025 + 2021 + API 2023,
     FIRST EPSS, atomic CISA KEV mirror with withdrawals).
  2. Missing Data Discipline (NULL / UNAVAILABLE / NOT_APPLICABLE / PENDING — zero fabrication).
  3. Data Conflict Handling (NVD vs CNA vs ADP, published severity contradiction,
     Nuclei vs NVD, multi-CVE FindingCVELink, Rejected/Disputed CVEs, stale EPSS date guard).
  4. Infrastructure & Resilience (outage preservation as STALE, Celery Beat schedules,
     legacy catalog quarantine audit).
  5. Security, Privacy & RBAC (zero target domain/IP leakage to external APIs,
     admin-only reference sync, strict scan ownership isolation blocking cross-user & admin snooping,
     Gemini AI non-fabrication guardrails & immutable report reference snapshots).
  6. End-to-End Pipeline (raw Nuclei JSONL + raw Wapiti 3.3.2 JSON -> unify -> DB -> enrich
     -> FastAPI filtering/sorting -> export JSON -> AI report without altering raw files).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

# Isolated real-PostgreSQL test schema (NEVER touches production `public` tables)
os.environ["AUTO_CVE_ENRICHMENT"] = "false"
os.environ["YEMENSCAN_DISABLE_REDIS"] = "true"

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from database import Base, DATABASE_URL, engine, get_db
from models import (
    AIReports,
    Assets,
    CISAKEVEntry,
    CWEDefinition,
    EnrichmentSyncMetadata,
    FindingCVELink,
    ScanSessions,
    Targets,
    User,
    UserRole,
    VulnerabilityCatalog,
    VulnerabilityFindings,
)
import core.cvss_calculator as cvss_calc_mod
from core.cvss_validator import (
    CVSS_SELECTION_POLICY,
    WAPITI_OFFICIAL_LEVEL_MAP,
    normalize_nuclei_severity,
    normalize_scanner_severity,
    normalize_wapiti_level,
    official_cvss_severity,
    resolve_effective_severity,
    select_preferred_cvss_assessment,
    validate_cvss_vector,
    validate_published_cvss_assessment,
)
from core.cwe_owasp_kb import (
    CWE_CATALOG,
    CWE_CONTENT_VERSION,
    detect_api_context,
    evaluate_cwe_mapping_policy,
    get_cwe_mapping_assessment,
    match_wapiti_official_cwe,
    resolve_owasp_for_cwes,
)
from core.threat_intel_client import (
    fetch_cisa_kev_feed,
    parse_mitre_cve_record,
    parse_nvd_cve_item,
)
from core.vuln_normalizer import compute_operational_finding_stats, normalize_vulnerability
from core.enrichment_service import (
    enrich_cve_batch,
    seed_cwe_definitions_to_db,
    sync_cisa_kev_to_db,
    sync_epss_for_catalog,
)
from core.db_service import create_target_and_session, ingest_vulnerabilities, save_discovered_assets
from core.nuclei_shared import parse_nuclei_json_output
from core.stage3_vulnerabilities import (
    deduplicate_wapiti_findings,
    merge_wapiti_raw_outputs,
    parse_wapiti_json_output,
    unify_and_save_vulnerabilities,
)
from core.celery_app import celery_app
from core.security import get_password_hash
from core.session_store import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    create_session,
    revoke_all_user_sessions,
)
import models  # noqa: F401 - ensure AuditLog and all Base tables are registered
from init_db import audit_and_quarantine_legacy_catalog
import init_db as init_db_mod
from main import (
    _serialize_finding_with_catalog,
    app,
)


class TestReferenceBasedSecurityEnrichment(unittest.TestCase):
    TEST_SCHEMA = "test_ref_enrichment_suite"

    @classmethod
    def setUpClass(cls):
        # Create an isolated PostgreSQL schema so real PostgreSQL DDL/JSONB/ON CONFLICT
        # runs with ZERO impact on production `public` tables in yemenscan_db!
        with engine.begin() as conn:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {cls.TEST_SCHEMA} CASCADE"))
            conn.execute(text(f"CREATE SCHEMA {cls.TEST_SCHEMA}"))

        cls.test_engine = create_engine(
            DATABASE_URL,
            pool_pre_ping=True,
            connect_args={"options": f"-csearch_path={cls.TEST_SCHEMA}"},
        )
        cls.TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)
        Base.metadata.create_all(bind=cls.test_engine)

        def _override_get_db():
            db = cls.TestSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_get_db

    @classmethod
    def tearDownClass(cls):
        app.dependency_overrides.pop(get_db, None)
        try:
            cls.test_engine.dispose()
        finally:
            with engine.begin() as conn:
                conn.execute(text(f"DROP SCHEMA IF EXISTS {cls.TEST_SCHEMA} CASCADE"))

    def setUp(self):
        self.db = self.TestSessionLocal()
        for tbl in (
            FindingCVELink,
            VulnerabilityFindings,
            AIReports,
            Assets,
            ScanSessions,
            Targets,
            VulnerabilityCatalog,
            CISAKEVEntry,
            CWEDefinition,
            EnrichmentSyncMetadata,
            User,
        ):
            self.db.query(tbl).delete()
        self.db.commit()
        seed_cwe_definitions_to_db(self.db)
        self.tmp_dir = tempfile.mkdtemp(prefix="yemenscan_ref_enrich_")
        self._session_uids = []
        self._default_owner_row = None

    def _default_owner_id(self) -> int:
        if self._default_owner_row is None:
            owner = User(
                username=f"ref_owner_{uuid.uuid4().hex[:8]}",
                email=f"ref_owner_{uuid.uuid4().hex[:8]}@yemscan.ye",
                hashed_password=get_password_hash("OwnerP@ss2026!"),
                role=UserRole.user.value,
                is_active=True,
            )
            self.db.add(owner)
            self.db.commit()
            self.db.refresh(owner)
            self._default_owner_row = owner
        return int(self._default_owner_row.id)

    def _session_headers(self, user: User):
        self._session_uids.append(int(user.id))
        rec = create_session(
            user_id=int(user.id),
            username=user.username,
            role=user.role,
            auth_version=int(getattr(user, "auth_version", 1) or 1),
        )
        return {
            "Cookie": f"{SESSION_COOKIE_NAME}={rec['session_id']}; {CSRF_COOKIE_NAME}={rec['csrf_token']}",
            CSRF_HEADER_NAME: rec["csrf_token"],
        }

    def tearDown(self):
        for uid in getattr(self, "_session_uids", []):
            try:
                revoke_all_user_sessions(uid, reason="test_teardown")
            except Exception:
                pass
        self.db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        for sid in ("scan_owned_a", "scan_e2e_ref", "scan_multi_cve", "scan_state", "scan_privacy", "scan_reingest"):
            p = os.path.join(_PROJECT_ROOT, "scans", sid)
            if os.path.exists(p):
                shutil.rmtree(p, ignore_errors=True)

    # =========================================================================
    # 1. Reference Accuracy Tests
    # =========================================================================
    def test_01_zero_local_cvss_math_and_official_rating_scales(self):
        # Local mathematical base-score calculation MUST be permanently removed
        self.assertFalse(hasattr(cvss_calc_mod, "compute_cvss_v3_base_score"))
        self.assertFalse(hasattr(cvss_calc_mod, "cvss_roundup"))
        self.assertFalse(hasattr(cvss_calc_mod, "reconcile_cvss_metrics"))

        # Official FIRST CVSS v3.x & v4.0 scale (0.0 -> NONE, distinct from INFORMATIONAL)
        for ver in ("3.0", "3.1", "4.0"):
            self.assertEqual(official_cvss_severity(0.0, ver), "NONE")
            self.assertEqual(official_cvss_severity(0.1, ver), "LOW")
            self.assertEqual(official_cvss_severity(3.9, ver), "LOW")
            self.assertEqual(official_cvss_severity(4.0, ver), "MEDIUM")
            self.assertEqual(official_cvss_severity(6.9, ver), "MEDIUM")
            self.assertEqual(official_cvss_severity(7.0, ver), "HIGH")
            self.assertEqual(official_cvss_severity(8.9, ver), "HIGH")
            self.assertEqual(official_cvss_severity(9.0, ver), "CRITICAL")
            self.assertEqual(official_cvss_severity(10.0, ver), "CRITICAL")
            self.assertIsNone(official_cvss_severity(None, ver))
            self.assertIsNone(official_cvss_severity(10.5, ver))

        # Historical official NIST CVSS v2.0 scale (0.0-3.9 LOW, 4.0-6.9 MEDIUM, 7.0-10.0 HIGH)
        self.assertEqual(official_cvss_severity(0.0, "2.0"), "LOW")
        self.assertEqual(official_cvss_severity(3.9, "2.0"), "LOW")
        self.assertEqual(official_cvss_severity(4.0, "2.0"), "MEDIUM")
        self.assertEqual(official_cvss_severity(6.9, "2.0"), "MEDIUM")
        self.assertEqual(official_cvss_severity(7.0, "2.0"), "HIGH")
        self.assertEqual(official_cvss_severity(10.0, "2.0"), "HIGH")

        # Vector validation for v2.0, v3.0, v3.1, v4.0
        self.assertTrue(validate_cvss_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0")["valid"])
        self.assertTrue(validate_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "3.1")["valid"])
        self.assertTrue(validate_cvss_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.0")["valid"])
        self.assertTrue(validate_cvss_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0")["valid"])
        self.assertFalse(validate_cvss_vector("CVSS:3.1/AV:N/AC:L", "3.1")["valid"])

        # Scanner severity separates INFORMATIONAL & UNKNOWN cleanly from CVSS NONE
        self.assertEqual(normalize_scanner_severity("info"), "INFORMATIONAL")
        self.assertEqual(normalize_scanner_severity("NONE"), "NONE")
        self.assertEqual(normalize_scanner_severity(""), "UNKNOWN")

    def test_02_official_mitre_cwe_v421_and_owasp_2025_2021_api2023_mappings(self):
        ver_parts = tuple(int(p) for p in str(CWE_CONTENT_VERSION).split(".")[:2] if p.isdigit())
        self.assertGreaterEqual(ver_parts, (4, 21))
        # ZERO default_cvss or default_vector in CWE_CATALOG
        for cwe_id, rec in CWE_CATALOG.items():
            self.assertNotIn("default_cvss", rec)
            self.assertNotIn("default_vector", rec)

        # MITRE CWE official Status & MappingNotes.Usage verified
        cwe16 = get_cwe_mapping_assessment("CWE-16")
        self.assertTrue(cwe16["is_deprecated_or_obsolete"])
        self.assertTrue(cwe16["is_prohibited_or_discouraged"])

        cwe89 = get_cwe_mapping_assessment("CWE-89")
        self.assertEqual(cwe89["status"], "Stable")
        self.assertEqual(cwe89["mapping_usage"], "Allowed")

        # Official OWASP 2025 (primary) vs OWASP 2021 (historical)
        ow_918_web = resolve_owasp_for_cwes(["CWE-918"], is_api_context=False)
        self.assertEqual(ow_918_web["owasp_2025_categories"], ["A01:2025-Broken Access Control"])
        self.assertEqual(ow_918_web["owasp_2021_categories"], ["A10:2021-Server-Side Request Forgery (SSRF)"])
        self.assertEqual(ow_918_web["owasp_api_2023_categories"], [])  # Not API context!
        self.assertIsNone(ow_918_web["owasp_api_2023"])

        # API context unlocks official OWASP API Security Top 10:2023
        ow_918_api = resolve_owasp_for_cwes(["CWE-918"], is_api_context=True)
        self.assertEqual(ow_918_api["owasp_api_2023_categories"], ["API7:2023-Server Side Request Forgery"])

        # Multi-category OWASP API support (CWE-285 maps to BOTH API1:2023 and API5:2023)
        ow_285_api = resolve_owasp_for_cwes(["CWE-285"], is_api_context=True)
        self.assertIn("API1:2023-Broken Object Level Authorization", ow_285_api["owasp_api_2023_categories"])
        self.assertIn("API5:2023-Broken Function Level Authorization", ow_285_api["owasp_api_2023_categories"])

        # CWE-209 maps to A10:2025-Mishandling of Exceptional Conditions (not forced A05:2021!)
        ow_209 = resolve_owasp_for_cwes(["CWE-209"], is_api_context=False)
        self.assertEqual(ow_209["owasp_2025_categories"], ["A10:2025-Mishandling of Exceptional Conditions"])
        self.assertEqual(ow_209["owasp_2021_categories"], ["A04:2021-Insecure Design"])

        # CWE-530 has NO official OWASP mapping in official OWASP 2025/2021 -> ZERO ChildOf guessing!
        ow_530 = resolve_owasp_for_cwes(["CWE-530"], is_api_context=False)
        self.assertEqual(ow_530["owasp_2025_categories"], [])
        self.assertEqual(ow_530["owasp_2021_categories"], [])
        self.assertIsNone(ow_530["owasp_primary"])
        self.assertEqual(ow_530["owasp_status"], "UNMAPPED")

        # Reconciled Official Final OWASP 2025 & 2021 checks (vs RC1 / MITRE View diffs)
        ow_1357 = resolve_owasp_for_cwes(["CWE-1357"], is_api_context=False)
        self.assertEqual(ow_1357["owasp_2025_categories"], ["A03:2025-Software Supply Chain Failures"])
        ow_477 = resolve_owasp_for_cwes(["CWE-477"], is_api_context=False)
        self.assertEqual(ow_477["owasp_2025_categories"], [])  # RC1-only, absent from final OWASP 2025
        ow_259 = resolve_owasp_for_cwes(["CWE-259"], is_api_context=False)
        self.assertIn("A02:2021-Cryptographic Failures", ow_259["owasp_2021_categories"])
        ow_100 = resolve_owasp_for_cwes(["CWE-100"], is_api_context=False)
        self.assertIn("A03:2021-Injection", ow_100["owasp_2021_categories"])

        # URL path or generic tags ALONE must NEVER force OWASP API Security Top 10:2023
        self.assertFalse(detect_api_context(url="https://example.org/api/v1/users", tags=["api", "rest"]))
        self.assertTrue(detect_api_context(url="https://example.org/orders", is_api_asset=True))
        self.assertTrue(detect_api_context(url="https://example.org/graphql", source="kiterunner"))

        # Wapiti 3.3.2 strict official definition CWE verification (no unreferenced cookie/header CWEs)
        self.assertIsNone(match_wapiti_official_cwe("Clickjacking Protection", "http_headers"))
        self.assertIsNone(match_wapiti_official_cwe("HttpOnly Flag cookie", "http_only"))
        self.assertIsNone(match_wapiti_official_cwe("Secure Flag cookie", "secure_cookie"))
        self.assertIsNone(match_wapiti_official_cwe("Weak credentials", "credentials"))
        st_match = match_wapiti_official_cwe("Stack Trace Disclosure", "stacktrace_disclosure")
        self.assertEqual(st_match["cwe_ids"], ["CWE-209", "CWE-550"])
        pt_match = match_wapiti_official_cwe("Path Traversal", "file")
        self.assertEqual(pt_match["cwe_ids"], ["CWE-22"])
        self.assertTrue(len(pt_match["cwe_review_notes"]) >= 1)
        ht_match = match_wapiti_official_cwe("Htaccess Bypass", "htaccess")
        self.assertEqual(ht_match["cwe_ids"], ["CWE-538"])

    def test_03_cisa_kev_atomic_mirror_integrity_and_withdrawn_entries(self):
        # 1. Truncated CISA KEV download MUST fail closed
        class _BadResp:
            status_code = 200
            def raise_for_status(self): pass
            def json(self):
                return {"catalogVersion": "2026.12.01", "count": 500, "vulnerabilities": [{"cveID": "CVE-2024-3400"}]}

        with patch("core.threat_intel_client.requests.get", return_value=_BadResp()):
            with self.assertRaises(ValueError):
                fetch_cisa_kev_feed()

        # 2. Initial valid KEV sync adds CVE-2024-3400 & CVE-2024-9001
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-3400", title="PAN-OS"))
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-9001", title="Temporary KEV"))
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-0002", title="Non-KEV CVE"))
        self.db.commit()

        payload_v1 = {
            "catalog_version": "2026.12.01",
            "date_released": "2026-12-01",
            "declared_count": 2,
            "count": 2,
            "entries": [
                {"cve_id": "CVE-2024-3400", "vendor_project": "Palo Alto", "product": "PAN-OS", "date_added": "2024-04-12", "due_date": "2024-04-19", "known_ransomware_campaign_use": "Known", "cwe_ids": ["CWE-77"]},
                {"cve_id": "CVE-2024-9001", "vendor_project": "Vendor", "product": "App", "date_added": "2024-05-01", "due_date": "2024-05-22", "known_ransomware_campaign_use": "Unknown", "cwe_ids": []},
            ],
        }
        res1 = sync_cisa_kev_to_db(self.db, kev_payload=payload_v1)
        self.assertEqual(res1["synced_entries"], 2)
        self.assertEqual(res1["withdrawn_entries"], 0)
        self.assertTrue(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one().is_cisa_kev)
        self.assertTrue(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-9001").one().is_cisa_kev)
        self.assertFalse(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-0002").one().is_cisa_kev)

        # 3. Second sync withdraws CVE-2024-9001 -> atomically marked inactive & catalog updated to False!
        payload_v2 = {
            "catalog_version": "2026.12.02",
            "date_released": "2026-12-02",
            "declared_count": 1,
            "count": 1,
            "entries": [payload_v1["entries"][0]],
        }
        res2 = sync_cisa_kev_to_db(self.db, kev_payload=payload_v2)
        self.assertEqual(res2["withdrawn_entries"], 1)
        kev_withdrawn = self.db.query(CISAKEVEntry).filter_by(cve_id="CVE-2024-9001").one()
        self.assertFalse(kev_withdrawn.is_active)
        self.assertIsNotNone(kev_withdrawn.removed_at)
        cat_withdrawn = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-9001").one()
        self.assertFalse(cat_withdrawn.is_cisa_kev)
        self.assertIsNone(cat_withdrawn.cisa_kev_date_added)

    # =========================================================================
    # 2. Missing Data Discipline Tests (ZERO Fabrication)
    # =========================================================================
    def test_04_missing_data_never_fabricates_cvss_epss_kev_cwe_or_priority(self):
        # Non-CVE informational/header finding (robots.txt + prose mentioning CVE-2021-44228)
        raw_finding = {
            "id": "robots-txt-endpoint",
            "title": "robots.txt endpoint prober",
            "severity": "INFO",
            "source": "nuclei",
            "url": "https://example.org/robots.txt",
            "description": "Exposes robots.txt (informational only, unlike CVE-2021-44228).",
        }
        norm = normalize_vulnerability(raw_finding, db=self.db)
        self.assertIsNone(norm["cve_id"])
        self.assertEqual(norm["cve_ids"], [])
        self.assertIsNone(norm["cwe_id"])
        self.assertEqual(norm["cwe_status"], "UNAVAILABLE")
        self.assertIsNone(norm["cvss_score"])
        self.assertEqual(norm["cvss_status"], "UNAVAILABLE")
        self.assertEqual(norm["scanner_severity"], "INFORMATIONAL")
        self.assertEqual(norm["effective_severity"], "INFORMATIONAL")
        self.assertIsNone(norm["owasp_category"])
        self.assertIsNone(norm["owasp_api_category"])
        self.assertEqual(norm["owasp_status"], "NOT_APPLICABLE")
        self.assertIsNone(norm["is_cisa_kev"])
        self.assertEqual(norm["kev_status"], "NOT_APPLICABLE")
        self.assertIsNone(norm["epss_score"])
        self.assertEqual(norm["epss_status"], "NOT_APPLICABLE")
        self.assertNotIn("risk_priority", norm)

        # CVE before KEV mirror sync -> is_cisa_kev MUST be None (PENDING), NEVER False!
        raw_cve = {
            "id": "CVE-2025-11111",
            "title": "CVE-2025-11111 Unanalyzed Flaw",
            "severity": "HIGH",
            "source": "nuclei",
            "url": "https://example.org/",
            "classification": {
                "cve-id": ["CVE-2025-11111"],
                "cwe-id": ["NVD-CWE-noinfo"],
                "cvss-score": 9.8,
                "epss-score": 0.42,
            },
        }
        norm_cve = normalize_vulnerability(raw_cve, db=self.db)
        # Scanner hints preserved separately; official CVSS/EPSS remain NULL until verified!
        self.assertIsNone(norm_cve["cvss_score"])
        self.assertEqual(norm_cve["cvss_status"], "PENDING")
        self.assertEqual(norm_cve["scanner_cvss_score"], 9.8)
        self.assertIsNone(norm_cve["epss_score"])
        self.assertEqual(norm_cve["epss_status"], "PENDING")
        self.assertEqual(norm_cve["scanner_epss_score"], 0.42)
        self.assertIsNone(norm_cve["is_cisa_kev"])
        self.assertEqual(norm_cve["kev_status"], "PENDING")
        # NVD-CWE-noinfo excluded from cwe_ids and tracked transparently
        self.assertIsNone(norm_cve["cwe_id"])
        self.assertEqual(norm_cve["cwe_ids"], [])
        self.assertIn("NVD-CWE-noinfo", norm_cve["nvd_cwe_placeholders"])
        # Scanner severity preserved when official CVSS is pending
        self.assertEqual(norm_cve["scanner_severity"], "HIGH")
        self.assertEqual(norm_cve["effective_severity"], "HIGH")

    # =========================================================================
    # 3. Data Conflict, Multi-Source CVSS, Multi-CVE, Rejected/Disputed, EPSS Guard
    # =========================================================================
    def test_05_cvss_conflict_detection_and_multi_source_retention(self):
        # Contradictory upstream record: score 9.8 labeled "LOW" -> preserved verbatim, flagged CONFLICT!
        bad_assessment = validate_published_cvss_assessment({
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cvss_severity": "LOW",
            "cvss_source": "broken-cna@example.org",
            "cvss_source_type": "Secondary",
        })
        self.assertEqual(bad_assessment["validation_status"], "CONFLICT")
        self.assertEqual(bad_assessment["cvss_score"], 9.8)
        self.assertEqual(bad_assessment["cvss_severity"], "LOW")  # Never mutated!
        self.assertEqual(bad_assessment["expected_official_severity"], "CRITICAL")

        # Multi-source valid assessments: NVD Primary v3.1 (7.5 HIGH) vs CNA v3.1 (9.8 CRITICAL) vs CNA v4.0 (9.3 CRITICAL)
        multi = select_preferred_cvss_assessment([
            {
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cvss_version": "3.1",
                "cvss_severity": "CRITICAL",
                "cvss_source": "vendor-cna",
                "cvss_source_type": "CNA",
            },
            {
                "cvss_score": 9.3,
                "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "cvss_version": "4.0",
                "cvss_severity": "CRITICAL",
                "cvss_source": "vendor-cna",
                "cvss_source_type": "CNA",
            },
            {
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cvss_version": "3.1",
                "cvss_severity": "HIGH",
                "cvss_source": "nvd@nist.gov",
                "cvss_source_type": "Primary",
            },
        ])
        # Non-base metrics (Temporal/Threat/Environmental) must NEVER be accepted as Base Score
        temporal_bad = validate_published_cvss_assessment({
            "cvss_score": 8.4,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cvss_severity": "HIGH",
            "score_metric_type": "temporal",
            "cvss_source": "vendor-cna",
            "cvss_source_type": "CNA",
        })
        self.assertEqual(temporal_bad["validation_status"], "INVALID")

        # Display policy selects NIST NVD Primary without averaging or arbitrarily picking max 9.8
        self.assertEqual(multi["selected"]["cvss_source"], "nvd@nist.gov")
        self.assertEqual(multi["selected"]["cvss_score"], 7.5)
        self.assertEqual(len(multi["assessments"]), 3)  # ALL 3 retained verbatim
        # NVD vs CNA divergence is legitimate independent variance — NOT an internal conflict!
        self.assertFalse(multi["has_internal_conflict"])
        self.assertFalse(multi["has_conflict"])
        self.assertTrue(multi["has_source_divergence"])
        self.assertEqual(multi["cvss_status"], "VERIFIED")
        self.assertIn("Project Display Policy", multi["selection_policy"])

        # Genuine internal contradiction IS flagged as has_internal_conflict=True
        internal_bad = select_preferred_cvss_assessment([bad_assessment])
        self.assertTrue(internal_bad["has_internal_conflict"])
        self.assertEqual(internal_bad["cvss_status"], "CONFLICT")

    def test_06_multi_cve_finding_independent_catalog_records_and_epss_date_guard(self):
        create_target_and_session(self.db, "multi.example.org", "scan_multi_cve", owner_id=self._default_owner_id())
        # Register verified API asset (Assets.is_api=True) so API context is structurally confirmed
        from core.db_service import save_discovered_assets
        save_discovered_assets(self.db, "scan_multi_cve", [], [{"url": "https://multi.example.org/api/v1/login", "status_code": 200}])

        # First verify heuristic URL alone (non-registered endpoint) does NOT force is_api_context
        heuristic_only = normalize_vulnerability({
            "id": "heuristic-only-check",
            "title": "Unverified URL Path Check",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://other.example.org/api/v1/login",
            "tags": ["api", "rest"],
            "cwe_id": "CWE-918",
        }, db=self.db)
        self.assertFalse(heuristic_only["is_api_context"])
        self.assertTrue(heuristic_only["api_heuristic_hint_only"])
        self.assertIsNone(heuristic_only["owasp_api_category"])

        ingest_vulnerabilities(self.db, "scan_multi_cve", [{
            "id": "multi-cve-template",
            "title": "Multi-CVE Component Exposure",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://multi.example.org/api/v1/login",
            "cve_ids": ["CVE-2024-3400", "CVE-2021-44228"],
            "scanner_cvss_score": 5.3,
        }])

        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_multi_cve").one()
        self.assertTrue(finding.is_api_context)
        links = self.db.query(FindingCVELink).filter_by(finding_id=finding.id).order_by(FindingCVELink.is_primary.desc()).all()
        self.assertEqual([l.cve_id for l in links], ["CVE-2024-3400", "CVE-2021-44228"])
        # Two completely independent VulnerabilityCatalog records exist
        self.assertIsNotNone(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").first())
        self.assertIsNotNone(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2021-44228").first())

        # Monotonic EPSS date guard: newer date cannot be overwritten by older date
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2024-3400"], epss_payload={
            "CVE-2024-3400": {"epss_score": 0.94321, "epss_percentile": 0.9999, "epss_date": "2026-12-03", "source_version": "1.0"}
        })
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2024-3400"], epss_payload={
            "CVE-2024-3400": {"epss_score": 0.11111, "epss_percentile": 0.5000, "epss_date": "2026-11-01", "source_version": "1.0"}
        })
        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one()
        self.assertEqual(cat.epss_score, 0.94321)
        self.assertEqual(cat.epss_date, "2026-12-03")

        # Missing CVE in FIRST EPSS -> UNAVAILABLE (never 0.0!)
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2021-44228"], epss_payload={})
        cat2 = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2021-44228").one()
        self.assertIsNone(cat2.epss_score)
        self.assertEqual(cat2.epss_status, "UNAVAILABLE")

    def test_07_rejected_disputed_and_outage_preservation(self):
        create_target_and_session(self.db, "state.example.org", "scan_state", owner_id=self._default_owner_id())
        ingest_vulnerabilities(self.db, "scan_state", [{
            "id": "CVE-2024-7777",
            "title": "CVE-2024-7777 Test Flaw",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://state.example.org/",
            "cve_id": "CVE-2024-7777",
        }])

        nvd_valid = parse_nvd_cve_item({
            "id": "CVE-2024-7777",
            "vulnStatus": "Analyzed",
            "published": "2024-06-01T00:00:00.000",
            "lastModified": "2024-06-02T00:00:00.000",
            "cveTags": [{"tags": ["disputed"]}],
            "descriptions": [{"lang": "en", "value": "Disputed sample vulnerability."}],
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }],
            },
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-89"}]}],
        })
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_valid), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-7777").one()
        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_state").one()
        self.assertTrue(cat.is_disputed)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.enrichment_status, "VERIFIED")
        self.assertEqual(finding.scanner_severity, "MEDIUM")     # Original preserved!
        self.assertEqual(finding.effective_severity, "CRITICAL") # Official CVSS applied!

        # Simulate external outage -> MUST preserve verified 9.8 and mark STALE (never wipe to NULL!)
        with patch("core.enrichment_service.fetch_nvd_cve", side_effect=RuntimeError("NVD 503")), \
             patch("core.enrichment_service.fetch_mitre_cve", side_effect=RuntimeError("MITRE 503")), \
             patch("core.enrichment_service.fetch_epss_batch", side_effect=RuntimeError("EPSS 503")):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        self.db.refresh(cat)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.enrichment_status, "STALE")

        # Simulate official REJECTED CVE -> clears withdrawn CVSS & reverts finding to scanner_severity!
        nvd_rejected = parse_nvd_cve_item({"id": "CVE-2024-7777", "vulnStatus": "Rejected", "descriptions": []})
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_rejected), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        self.db.refresh(cat)
        self.db.refresh(finding)
        self.assertEqual(cat.enrichment_status, "REJECTED")
        self.assertIsNone(cat.cvss_score)
        self.assertEqual(cat.cvss_status, "NOT_APPLICABLE")
        self.assertEqual(finding.scanner_severity, "MEDIUM")
        self.assertEqual(finding.effective_severity, "MEDIUM")

    # =========================================================================
    # 4. Infrastructure, Celery Beat & Legacy Quarantine Audit
    # =========================================================================
    def test_08_celery_independent_schedules_and_legacy_quarantine(self):
        sched = celery_app.conf.beat_schedule
        self.assertIn("sync-cisa-kev-daily", sched)
        self.assertIn("sync-first-epss-daily", sched)
        self.assertIn("refresh-nvd-cve-periodic", sched)
        self.assertIn("check-mitre-cwe-release", sched)
        self.assertEqual(sched["sync-first-epss-daily"]["task"], "yemenscan.tasks.sync_first_epss")

        # Legacy polluted non-CVE row quarantined non-destructively with audit snapshot
        polluted = VulnerabilityCatalog(
            cve_id=None,
            title="Cloudflare WAF / Reverse Proxy Shield Active",
            cwe_id="CWE-16",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            owasp_category="A05:2021-Security Misconfiguration",
            owasp_api_category="API8:2023-Security Misconfiguration",
            is_cisa_kev=False,
            risk_priority="P2 - HIGH (Elevated Threat)",
            enrichment_status="local_only",
        )
        self.db.add(polluted)
        self.db.commit()

        stats = audit_and_quarantine_legacy_catalog(self.db)
        self.assertGreaterEqual(stats["non_cve_rows_quarantined"], 1)
        self.db.refresh(polluted)
        self.assertIsNone(polluted.cvss_score)
        self.assertEqual(polluted.cvss_status, "UNAVAILABLE")
        self.assertIsNone(polluted.cwe_id)
        self.assertIsNone(polluted.risk_priority)
        self.assertIsNone(polluted.is_cisa_kev)
        self.assertIsNotNone(polluted.legacy_audit_snapshot)
        self.assertEqual(polluted.legacy_audit_snapshot["previous_cvss_score"], 7.5)
        self.assertEqual(polluted.legacy_audit_snapshot["previous_cwe_id"], "CWE-16")

    # =========================================================================
    # 5. Security, Privacy (Zero Target Leakage), RBAC & Gemini AI Guardrails
    # =========================================================================
    def test_09_zero_target_leakage_to_external_apis(self):
        secret_domain = "confidential-internal-bank.ye"
        secret_url = f"https://{secret_domain}/secret-admin-portal?token=TOPSECRET123"
        create_target_and_session(self.db, secret_domain, "scan_privacy", owner_id=self._default_owner_id())
        ingest_vulnerabilities(self.db, "scan_privacy", [{
            "id": "CVE-2024-3400",
            "title": "PAN-OS Command Injection on internal gateway",
            "severity": "HIGH",
            "source": "nuclei",
            "url": secret_url,
            "cve_id": "CVE-2024-3400",
        }])

        outbound_calls = []

        def spy_get(url, params=None, headers=None, timeout=None):
            outbound_calls.append({"url": url, "params": params, "headers": headers})
            class _Resp404:
                status_code = 404
                def raise_for_status(self): pass
                def json(self): return {}
            return _Resp404()

        with patch("core.threat_intel_client.requests.get", side_effect=spy_get):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        self.assertGreater(len(outbound_calls), 0)
        serialized_calls = json.dumps(outbound_calls)
        self.assertNotIn(secret_domain, serialized_calls)
        self.assertNotIn("TOPSECRET123", serialized_calls)
        self.assertNotIn("secret-admin-portal", serialized_calls)

    def test_10_rbac_strict_scan_ownership_and_ai_guardrails(self):
        # Create Admin, Analyst A (owner), Analyst B (other user)
        admin_u = User(username="admin_ref", email="admin_ref@yemscan.ye", hashed_password=get_password_hash("AdminP@ss2026!"), role=UserRole.admin.value, is_active=True)
        analyst_a = User(username="analyst_a", email="a@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.user.value, is_active=True)
        analyst_b = User(username="analyst_b", email="b@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.user.value, is_active=True)
        self.db.add_all([admin_u, analyst_a, analyst_b])
        self.db.commit()

        h_admin = self._session_headers(admin_u)
        h_a = self._session_headers(analyst_a)
        h_b = self._session_headers(analyst_b)

        create_target_and_session(self.db, "private-a.example.org", "scan_owned_a", owner_id=analyst_a.id)
        ingest_vulnerabilities(self.db, "scan_owned_a", [{
            "id": "CVE-2024-3400",
            "title": "Private Finding A",
            "severity": "HIGH",
            "source": "nuclei",
            "url": "https://private-a.example.org/",
            "cve_id": "CVE-2024-3400",
        }])

        client = TestClient(app)

        # Global reference sync endpoints require ADMIN role
        self.assertEqual(client.post("/api/enrichment/sync-kev").status_code, 401)
        self.assertEqual(client.post("/api/enrichment/sync-kev", headers=h_a).status_code, 403)
        self.assertEqual(client.post("/api/enrichment/sync-epss", headers=h_a).status_code, 403)

        # Strict per-user ownership isolation on owned scan (IAM.4.8: 404 anti-enumeration for non-owners & Admin)
        client.cookies.clear()
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities").status_code, 401)
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities", headers=h_b).status_code, 404)
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities", headers=h_admin).status_code, 404)
        self.assertEqual(client.post("/api/scans/scan_owned_a/enrich", headers=h_admin).status_code, 404)

        # Owner Analyst A succeeds
        ok_resp = client.get("/api/scans/scan_owned_a/vulnerabilities", headers=h_a)
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.json()["total_vulnerabilities_found"], 1)

        # Legacy AI endpoints are permanently REMOVED (404), with zero outbound calls and no stored legacy report
        with patch("requests.post") as spy_post:
            for legacy_path in (
                "/api/scans/scan_owned_a/ai-report?report_type=technical&refresh=true",
                "/api/scans/scan_owned_a/ai-report?report_type=technical&mode=deterministic_offline",
            ):
                gone = client.get(legacy_path, headers=h_a)
                self.assertEqual(gone.status_code, 404)
            spy_post.assert_not_called()
        self.assertIsNone(self.db.query(AIReports).filter_by(scan_id="scan_owned_a").first())
        cat_unchanged = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one()
        self.assertIsNone(cat_unchanged.cvss_score)  # Never fabricated or mutated

    # =========================================================================
    # 6. End-to-End Real Raw Scanner Formats (Nuclei JSONL + Wapiti 3.3.2 JSON)
    # =========================================================================
    def test_11_e2e_nuclei_and_wapiti_raw_to_api_filtering_and_export(self):
        # 1. Raw Wapiti 3.3.2 JSON (preserving module & wstg, untouched on disk)
        wapiti_raw_path = os.path.join(self.tmp_dir, "wapiti_raw.json")
        wapiti_raw = {
            "vulnerabilities": {
                "Clickjacking Protection": [{
                    "method": "GET", "path": "/", "info": "X-Frame-Options is not set",
                    "level": 1, "parameter": "", "http_request": "GET / HTTP/1.1",
                    "curl_command": "curl http://e2e.example.org/",
                    "wstg": ["OSHP-X-Frame-Options"], "module": "http_headers",
                }],
                "MIME Type Confusion": [{
                    "method": "GET", "path": "/", "info": "X-Content-Type-Options is not set",
                    "level": 1, "parameter": "", "http_request": "GET / HTTP/1.1",
                    "curl_command": "curl http://e2e.example.org/",
                    "wstg": ["OSHP-X-Content-Type-Options"], "module": "http_headers",
                }],
            },
            "anomalies": {},
        }
        raw_wapiti_bytes = json.dumps(wapiti_raw).encode("utf-8")
        with open(wapiti_raw_path, "wb") as fh:
            fh.write(raw_wapiti_bytes)

        # 2. Raw Nuclei JSONL with CVE-2024-3400
        nuclei_raw_path = os.path.join(self.tmp_dir, "nuclei_raw.jsonl")
        nuclei_line = json.dumps({
            "template-id": "CVE-2024-3400",
            "matched-at": "https://e2e.example.org/global-protect/login.esp",
            "info": {
                "name": "Palo Alto Networks PAN-OS GlobalProtect Command Injection",
                "severity": "high",
                "tags": ["cve", "cve2024", "panos", "kev"],
                "classification": {
                    "cve-id": ["CVE-2024-3400"],
                    "cwe-id": ["CWE-77"],
                    "cvss-score": 9.8,
                    "epss-score": 0.50,
                },
            },
        }) + "\n"
        with open(nuclei_raw_path, "w", encoding="utf-8") as fh:
            fh.write(nuclei_line)

        wap_findings, _ = parse_wapiti_json_output(wapiti_raw_path, "http://e2e.example.org")
        nuc_findings, _ = parse_nuclei_json_output(nuclei_raw_path)

        # Confirm Wapiti module & wstg preserved
        self.assertEqual(wap_findings[0]["wapiti_module"], "http_headers")
        self.assertEqual(wap_findings[0]["wapiti_wstg"], ["OSHP-X-Frame-Options"])
        # Confirm Nuclei template CVSS/EPSS separated as scanner_* hints
        self.assertEqual(nuc_findings[0]["scanner_cvss_score"], 9.8)
        self.assertNotIn("cvss_score", nuc_findings[0])

        with patch("core.stage3_vulnerabilities.update_status"), \
             patch("core.stage3_vulnerabilities.filter_redirect_header_false_positives", side_effect=lambda x: (x, [], 0)):
            unified = unify_and_save_vulnerabilities(self.tmp_dir, "scan_e2e_ref", nuc_findings, wap_findings)

        e2e_owner = User(username="e2e_owner", email="e2e_owner@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.user.value, is_active=True)
        self.db.add(e2e_owner)
        self.db.commit()
        e2e_headers = self._session_headers(e2e_owner)
        create_target_and_session(self.db, "e2e.example.org", "scan_e2e_ref", owner_id=e2e_owner.id)
        ingest_vulnerabilities(self.db, "scan_e2e_ref", unified)

        # Sync official KEV + enrich CVE-2024-3400 with official NVD v3.1 (10.0) + EPSS (0.942)
        sync_cisa_kev_to_db(self.db, kev_payload={
            "catalog_version": "2026.12.03", "date_released": "2026-12-03", "declared_count": 1, "count": 1,
            "entries": [{
                "cve_id": "CVE-2024-3400", "vendor_project": "Palo Alto Networks", "product": "PAN-OS",
                "date_added": "2024-04-12", "due_date": "2024-04-19",
                "known_ransomware_campaign_use": "Known", "cwe_ids": ["CWE-77"],
            }],
        })
        nvd_3400 = parse_nvd_cve_item({
            "id": "CVE-2024-3400", "vulnStatus": "Analyzed",
            "published": "2024-04-12T17:15:00.000", "lastModified": "2025-10-28T13:00:00.000",
            "descriptions": [{"lang": "en", "value": "Command injection in PAN-OS GlobalProtect."}],
            "metrics": {"cvssMetricV31": [{
                "source": "psirt@paloaltonetworks.com", "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0, "baseSeverity": "CRITICAL"},
            }]},
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-77"}]}],
        })
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_3400), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={
                 "CVE-2024-3400": {"epss_score": 0.9421, "epss_percentile": 0.9998, "epss_date": "2026-12-03", "source_version": "1.0"}
             }):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        client = TestClient(app)
        # Filter by is_cisa_kev=true & sort_by=cvss_score
        res_kev = client.get("/api/scans/scan_e2e_ref/vulnerabilities?is_cisa_kev=true&sort_by=cvss_score", headers=e2e_headers)
        self.assertEqual(res_kev.status_code, 200)
        kev_items = res_kev.json()["vulnerabilities"]
        self.assertEqual(len(kev_items), 1)
        item = kev_items[0]
        self.assertEqual(item["cve_id"], "CVE-2024-3400")
        self.assertEqual(item["cvss_score"], 10.0)
        self.assertEqual(item["cvss_source"], "psirt@paloaltonetworks.com")
        self.assertEqual(item["scanner_severity"], "HIGH")
        self.assertEqual(item["cvss_severity"], "CRITICAL")
        self.assertEqual(item["effective_severity"], "CRITICAL")
        self.assertEqual(item["epss_score"], 0.9421)
        self.assertTrue(item["is_cisa_kev"])
        self.assertEqual(item["owasp_category"], "A05:2025-Injection")
        self.assertIn("A03:2021-Injection", item["owasp_2021_categories"])
        self.assertIsNone(item["owasp_api_category"])  # Not an API endpoint!
        self.assertNotIn("risk_priority", item)

        # Verify all 3 findings via export/json match DB (Wapiti LOW preserved, CVSS=None;
        # Clickjacking Protection has NO CWE in Wapiti 3.3.2 definitions so cwe_id stays None!)
        exp = client.get("/api/scans/scan_e2e_ref/export/json", headers=e2e_headers)
        self.assertEqual(exp.status_code, 200)
        exp_findings = {f["title"]: f for f in exp.json()["vulnerabilities"]["findings"]}
        self.assertIsNone(exp_findings["Clickjacking Protection"]["cvss_score"])
        self.assertEqual(exp_findings["Clickjacking Protection"]["effective_severity"], "LOW")
        self.assertIsNone(exp_findings["Clickjacking Protection"]["cwe_id"])
        self.assertIsNone(exp_findings["MIME Type Confusion"]["cwe_id"])
        self.assertIsNone(exp_findings["MIME Type Confusion"]["cvss_score"])

        # Raw scanner file on disk remains byte-for-byte unmodified!
        with open(wapiti_raw_path, "rb") as fh:
            self.assertEqual(fh.read(), raw_wapiti_bytes)

    def test_12_postgresql_concurrency_and_non_clobber_upsert(self):
        """
        Verifies on real PostgreSQL that:
          1. Concurrent threads inserting the same CVE via ON CONFLICT DO NOTHING
             succeed with zero IntegrityError race conditions and yield 1 catalog row.
          2. Subsequent scanner re-ingestion NEVER overwrites verified official
             CVSS/EPSS/KEV fields in `vulnerability_catalog`.
        """
        from concurrent.futures import ThreadPoolExecutor
        from core.db_service import get_or_create_catalog_entry

        self.assertEqual(self.test_engine.dialect.name, "postgresql")

        def worker(idx: int) -> int:
            s = self.TestSessionLocal()
            try:
                cat = get_or_create_catalog_entry(
                    s,
                    {
                        "id": "CVE-2024-55555",
                        "title": f"Concurrent CVE Worker {idx}",
                        "severity": "HIGH",
                        "source": "nuclei",
                        "url": f"https://concurrent-{idx}.example.org/",
                        "cve_id": "CVE-2024-55555",
                    },
                )
                s.commit()
                return cat.id
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(worker, range(6)))

        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(
            self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-55555").count(),
            1,
        )

        # Mark catalog verified with official NVD score 9.8, then re-ingest with different scanner severity/hints
        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-55555").one()
        cat.cvss_score = 9.8
        cat.cvss_version = "3.1"
        cat.cvss_severity = "CRITICAL"
        cat.cvss_source = "nvd@nist.gov"
        cat.cvss_status = "VERIFIED"
        cat.enrichment_status = "VERIFIED"
        self.db.commit()

        create_target_and_session(self.db, "reingest.example.org", "scan_reingest", owner_id=self._default_owner_id())
        ingest_vulnerabilities(self.db, "scan_reingest", [{
            "id": "CVE-2024-55555",
            "title": "Scanner Hint 5.0",
            "severity": "LOW",
            "source": "nuclei",
            "url": "https://reingest.example.org/",
            "cve_id": "CVE-2024-55555",
            "scanner_cvss_score": 5.0,
        }])

        self.db.refresh(cat)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.cvss_source, "nvd@nist.gov")
        self.assertEqual(cat.enrichment_status, "VERIFIED")
        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_reingest").one()
        self.assertEqual(finding.scanner_severity, "LOW")
        self.assertEqual(finding.effective_severity, "CRITICAL")

    def test_13_atomic_replace_winerror5_retry_and_concurrency(self):
        """
        Verifies bounded WinError 5 / PermissionError retry in `core.fs_utils`:
          1. Transient WinError 5 failures recover cleanly on subsequent attempt with zero leftover .tmp.
          2. Persistent WinError 5 raises PermissionError AND cleans up temporary staging files.
          3. Concurrent multi-thread `atomic_write_json` writes on the same path never raise WinError 5.
        """
        import os
        import tempfile
        from concurrent.futures import ThreadPoolExecutor
        from core.fs_utils import atomic_replace, atomic_write_json

        with tempfile.TemporaryDirectory() as tmpdir:
            target_file = os.path.join(tmpdir, "state.json")
            real_replace = os.replace
            calls = {"count": 0}

            def flaky_replace(src, dst):
                calls["count"] += 1
                if calls["count"] <= 3:
                    err = PermissionError(5, "Access is denied")
                    err.winerror = 5
                    raise err
                return real_replace(src, dst)

            with patch("core.fs_utils.os.replace", side_effect=flaky_replace), \
                 patch("core.fs_utils.time.sleep", return_value=None):
                atomic_write_json(target_file, {"status": "ok", "attempt": 4})

            self.assertEqual(calls["count"], 4)
            with open(target_file, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), {"status": "ok", "attempt": 4})
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # Persistent WinError 5 raises and removes .tmp file
            always_err = PermissionError(5, "Access is denied")
            always_err.winerror = 5
            with patch("core.fs_utils.os.replace", side_effect=always_err), \
                 patch("core.fs_utils.time.sleep", return_value=None):
                with self.assertRaises(PermissionError):
                    atomic_write_json(target_file, {"status": "fail"})
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # Direct atomic_replace call cleans up explicit src on non-retryable error
            bad_src = os.path.join(tmpdir, "bad.tmp")
            with open(bad_src, "w", encoding="utf-8") as fh:
                fh.write("data")
            with patch("core.fs_utils.os.replace", side_effect=OSError(22, "Invalid arg")):
                with self.assertRaises(OSError):
                    atomic_replace(bad_src, target_file, max_attempts=3)
            self.assertFalse(os.path.exists(bad_src))

            # Concurrent writers stress test
            def write_worker(tid: int):
                for step in range(15):
                    atomic_write_json(target_file, {"tid": tid, "step": step}, indent=None)

            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(write_worker, range(6)))

            with open(target_file, "r", encoding="utf-8") as fh:
                final_obj = json.load(fh)
            self.assertIn("tid", final_obj)
            self.assertIn("step", final_obj)
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_14_authorized_local_lab_guard_and_ai_fidelity_audit(self):
        """
        Verifies:
          1. Local/private targets remain strictly blocked by default.
          2. Opt-in YEMENSCAN_AUTHORIZED_LOCAL_TARGETS permits ONLY the named lab host while
             unconditionally blocking cloud metadata (169.254.169.254) and non-allowlisted IPs.
          3. (Legacy AI fidelity audit was removed with the legacy engine; ISAE VG gates replace it.)
        """
        import os
        from core.target_validator import TargetValidationError, validate_standalone_target, validate_target_domain

        # Default (empty env) blocks all local/private/metadata targets
        with patch.dict(os.environ, {"YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": ""}, clear=False):
            for bad in ("127.0.0.1", "localhost", "192.168.1.1", "lab.yemscan.local", "169.254.169.254"):
                with self.assertRaises(TargetValidationError):
                    validate_target_domain(bad, check_dns=False)
                with self.assertRaises(TargetValidationError):
                    validate_standalone_target("nuclei", f"http://{bad}/")

        # Even if metadata IP is injected in env, it remains blocked; only explicit lab host passes in development
        lab_reg = json.dumps([{
            "registration_id": "lab_yemscan_local",
            "hosts": ["lab.yemscan.local"],
            "authorized_ports": [80, 443],
            "allowed_schemes": ["http", "https"],
            "network_name": "yemenscan_lab_net",
            "description": "Test Lab Host",
        }])
        with patch.dict(
            os.environ,
            {
                "YEMENSCAN_ENV": "development",
                "YEMENSCAN_ALLOW_LOCAL_LAB": "true",
                "YEMENSCAN_LAB_NETWORK": "yemenscan_lab_net",
                "YEMENSCAN_LAB_TARGETS": lab_reg,
                "YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": "lab.yemscan.local,169.254.169.254",
            },
            clear=False,
        ), patch("core.target_validator.resolve_and_validate_dns", return_value=["10.99.0.10"]):
            clean_dom, ips = validate_target_domain("lab.yemscan.local", check_dns=True)
            self.assertEqual(clean_dom, "lab.yemscan.local")
            self.assertTrue(len(ips) >= 1)
            self.assertEqual(validate_standalone_target("wapiti", "http://lab.yemscan.local/"), "http://lab.yemscan.local")
            with self.assertRaises(TargetValidationError):
                validate_standalone_target("nuclei", "http://169.254.169.254/latest/meta-data/")
            with self.assertRaises(TargetValidationError):
                validate_standalone_target("nuclei", "http://127.0.0.1/")

        from core.runner import _sanitize_nuclei_args
        with patch.dict(os.environ, {"YEMENSCAN_ENV": "production", "YEMENSCAN_ALLOW_LOCAL_LAB": "false", "YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": ""}, clear=False):
            self.assertIn("-lna", _sanitize_nuclei_args(["-l", "t.txt", "-lna", "-delay", "2"]))
        with patch.dict(os.environ, {"YEMENSCAN_ENV": "development", "YEMENSCAN_ALLOW_LOCAL_LAB": "true", "YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": "lab.yemscan.local"}, clear=False):
            cleaned = _sanitize_nuclei_args(["-l", "t.txt", "-lna", "-delay", "2"])
            self.assertNotIn("-lna", cleaned)
            self.assertNotIn("-delay", cleaned)

    def test_15_legacy_ai_report_endpoints_removed_and_enrichment_untouched(self):
        """Legacy AI/report endpoints are permanently removed (404); ISAE (/api/v2/isae) is the only system."""
        from fastapi.testclient import TestClient

        owner = User(
            username="ai_guard_owner",
            email="ai_guard_owner@example.org",
            hashed_password=get_password_hash("StrongTestPass!99"),
            role=UserRole.user.value,
            is_active=True,
        )
        self.db.add(owner)
        self.db.commit()
        self.db.refresh(owner)
        headers = self._session_headers(owner)

        scan_id = "scan_ai_guard_fidelity"
        create_target_and_session(self.db, "ai-guard.example.org", scan_id, owner_id=owner.id)
        ingest_vulnerabilities(self.db, scan_id, [{
            "id": "CVE-2024-0204",
            "title": "GoAnywhere MFT Authentication Bypass",
            "severity": "CRITICAL",
            "source": "nuclei",
            "url": "https://ai-guard.example.org/wizard",
            "cve_id": "CVE-2024-0204",
            "cwe_id": "CWE-425",
        }])

        def _override_get_db():
            yield self.db

        prev_override = app.dependency_overrides.get(get_db)
        app.dependency_overrides[get_db] = _override_get_db
        try:
            client = TestClient(app)
            with patch("requests.post") as spy_post:
                for path in (
                    f"/api/scans/{scan_id}/ai-report",
                    f"/api/scan/{scan_id}/ai-report",
                    f"/api/scans/{scan_id}/report",
                    f"/api/scans/{scan_id}/export/markdown",
                    f"/api/scans/{scan_id}/export/html",
                ):
                    self.assertEqual(client.get(path, headers=headers).status_code, 404, path)
                spy_post.assert_not_called()
            self.assertIsNone(self.db.query(AIReports).filter_by(scan_id=scan_id).first())
            cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-0204").one()
            self.assertEqual(cat.cve_id, "CVE-2024-0204")
        finally:
            if prev_override is not None:
                app.dependency_overrides[get_db] = prev_override
            else:
                app.dependency_overrides.pop(get_db, None)

    # =========================================================================
    # 7. Strict Reference-Based Severity Normalization Tests
    # =========================================================================
    def test_15_wapiti_official_levels_and_zero_name_escalation(self):
        """
        Verifies Wapiti 3.3.2 strict level mapping:
          4=CRITICAL, 3=HIGH, 2=MEDIUM, 1=LOW, 0=INFORMATIONAL
          missing/invalid -> UNKNOWN
        And ensures vulnerability names (SQLi, SSRF, XSS, File Inclusion, Path Traversal, Backup)
        NEVER artificially escalate or downgrade severity.
        """
        expected = {
            0: "INFORMATIONAL",
            1: "LOW",
            2: "MEDIUM",
            3: "HIGH",
            4: "CRITICAL",
        }
        self.assertEqual(WAPITI_OFFICIAL_LEVEL_MAP, expected)
        for lvl, sev in expected.items():
            self.assertEqual(normalize_wapiti_level(lvl), (lvl, sev))
            self.assertEqual(normalize_wapiti_level(str(lvl)), (lvl, sev))

        for invalid_val in (None, -1, 5, 99, True, False, 2.5, "high", "CRITICAL", ""):
            self.assertEqual(
                normalize_wapiti_level(invalid_val),
                (None, "UNKNOWN"),
                f"Expected invalid Wapiti level {invalid_val!r} to normalize to (None, 'UNKNOWN')",
            )

        # Zero name-based severity escalation/downgrade across injection & misconfig categories
        payload = {
            "vulnerabilities": {
                "SQL Injection": [
                    {"path": "/sqli0", "parameter": "a", "method": "GET", "info": "i0", "level": 0},
                    {"path": "/sqli1", "parameter": "b", "method": "GET", "info": "i1", "level": 1},
                    {"path": "/sqli2", "parameter": "c", "method": "GET", "info": "i2", "level": 2},
                    {"path": "/sqli3", "parameter": "d", "method": "GET", "info": "i3", "level": 3},
                    {"path": "/sqli4", "parameter": "e", "method": "GET", "info": "i4", "level": 4},
                    {"path": "/sqli_missing", "parameter": "f", "method": "GET", "info": "im"},
                    {"path": "/sqli_bad", "parameter": "g", "method": "GET", "info": "ib", "level": 9},
                ],
                "Server Side Request Forgery": [
                    {"path": "/ssrf1", "parameter": "u", "method": "POST", "info": "s1", "level": 1},
                    {"path": "/ssrf3", "parameter": "u", "method": "POST", "info": "s3", "level": 3},
                ],
                "Reflected Cross Site Scripting": [
                    {"path": "/xss2", "parameter": "q", "method": "GET", "info": "x2", "level": 2},
                ],
                "File Handling": [
                    {"path": "/file1", "parameter": "p", "method": "GET", "info": "f1", "level": 1},
                ],
                "Path Traversal": [
                    {"path": "/pt2", "parameter": "f", "method": "GET", "info": "p2", "level": 2},
                ],
                "Backup file": [
                    {"path": "/backup.zip", "parameter": "", "method": "GET", "info": "bk", "level": 1},
                    {"path": "/backup_info.bak", "parameter": "", "method": "GET", "info": "b0", "level": 0},
                ],
            }
        }
        wap_path = os.path.join(self.tmp_dir, "wapiti_strict.json")
        with open(wap_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)

        findings, _ = parse_wapiti_json_output(wap_path, "https://example.org")
        by_url = {f["url"]: f for f in findings}

        self.assertEqual(by_url["https://example.org/sqli0"]["severity"], "INFORMATIONAL")
        self.assertEqual(by_url["https://example.org/sqli0"]["wapiti_level"], 0)
        self.assertEqual(by_url["https://example.org/sqli1"]["severity"], "LOW")
        self.assertEqual(by_url["https://example.org/sqli2"]["severity"], "MEDIUM")
        self.assertEqual(by_url["https://example.org/sqli3"]["severity"], "HIGH")
        self.assertEqual(by_url["https://example.org/sqli4"]["severity"], "CRITICAL")
        self.assertEqual(by_url["https://example.org/sqli_missing"]["severity"], "UNKNOWN")
        self.assertIsNone(by_url["https://example.org/sqli_missing"]["wapiti_level"])
        self.assertEqual(by_url["https://example.org/sqli_bad"]["severity"], "UNKNOWN")
        self.assertIsNone(by_url["https://example.org/sqli_bad"]["wapiti_level"])

        self.assertEqual(by_url["https://example.org/ssrf1"]["severity"], "LOW")
        self.assertEqual(by_url["https://example.org/ssrf3"]["severity"], "HIGH")
        self.assertEqual(by_url["https://example.org/xss2"]["severity"], "MEDIUM")
        self.assertEqual(by_url["https://example.org/file1"]["severity"], "LOW")
        self.assertEqual(by_url["https://example.org/pt2"]["severity"], "MEDIUM")
        self.assertEqual(by_url["https://example.org/backup.zip"]["severity"], "LOW")
        self.assertEqual(by_url["https://example.org/backup_info.bak"]["severity"], "INFORMATIONAL")

    def test_16_nuclei_severity_syntactic_only_and_unknown_fallback(self):
        """
        Verifies Nuclei severity uses only syntactic case/synonym normalization
        (critical/high/medium/low/info/informational) and maps missing/invalid to UNKNOWN
        across both `core.nuclei_shared` and `core.stage3_vulnerabilities`.
        """
        from core.stage3_vulnerabilities import parse_nuclei_json_output as parse_nuclei_legacy

        for raw_s, exp in (
            ("critical", "CRITICAL"),
            ("HIGH", "HIGH"),
            ("Medium", "MEDIUM"),
            ("low", "LOW"),
            ("info", "INFORMATIONAL"),
            ("InFoRmAtIoNaL", "INFORMATIONAL"),
            (None, "UNKNOWN"),
            ("", "UNKNOWN"),
            ("severe", "UNKNOWN"),
            ("P1", "UNKNOWN"),
        ):
            self.assertEqual(normalize_nuclei_severity(raw_s), exp)

        jsonl_path = os.path.join(self.tmp_dir, "nuclei_strict.jsonl")
        records = [
            {
                "template-id": "sql-injection-hint",
                "matched-at": "https://example.org/a",
                "info": {
                    "name": "Critical SQL Injection Keyword Without Critical Severity",
                    "severity": "low",
                    "classification": {"cwe-id": ["CWE-89"], "cvss-score": 9.8},
                },
            },
            {
                "template-id": "info-synonym",
                "matched-at": "https://example.org/b",
                "info": {"name": "Info Synonym", "severity": "info"},
            },
            {
                "template-id": "informational-full",
                "matched-at": "https://example.org/c",
                "info": {"name": "Informational Full", "severity": "informational"},
            },
            {
                "template-id": "missing-sev",
                "matched-at": "https://example.org/d",
                "info": {"name": "Missing Severity"},
            },
            {
                "template-id": "invalid-sev",
                "matched-at": "https://example.org/e",
                "info": {"name": "Invalid Severity", "severity": "super-critical"},
            },
        ]
        with open(jsonl_path, "w", encoding="utf-8") as fh:
            for r in records:
                fh.write(json.dumps(r) + "\n")

        shared_findings, _ = parse_nuclei_json_output(jsonl_path)
        by_tid = {f["template_id"]: f for f in shared_findings}
        self.assertEqual(by_tid["sql-injection-hint"]["severity"], "LOW")
        self.assertEqual(by_tid["sql-injection-hint"]["scanner_severity"], "LOW")
        self.assertIsNone(by_tid["sql-injection-hint"].get("cvss_score"))
        self.assertEqual(by_tid["sql-injection-hint"]["scanner_cvss_score"], 9.8)
        self.assertEqual(by_tid["info-synonym"]["severity"], "INFORMATIONAL")
        self.assertEqual(by_tid["informational-full"]["severity"], "INFORMATIONAL")
        self.assertEqual(by_tid["missing-sev"]["severity"], "UNKNOWN")
        self.assertEqual(by_tid["invalid-sev"]["severity"], "UNKNOWN")

        legacy_findings, _ = parse_nuclei_legacy(jsonl_path)
        l_by_tid = {f["template_id"]: f for f in legacy_findings}
        self.assertEqual(l_by_tid["sql-injection-hint"]["severity"], "LOW")
        self.assertEqual(l_by_tid["sql-injection-hint"]["scanner_severity"], "LOW")
        self.assertIsNone(l_by_tid["sql-injection-hint"].get("cvss_score"))
        self.assertEqual(l_by_tid["sql-injection-hint"]["scanner_cvss_score"], 9.8)
        self.assertEqual(l_by_tid["missing-sev"]["severity"], "UNKNOWN")
        self.assertEqual(l_by_tid["invalid-sev"]["severity"], "UNKNOWN")

    def test_17_effective_severity_verified_stale_conflict_and_unavailable_policies(self):
        """
        Verifies effective severity policy across:
          - VERIFIED official CVSS -> official CVSS severity
          - STALE official CVSS -> retains last valid official CVSS + explicit stale flags
          - CONFLICT / internal conflict -> safe fallback to scanner_severity
          - UNAVAILABLE / PENDING -> scanner_severity (cvss_score=None)
          - Both missing -> UNKNOWN
        """
        ver = resolve_effective_severity("LOW", "Nuclei", "VERIFIED", "CRITICAL", "3.1", "NVD", False)
        self.assertEqual(ver["effective_severity"], "CRITICAL")
        self.assertEqual(ver["severity_source"], "official_cvss_v3.1_NVD")
        self.assertFalse(ver["cvss_is_stale"])

        stale = resolve_effective_severity("LOW", "Nuclei", "STALE", "HIGH", "3.1", "NVD", False)
        self.assertEqual(stale["effective_severity"], "HIGH")
        self.assertTrue(stale["severity_source"].endswith("_stale"))
        self.assertTrue(stale["cvss_is_stale"])

        conf = resolve_effective_severity("MEDIUM", "Wapiti DAST", "CONFLICT", "CRITICAL", "3.1", "NVD", True)
        self.assertEqual(conf["effective_severity"], "MEDIUM")
        self.assertEqual(conf["severity_source"], "scanner_wapiti_dast_cvss_conflict")
        self.assertFalse(conf["cvss_is_stale"])

        unavail = resolve_effective_severity("MEDIUM", "Wapiti DAST", "UNAVAILABLE", None, None, None, False)
        self.assertEqual(unavail["effective_severity"], "MEDIUM")
        self.assertEqual(unavail["severity_source"], "scanner_wapiti_dast")

        both_missing = resolve_effective_severity(None, None, "UNAVAILABLE", None, None, None, False)
        self.assertEqual(both_missing["effective_severity"], "UNKNOWN")
        self.assertEqual(both_missing["severity_source"], "unknown")

        # Verify serializer preserves STALE score cleanly without hiding staleness
        cat_stale = VulnerabilityCatalog(
            cve_id="CVE-2024-11111",
            cve_ids=["CVE-2024-11111"],
            title="Stale CVE",
            cvss_score=8.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_version="3.1",
            cvss_severity="HIGH",
            cvss_source="NVD",
            cvss_status="STALE",
            enrichment_status="STALE",
        )
        self.db.add(cat_stale)
        self.db.flush()
        f_stale = VulnerabilityFindings(
            scan_id="scan_state_test",
            catalog_id=cat_stale.id,
            affected_url="https://example.org",
            severity="high",
            scanner_severity="MEDIUM",
            effective_severity="HIGH",
            severity_source="official_cvss_v3.1_NVD_stale",
            source="Nuclei",
            raw_output={"title": "Stale CVE", "scanner_severity": "MEDIUM"},
        )
        ser = _serialize_finding_with_catalog(f_stale, cat_stale, db=self.db)
        self.assertEqual(ser["cvss_score"], 8.8)
        self.assertEqual(ser["cvss_status"], "STALE")
        self.assertTrue(ser["cvss_is_stale"])
        self.assertEqual(ser["effective_severity"], "HIGH")
        self.assertTrue(ser["severity_source"].endswith("_stale"))

    def test_18_operational_stats_separation_and_quarantined_exclusion(self):
        """
        Verifies operational statistics strictly separate:
          - actual vulnerabilities vs technology detections vs informational vs unknown
          - verified CVSS coverage computed ONLY over actual vulnerabilities (STALE != VERIFIED)
          - QUARANTINED_TEST excluded from every operational metric
        """
        items = [
            {
                "title": "Confirmed CVE With Verified CVSS",
                "cve_id": "CVE-2024-0001",
                "effective_severity": "CRITICAL",
                "scanner_severity": "HIGH",
                "finding_category": "vulnerability",
                "cvss_status": "VERIFIED",
                "cvss_score": 9.8,
                "enrichment_status": "VERIFIED",
            },
            {
                "title": "SQL Injection No CVE",
                "cwe_id": "CWE-89",
                "effective_severity": "HIGH",
                "scanner_severity": "HIGH",
                "finding_category": "vulnerability",
                "cvss_status": "UNAVAILABLE",
                "cvss_score": None,
                "enrichment_status": "NOT_APPLICABLE",
            },
            {
                "title": "Stale CVE Finding",
                "cve_id": "CVE-2024-0002",
                "effective_severity": "MEDIUM",
                "scanner_severity": "MEDIUM",
                "finding_category": "vulnerability",
                "cvss_status": "STALE",
                "cvss_score": 5.3,
                "enrichment_status": "STALE",
            },
            {
                "title": "Missing Severity Observation",
                "cwe_id": "CWE-200",
                "effective_severity": "UNKNOWN",
                "scanner_severity": "UNKNOWN",
                "finding_category": "vulnerability",
                "cvss_status": "UNAVAILABLE",
                "cvss_score": None,
            },
            {
                "title": "Cloudflare WAF Detected",
                "effective_severity": "INFORMATIONAL",
                "scanner_severity": "INFORMATIONAL",
                "finding_category": "technology_detection",
                "cvss_status": "UNAVAILABLE",
                "cvss_score": None,
            },
            {
                "title": "Security.txt Note",
                "effective_severity": "INFORMATIONAL",
                "scanner_severity": "INFORMATIONAL",
                "finding_category": "informational",
                "cvss_status": "UNAVAILABLE",
                "cvss_score": None,
            },
            {
                "title": "Synthetic Test Quarantine Row",
                "cve_id": "CVE-2024-99999",
                "effective_severity": "CRITICAL",
                "scanner_severity": "CRITICAL",
                "finding_category": "vulnerability",
                "cvss_status": "NOT_APPLICABLE",
                "cvss_score": 10.0,
                "enrichment_status": "QUARANTINED_TEST",
            },
        ]
        s = compute_operational_finding_stats(items)
        self.assertEqual(s["quarantined_test_count"], 1)
        self.assertEqual(s["total_observations"], 6)
        self.assertEqual(s["vulnerability_count"], 4)
        self.assertEqual(s["technology_detection_count"], 1)
        self.assertEqual(s["informational_count"], 1)
        self.assertEqual(s["unknown_severity_count"], 1)
        self.assertEqual(s["vulnerabilities_with_verified_cvss_count"], 1)
        self.assertEqual(s["vulnerabilities_with_stale_cvss_count"], 1)
        self.assertEqual(s["vulnerabilities_without_verified_cvss_count"], 3)
        self.assertEqual(s["cvss_coverage_percentage"], 25.0)
        self.assertEqual(s["severity_counts"]["unknown"], 1)
        self.assertEqual(s["severity_counts"]["critical"], 1)

    def test_19_non_destructive_historical_wapiti_repair_and_no_guessing(self):
        """
        Verifies `audit_and_quarantine_legacy_catalog`:
          1. Recovers authentic Wapiti `level=2` from `raw_evidence/wapiti_raw.json`,
             restores XSS inflated `HIGH` -> `MEDIUM`, appends `severity_audit_history`,
             and never modifies files under `scans/`.
          2. Leaves Wapiti findings with missing raw files completely unguessed.
          3. Refreshes `ScanSessions.stats_summary` accurately.
        """
        fake_root = tempfile.mkdtemp(prefix="yemenscan_init_repair_")
        try:
            scans_dir = os.path.join(fake_root, "scans")
            sid_with_raw = "scan_repair_raw_01"
            sid_no_raw = "scan_repair_missing_02"
            raw_ev_dir = os.path.join(scans_dir, sid_with_raw, "raw_evidence")
            os.makedirs(raw_ev_dir, exist_ok=True)
            wap_file = os.path.join(raw_ev_dir, "wapiti_raw.json")
            raw_payload = {
                "vulnerabilities": {
                    "Reflected Cross Site Scripting": [
                        {
                            "path": "/search",
                            "parameter": "q",
                            "method": "GET",
                            "info": "XSS",
                            "level": 2,
                        }
                    ]
                }
            }
            with open(wap_file, "w", encoding="utf-8") as fh:
                json.dump(raw_payload, fh)
            raw_bytes_before = open(wap_file, "rb").read()

            owner_id = self._default_owner_id()
            tgt = Targets(domain_name="repair-test.local", owner_id=owner_id)
            self.db.add(tgt)
            self.db.flush()
            self.db.add(ScanSessions(scan_id=sid_with_raw, target_id=tgt.id, owner_id=owner_id, status="completed"))
            self.db.add(ScanSessions(scan_id=sid_no_raw, target_id=tgt.id, owner_id=owner_id, status="completed"))

            cat = VulnerabilityCatalog(title="Cross-Site Scripting (XSS)", enrichment_status="NOT_APPLICABLE")
            self.db.add(cat)
            self.db.flush()

            f_inflated = VulnerabilityFindings(
                scan_id=sid_with_raw,
                catalog_id=cat.id,
                affected_url="https://repair-test.local/search",
                severity="HIGH",
                scanner_severity="HIGH",
                effective_severity="HIGH",
                severity_source="scanner_wapiti_dast",
                source="Wapiti DAST",
                raw_output={
                    "title": "Cross-Site Scripting (XSS)",
                    "source_rule": "Reflected Cross Site Scripting",
                    "source_severity": "HIGH",
                    "source_evidence": {"path": "/search", "parameter": "q"},
                },
            )
            f_missing = VulnerabilityFindings(
                scan_id=sid_no_raw,
                catalog_id=cat.id,
                affected_url="https://repair-test.local/other",
                severity="LOW",
                scanner_severity="LOW",
                effective_severity="LOW",
                severity_source="scanner_wapiti_dast",
                source="Wapiti DAST",
                raw_output={"title": "Legacy Without Raw File"},
            )
            self.db.add_all([f_inflated, f_missing])
            self.db.commit()

            with patch.object(init_db_mod, "__file__", os.path.join(fake_root, "init_db.py")):
                rep_stats = audit_and_quarantine_legacy_catalog(self.db)

            self.db.refresh(f_inflated)
            self.db.refresh(f_missing)
            s1 = self.db.query(ScanSessions).filter_by(scan_id=sid_with_raw).one()

            self.assertEqual(rep_stats["wapiti_findings_repaired_from_raw"], 1)
            self.assertEqual(rep_stats["wapiti_unverifiable_no_raw_evidence"], 1)
            self.assertEqual(f_inflated.scanner_severity, "MEDIUM")
            self.assertEqual(f_inflated.effective_severity, "MEDIUM")
            self.assertEqual(f_inflated.raw_output.get("wapiti_level"), 2)
            self.assertTrue(len(f_inflated.raw_output.get("severity_audit_history") or []) >= 1)
            # Raw tool evidence file untouched byte-for-byte
            self.assertEqual(open(wap_file, "rb").read(), raw_bytes_before)
            # Finding without raw evidence NOT guessed/modified
            self.assertEqual(f_missing.scanner_severity, "LOW")
            self.assertEqual((s1.stats_summary or {}).get("severity_counts", {}).get("medium"), 1)
        finally:
            shutil.rmtree(fake_root, ignore_errors=True)

    # =========================================================================
    # 8. Targeted Security Enrichment Integrity Fix Tests
    # =========================================================================
    def test_20_non_cve_catalog_isolation_and_owasp_rederivation(self):
        """
        Verifies:
          1. Two findings with identical title but different rules/CWEs create
             independent non-CVE catalog rows with ZERO CWE contamination.
          2. Untracked legacy title-only rows (e.g., CWE-200) are NEVER inherited
             by a new structured rule (`Information Disclosure - Full Path` -> CWE-209).
          3. Updating approved CWEs on a rule unconditionally re-derives OWASP 2025/2021
             and refreshes `owasp_mapping_source` & `owasp_mapping_version`.
        """
        # Seed a legacy title-only catalog row mimicking catalog_id=23
        legacy_cat = VulnerabilityCatalog(
            cve_id=None,
            title="Runtime Information and Banner Disclosure",
            cwe_id="CWE-200",
            cwe_ids=["CWE-200"],
            cwe_status="VERIFIED",
            owasp_category="A01:2025-Broken Access Control",
            owasp_2025_categories=["A01:2025-Broken Access Control"],
            owasp_2021_categories=["A01:2021-Broken Access Control"],
            owasp_mapping_source="mitre_cwe_view_1450_owasp_2025+mitre_cwe_view_1344_owasp_2021",
            owasp_status="VERIFIED",
            cvss_status="UNAVAILABLE",
            enrichment_status="NOT_APPLICABLE",
        )
        self.db.add(legacy_cat)
        self.db.commit()

        create_target_and_session(self.db, "isolation-test.local", "scan_cat_iso", owner_id=self._default_owner_id())
        findings_in = [
            {
                "id": "WAP-RUNTIME-0001",
                "title": "Runtime Information and Banner Disclosure",
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": "Information Disclosure - Full Path",
                "wapiti_category": "Information Disclosure - Full Path",
                "wapiti_module": "information_disclosure",
                "wapiti_level": 1,
                "severity": "LOW",
                "scanner_severity": "LOW",
                "url": "https://isolation-test.local/swagger.json",
            },
            {
                "id": "WAP-RUNTIME-0002",
                "title": "Runtime Information and Banner Disclosure",
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": "Fingerprint web server",
                "wapiti_category": "Fingerprint web server",
                "wapiti_module": "wapp",
                "wapiti_level": 0,
                "severity": "INFORMATIONAL",
                "scanner_severity": "INFORMATIONAL",
                "url": "https://isolation-test.local/",
            },
            {
                "id": "WAP-STACK-0003",
                "title": "Application Stack Trace Disclosure",
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": "Stack Trace Disclosure",
                "wapiti_category": "Stack Trace Disclosure",
                "wapiti_module": "stacktrace_disclosure",
                "wapiti_level": 2,
                "severity": "MEDIUM",
                "scanner_severity": "MEDIUM",
                "url": "https://isolation-test.local/error",
            },
        ]
        created = ingest_vulnerabilities(self.db, "scan_cat_iso", findings_in)
        self.assertEqual(len(created), 3)

        f_fullpath, f_banner, f_stack = created
        self.assertNotEqual(f_fullpath.catalog_id, legacy_cat.id)
        self.assertNotEqual(f_banner.catalog_id, legacy_cat.id)
        self.assertNotEqual(f_fullpath.catalog_id, f_banner.catalog_id)

        cat_fp = self.db.query(VulnerabilityCatalog).get(f_fullpath.catalog_id)
        cat_bn = self.db.query(VulnerabilityCatalog).get(f_banner.catalog_id)
        cat_st = self.db.query(VulnerabilityCatalog).get(f_stack.catalog_id)

        # Zero CWE-200 contamination on Full Path; exact official OWASP 2025 & 2021 derived
        self.assertEqual(cat_fp.cwe_id, "CWE-209")
        self.assertEqual(cat_fp.cwe_ids, ["CWE-209"])
        self.assertEqual(cat_fp.owasp_2025_categories, ["A10:2025-Mishandling of Exceptional Conditions"])
        self.assertEqual(cat_fp.owasp_2021_categories, ["A04:2021-Insecure Design"])
        self.assertEqual(cat_fp.owasp_mapping_source, "owasp_top10_2025_official+owasp_top10_2021_official")

        # Banner rule has NO CWE and did NOT inherit CWE-209 or CWE-200
        self.assertIsNone(cat_bn.cwe_id)
        self.assertEqual(cat_bn.cwe_ids, [])
        self.assertEqual(cat_bn.owasp_2025_categories, [])

        # Multi-CWE Stack Trace keeps both CWE-209 and CWE-550
        self.assertEqual(cat_st.cwe_ids, ["CWE-209", "CWE-550"])
        self.assertEqual(cat_st.owasp_2025_categories, ["A10:2025-Mishandling of Exceptional Conditions"])
        self.assertEqual(cat_st.owasp_2021_categories, ["A04:2021-Insecure Design"])

        # Simulate stale OWASP on cat_fp and re-ingest same rule with multi-CWE -> OWASP MUST update!
        cat_fp.owasp_2025_categories = ["A01:2025-Broken Access Control"]
        cat_fp.owasp_mapping_source = "mitre_cwe_view_1450_owasp_2025"
        self.db.commit()

        ingest_vulnerabilities(self.db, "scan_cat_iso", [{
            "id": "WAP-RUNTIME-0001-B",
            "title": "Runtime Information and Banner Disclosure",
            "source": "Wapiti DAST",
            "sources": ["wapiti"],
            "source_rule": "Information Disclosure - Full Path",
            "wapiti_category": "Information Disclosure - Full Path",
            "wapiti_module": "information_disclosure",
            "wapiti_level": 1,
            "severity": "LOW",
            "cwe_ids": ["CWE-209", "CWE-89"],
            "url": "https://isolation-test.local/swagger2.json",
        }])
        self.db.refresh(cat_fp)
        self.assertEqual(cat_fp.cwe_ids, ["CWE-209", "CWE-89"])
        self.assertIn("A10:2025-Mishandling of Exceptional Conditions", cat_fp.owasp_2025_categories)
        self.assertIn("A05:2025-Injection", cat_fp.owasp_2025_categories)
        self.assertIn("A04:2021-Insecure Design", cat_fp.owasp_2021_categories)
        self.assertIn("A03:2021-Injection", cat_fp.owasp_2021_categories)
        self.assertEqual(cat_fp.owasp_mapping_source, "owasp_top10_2025_official+owasp_top10_2021_official")

        # API serializer also re-derives cleanly and never leaks OWASP API 2023 when is_api_context=False
        ser = _serialize_finding_with_catalog(f_fullpath, cat_fp, db=self.db)
        self.assertIn("A10:2025-Mishandling of Exceptional Conditions", ser["owasp_2025_categories"])
        self.assertEqual(ser["owasp_api_2023_categories"], [])
        self.assertIsNone(ser["owasp_api_category"])

    def test_21_mitre_cwe_mapping_usage_policy_all_four_states(self):
        """
        Verifies uniform MITRE CWE MappingNotes.Usage enforcement across ALL CWEs:
          - Allowed -> approved VERIFIED + valid OWASP
          - Allowed-with-Review -> approved ONLY in reviewed context; otherwise NEEDS_REVIEW (no auto-OWASP)
          - Discouraged (e.g. CWE-200, CWE-400) -> NOT auto-approved (DISCOURAGED), preserved raw, zero auto-OWASP
          - Prohibited (e.g. CWE-16) -> rejected (PROHIBITED), preserved raw, zero auto-OWASP
        """
        p_allowed = evaluate_cwe_mapping_policy(["CWE-89", "CWE-209"], mapping_source="test")
        self.assertEqual(p_allowed["cwe_status"], "VERIFIED")
        self.assertEqual(p_allowed["approved_cwe_ids"], ["CWE-89", "CWE-209"])
        self.assertEqual(p_allowed["cwe_mapping_usage"], "Allowed")

        p_review_unapproved = evaluate_cwe_mapping_policy(["CWE-91"], mapping_source="scanner_classification")
        self.assertEqual(p_review_unapproved["cwe_status"], "NEEDS_REVIEW")
        self.assertEqual(p_review_unapproved["approved_cwe_ids"], [])
        self.assertEqual(p_review_unapproved["scanner_cwe_ids"], ["CWE-91"])

        p_review_approved = evaluate_cwe_mapping_policy(
            ["CWE-22"],
            mapping_source="wapiti_332_official_definition",
            approved_review_cwes={"CWE-22"},
        )
        self.assertEqual(p_review_approved["cwe_status"], "VERIFIED")
        self.assertEqual(p_review_approved["approved_cwe_ids"], ["CWE-22"])
        self.assertEqual(p_review_approved["cwe_mapping_usage"], "Allowed-with-Review")

        for disc_cwe in ("CWE-20", "CWE-200", "CWE-400"):
            p_disc = evaluate_cwe_mapping_policy([disc_cwe], mapping_source="scanner_classification")
            self.assertEqual(p_disc["cwe_status"], "DISCOURAGED")
            self.assertEqual(p_disc["approved_cwe_ids"], [])
            self.assertEqual(p_disc["scanner_cwe_ids"], [disc_cwe])
            self.assertEqual(p_disc["cwe_mapping_usage"], "Discouraged")

        p_prohib = evaluate_cwe_mapping_policy(["CWE-16"], mapping_source="scanner_classification")
        self.assertEqual(p_prohib["cwe_status"], "PROHIBITED")
        self.assertEqual(p_prohib["approved_cwe_ids"], [])
        self.assertEqual(p_prohib["scanner_cwe_ids"], ["CWE-16"])

        # Real Nuclei git-config pattern (CWE-200 + scanner CVSS 5.3 without CVE)
        norm_git = normalize_vulnerability(
            {
                "id": "git-config",
                "template_id": "git-config",
                "source": "nuclei",
                "title": "Git Configuration - Detect",
                "severity": "MEDIUM",
                "url": "https://example.org/.git/config",
                "info": {
                    "name": "Git Configuration - Detect",
                    "severity": "medium",
                    "classification": {"cwe-id": ["cwe-200"], "cvss-score": 5.3},
                },
            },
            db=self.db,
        )
        self.assertIsNone(norm_git["cwe_id"])
        self.assertEqual(norm_git["cwe_ids"], [])
        self.assertEqual(norm_git["scanner_cwe_ids"], ["CWE-200"])
        self.assertEqual(norm_git["cwe_status"], "DISCOURAGED")
        self.assertEqual(norm_git["cwe_mapping_usage"], "Discouraged")
        self.assertEqual(norm_git["owasp_2025_categories"], [])
        self.assertEqual(norm_git["owasp_status"], "UNMAPPED")
        self.assertEqual(norm_git["enrichment_status"], "DISCOURAGED")
        self.assertIsNone(norm_git["cvss_score"])
        self.assertEqual(norm_git["scanner_cvss_score"], 5.3)

    def test_22_wapiti_generic_errors_never_mapped_to_module_cwe(self):
        """
        Verifies `match_wapiti_official_cwe` NEVER assigns a CWE from `module_name` alone
        and NEVER maps generic error/anomaly categories (`Internal Server Error`, HTTP 500,
        `Resource consumption`) to injection CWEs like CWE-90 or CWE-89.
        """
        self.assertIsNone(match_wapiti_official_cwe("Internal Server Error", module_name="ldap"))
        self.assertIsNone(match_wapiti_official_cwe("Internal Server Error", module_name="sql"))
        self.assertIsNone(match_wapiti_official_cwe("HTTP 500 Internal Server Error", module_name="ssrf"))
        self.assertIsNone(match_wapiti_official_cwe("Resource consumption", module_name="sql"))
        self.assertIsNone(match_wapiti_official_cwe("", module_name="ldap"))
        self.assertIsNone(match_wapiti_official_cwe(None, module_name="xss"))

        # Confirmed Wapiti definition categories still match cleanly
        self.assertEqual(match_wapiti_official_cwe("LDAP Injection", module_name="ldap")["cwe_ids"], ["CWE-90"])
        self.assertEqual(match_wapiti_official_cwe("SQL Injection", module_name="sql")["cwe_ids"], ["CWE-89"])

        norm_err = normalize_vulnerability(
            {
                "id": "WAP-ANOM-0001",
                "source": "Wapiti DAST",
                "title": "Internal Server Error",
                "source_rule": "Internal Server Error",
                "wapiti_category": "Internal Server Error",
                "wapiti_module": "ldap",
                "severity": "HIGH",
                "url": "https://example.org/api/v1/flights",
            },
            db=self.db,
        )
        self.assertIsNone(norm_err["cwe_id"])
        self.assertEqual(norm_err["cwe_status"], "UNMAPPED")
        self.assertEqual(norm_err["owasp_status"], "UNMAPPED")
        self.assertEqual(norm_err["enrichment_status"], "UNMAPPED")

    def test_23_wapiti_csp_multilevel_order_independent_dedup_and_classifications(self):
        """
        Verifies:
          1. Distinct CSP directives on the same path receive distinct structured IDs
             and are NOT dropped by First-Seen Wins.
          2. Merging multi-level Wapiti occurrences is 100% order-independent (forward vs reversed),
             surfaces the highest valid official level as group severity, preserves individual
             original levels in `evidence`, and retains `wapiti_levels_observed`.
          3. `merge_wapiti_raw_outputs` preserves `classifications` and retains conflicts
             non-destructively.
        """
        occs_forward = [
            {"path": "/", "parameter": "", "method": "GET", "module": "csp", "wstg": ["WSTG-CONF-12"], "level": 1, "info": 'CSP "default-src" value is not safe for URL: https://example.org/'},
            {"path": "/", "parameter": "", "method": "GET", "module": "csp", "wstg": ["WSTG-CONF-12"], "level": 2, "info": 'CSP "script-src" value is not safe for URL: https://example.org/'},
            {"path": "/", "parameter": "", "method": "GET", "module": "csp", "wstg": ["WSTG-CONF-12"], "level": 2, "info": 'CSP attribute "base-uri" is missing for URL: https://example.org/'},
            {"path": "/", "parameter": "", "method": "GET", "module": "csp", "wstg": ["WSTG-CONF-12"], "level": 1, "info": 'CSP attribute "form-action" is missing for URL: https://example.org/'},
            # Exact duplicate of script-src at level 2
            {"path": "/", "parameter": "", "method": "GET", "module": "csp", "wstg": ["WSTG-CONF-12"], "level": 2, "info": 'CSP "script-src" value is not safe for URL: https://example.org/'},
        ]
        p_fwd = os.path.join(self.tmp_dir, "csp_fwd.json")
        p_rev = os.path.join(self.tmp_dir, "csp_rev.json")
        cls_obj = {"Content Security Policy Configuration": {"desc": "CSP desc", "ref": {"WSTG": "https://owasp.org"}}}
        with open(p_fwd, "w", encoding="utf-8") as fh:
            json.dump({"vulnerabilities": {"Content Security Policy Configuration": occs_forward}, "classifications": cls_obj}, fh)
        with open(p_rev, "w", encoding="utf-8") as fh:
            json.dump({"vulnerabilities": {"Content Security Policy Configuration": list(reversed(occs_forward))}, "classifications": cls_obj}, fh)

        f_fwd, _ = parse_wapiti_json_output(p_fwd, "https://example.org")
        f_rev, _ = parse_wapiti_json_output(p_rev, "https://example.org")

        # 4 distinct CSP directives preserved (exact duplicate collapsed), identical regardless of order
        self.assertEqual(len(f_fwd), 4)
        self.assertEqual(len(f_rev), 4)
        self.assertEqual(
            [(x["wapiti_subkey"], x["wapiti_level"], x["severity"]) for x in f_fwd],
            [(x["wapiti_subkey"], x["wapiti_level"], x["severity"]) for x in f_rev],
        )
        # Classification metadata preserved on parsed findings
        self.assertEqual(f_fwd[0]["wapiti_classification"], cls_obj["Content Security Policy Configuration"])

        # Unify forward vs reversed -> identical MEDIUM group severity (level 2) & all 4 individual evidences preserved
        d_fwd = os.path.join(self.tmp_dir, "u_fwd")
        d_rev = os.path.join(self.tmp_dir, "u_rev")
        os.makedirs(d_fwd, exist_ok=True)
        os.makedirs(d_rev, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_DISABLE_REDIRECT_TRIAGE": "true"}):
            u_fwd = unify_and_save_vulnerabilities(d_fwd, "scan_fwd", [], f_fwd)
            u_rev = unify_and_save_vulnerabilities(d_rev, "scan_rev", [], f_rev)

        self.assertEqual(len(u_fwd), 1)
        self.assertEqual(len(u_rev), 1)
        self.assertEqual(u_fwd[0]["severity"], "MEDIUM")
        self.assertEqual(u_rev[0]["severity"], "MEDIUM")
        self.assertEqual(u_fwd[0]["wapiti_level"], 2)
        self.assertEqual(u_rev[0]["wapiti_level"], 2)
        self.assertEqual(u_fwd[0]["wapiti_levels_observed"], [1, 2])
        self.assertEqual(u_rev[0]["wapiti_levels_observed"], [1, 2])
        self.assertEqual(u_fwd[0]["evidence"], u_rev[0]["evidence"])
        ev_levels = sorted(e["wapiti_level"] for e in u_fwd[0]["evidence"])
        self.assertEqual(ev_levels, [1, 1, 2, 2])

        # Verify merge_wapiti_raw_outputs preserves classifications & retains conflicting variants
        combined: dict = {}
        merge_wapiti_raw_outputs(
            combined,
            {
                "vulnerabilities": {"SQL Injection": [{"path": "/a", "level": 4}]},
                "classifications": {"SQL Injection": {"desc": "v1", "ref": {"CWE-89": "https://cwe.mitre.org/data/definitions/89.html"}}},
            },
            origin="https://a.example.org",
        )
        merge_wapiti_raw_outputs(
            combined,
            {
                "vulnerabilities": {"SQL Injection": [{"path": "/b", "level": 3}]},
                "classifications": {"SQL Injection": {"desc": "v2-diff", "ref": {"CWE-89": "https://cwe.mitre.org/data/definitions/89.html"}}},
            },
            origin="https://b.example.org",
        )
        self.assertIn("SQL Injection", combined["classifications"])
        self.assertEqual(combined["classifications"]["SQL Injection"]["_sources"], ["https://a.example.org", "https://b.example.org"])
        self.assertEqual(len(combined["classifications"]["SQL Injection"]["_conflict_variants"]), 1)

    def test_24_complementary_nvd_and_mitre_cve_v4_aggregation_and_partial_failure(self):
        """
        Verifies:
          1. NIST NVD AND MITRE CVE Services v5 are BOTH queried independently even when
             NVD already provides CVSS v3.1 and CWE — capturing CNA CVSS v4.0 assessments.
          2. Cross-endpoint mirrors (NVD Secondary vs CNA v3.1 with same vector/score) are
             deduplicated without losing source attribution (`also_reported_by`), while
             NVD Primary (`nvd@nist.gov`) remains distinct.
          3. When one source fails while the other succeeds, valid data is preserved AND
             `enrichment_status == 'PARTIAL'` (never claiming complete 'VERIFIED').
          4. FIRST EPSS & CISA KEV tri-state remain independent and unaffected.
        """
        # Seed active CISA KEV entry
        self.db.add(CISAKEVEntry(
            cve_id="CVE-2024-3400",
            vendor_project="Palo Alto Networks",
            product="PAN-OS",
            vulnerability_name="PAN-OS Command Injection",
            date_added="2024-04-12",
            due_date="2024-04-19",
            known_ransomware_campaign_use="Known",
            required_action="Apply patches",
            is_active=True,
            catalog_version="2026.12.03",
        ))
        self.db.commit()

        nvd_3400 = {
            "cve_id": "CVE-2024-3400",
            "vuln_status": "Analyzed",
            "is_rejected": False,
            "is_disputed": False,
            "description": "PAN-OS command injection",
            "cvss_assessments": [
                {
                    "cvss_score": 10.0,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "cvss_version": "3.1",
                    "cvss_severity": "CRITICAL",
                    "cvss_source": "nvd@nist.gov",
                    "cvss_source_type": "Primary",
                    "cvss_reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
                },
                {
                    "cvss_score": 10.0,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "cvss_version": "3.1",
                    "cvss_severity": "CRITICAL",
                    "cvss_source": "psirt@paloaltonetworks.com",
                    "cvss_source_type": "Secondary",
                    "cvss_reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
                },
            ],
            "cwe_ids": ["CWE-77", "CWE-20"],
            "nvd_cwe_placeholders": [],
            "reference_links": ["https://nvd.nist.gov/vuln/detail/CVE-2024-3400"],
            "source": "nist_nvd_v2",
            "provenance": {"source_name": "NIST NVD", "verification_status": "VERIFIED"},
        }
        mitre_3400 = {
            "cve_id": "CVE-2024-3400",
            "vuln_status": "PUBLISHED",
            "is_rejected": False,
            "is_disputed": False,
            "description": "PAN-OS command injection (CNA)",
            "cvss_assessments": [
                {
                    "cvss_score": 10.0,
                    "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                    "cvss_version": "4.0",
                    "cvss_severity": "CRITICAL",
                    "cvss_source": "Palo Alto Networks",
                    "cvss_source_type": "CNA",
                    "cvss_reference_url": "https://www.cve.org/CVERecord?id=CVE-2024-3400",
                },
                {
                    "cvss_score": 10.0,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "cvss_version": "3.1",
                    "cvss_severity": "CRITICAL",
                    "cvss_source": "Palo Alto Networks",
                    "cvss_source_type": "CNA",
                    "cvss_reference_url": "https://www.cve.org/CVERecord?id=CVE-2024-3400",
                },
            ],
            "cwe_ids": ["CWE-77"],
            "nvd_cwe_placeholders": [],
            "reference_links": ["https://www.cve.org/CVERecord?id=CVE-2024-3400"],
            "source": "mitre_cve_v5",
            "provenance": {"source_name": "MITRE CVE Program", "verification_status": "VERIFIED"},
        }
        epss_mock = {
            "CVE-2024-3400": {
                "epss_score": 0.99999,
                "epss_percentile": 1.0,
                "epss_date": "2026-12-03",
                "source_version": "1.0",
            }
        }

        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_3400) as m_nvd, \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=mitre_3400) as m_mitre, \
             patch("core.enrichment_service.fetch_epss_batch", return_value=epss_mock):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        m_nvd.assert_called_once_with("CVE-2024-3400")
        m_mitre.assert_called_once_with("CVE-2024-3400")

        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one()
        self.assertEqual(cat.enrichment_status, "VERIFIED")
        self.assertEqual(cat.cvss_status, "VERIFIED")
        # Both v3.1 (NVD Primary + CNA) and v4.0 (CNA) preserved; NVD Secondary mirror folded into CNA v3.1
        versions_present = {a["cvss_version"] for a in cat.cvss_assessments}
        self.assertEqual(versions_present, {"3.1", "4.0"})
        self.assertEqual(len(cat.cvss_assessments), 3)
        cna_v31 = [a for a in cat.cvss_assessments if a["cvss_source_type"] == "CNA" and a["cvss_version"] == "3.1"][0]
        self.assertEqual(len(cna_v31.get("also_reported_by") or []), 1)
        self.assertEqual(cat.is_cisa_kev, True)
        self.assertEqual(cat.epss_score, 0.99999)
        self.assertTrue((cat.source_provenance or {}).get("enrichment_completeness", {}).get("complete"))

        # Partial failure: MITRE CVE fails while NVD succeeds -> preserves NVD data, status=PARTIAL (never VERIFIED!)
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_3400), \
             patch("core.enrichment_service.fetch_mitre_cve", side_effect=RuntimeError("MITRE 503")), \
             patch("core.enrichment_service.fetch_epss_batch", return_value=epss_mock):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        self.db.refresh(cat)
        self.assertEqual(cat.cvss_score, 10.0)
        self.assertEqual(cat.cvss_status, "VERIFIED")
        self.assertEqual(cat.enrichment_status, "PARTIAL")
        self.assertFalse((cat.source_provenance or {}).get("enrichment_completeness", {}).get("complete"))
        self.assertIn("mitre_cve_v5", (cat.source_provenance or {}).get("enrichment_completeness", {}).get("sources_failed", []))

    def test_25_isolated_replay_of_recent_48h_raw_scan_outputs(self):
        """
        Replays REAL recent 48h raw Wapiti & Nuclei outputs inside the isolated test DB
        schema and temp dir (strictly read-only on `scans/`) to verify every targeted fix
        on actual recent scan evidence:
          - `scan_20261204_161515_1ad74a_skyway-trave.onrender.com` (CSP multi-level + Full Path + git-config)
          - `scan_20261204_162502_38152b_skyway-trave.onrender.com` (SQLi + LDAPi + XSS + CSP + Full Path)
          - `scan_20261204_190848_b156a0_skyway-trave.onrender.com` (post-update Wapiti level=1)
        """
        import hashlib

        s1615_wap = os.path.join(_PROJECT_ROOT, "scans", "scan_20261204_161515_1ad74a_skyway-trave.onrender.com", "raw_evidence", "wapiti_raw.json")
        s1615_nuc = os.path.join(_PROJECT_ROOT, "scans", "scan_20261204_161515_1ad74a_skyway-trave.onrender.com", "raw_evidence", "nuclei_raw.jsonl")
        s1625_wap = os.path.join(_PROJECT_ROOT, "scans", "scan_20261204_162502_38152b_skyway-trave.onrender.com", "raw_evidence", "wapiti_raw.json")
        s1908_wap = os.path.join(_PROJECT_ROOT, "scans", "scan_20261204_190848_b156a0_skyway-trave.onrender.com", "raw_evidence", "wapiti_raw.json")

        for fp in (s1615_wap, s1615_nuc, s1625_wap, s1908_wap):
            if not os.path.isfile(fp):
                self.skipTest(f"Recent 48h raw file not present: {fp}")

        hashes_before = {fp: hashlib.sha256(open(fp, "rb").read()).hexdigest() for fp in (s1615_wap, s1615_nuc, s1625_wap, s1908_wap)}

        # Seed legacy polluted CWE-200 row to verify replay is completely immune
        self.db.add(VulnerabilityCatalog(
            cve_id=None,
            title="Runtime Information and Banner Disclosure",
            cwe_id="CWE-200",
            cwe_ids=["CWE-200"],
            cwe_status="VERIFIED",
            owasp_2025_categories=["A01:2025-Broken Access Control"],
            owasp_status="VERIFIED",
            cvss_status="UNAVAILABLE",
            enrichment_status="NOT_APPLICABLE",
        ))
        self.db.commit()

        # 1. Replay scan 161515 (Wapiti + Nuclei)
        w_1615, _ = parse_wapiti_json_output(s1615_wap, "https://skyway-trave.onrender.com")
        n_1615, _ = parse_nuclei_json_output(s1615_nuc)
        d1 = os.path.join(self.tmp_dir, "replay_1615")
        os.makedirs(d1, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_DISABLE_REDIRECT_TRIAGE": "true"}), \
             patch("core.stage3_vulnerabilities.filter_redirect_header_false_positives", side_effect=lambda x: (x, [], 0)):
            u_1615 = unify_and_save_vulnerabilities(d1, "replay_1615", n_1615, w_1615)

        create_target_and_session(self.db, "skyway-trave.onrender.com", "replay_1615", owner_id=self._default_owner_id())
        f_rows_1615 = ingest_vulnerabilities(self.db, "replay_1615", u_1615)
        ser_1615 = [
            _serialize_finding_with_catalog(f, self.db.query(VulnerabilityCatalog).get(f.catalog_id), db=self.db)
            for f in f_rows_1615
        ]

        # CSP on skyway-trave.onrender.com (161515, detailed-report=1 -> no raw headers)
        # MUST be MEDIUM (level 2), honestly UNMAPPED for CWE (no unverified CWE-942 guess),
        # and classified under Path 2 A02:2025 -> PARTIAL!
        csp_items = [s for s in ser_1615 if s["title"] == "Content Security Policy (CSP) Misconfiguration"]
        self.assertTrue(csp_items)
        self.assertEqual(csp_items[0]["effective_severity"], "MEDIUM")
        self.assertEqual(csp_items[0]["wapiti_level"], 2)
        self.assertIsNone(csp_items[0]["cwe_id"])
        self.assertEqual(csp_items[0]["cwe_status"], "UNMAPPED")
        self.assertIn("A02:2025-Security Misconfiguration", csp_items[0]["owasp_2025_categories"])
        self.assertEqual(csp_items[0]["owasp_mapping_method"], "evidence_based_official_owasp_doc")
        self.assertEqual(csp_items[0]["enrichment_status"], "PARTIAL")

        # Information Disclosure - Full Path MUST have CWE-209 & A10:2025 / A04:2021, ZERO CWE-200!
        fp_items = [s for s in ser_1615 if s["raw_output"].get("source_rule") == "Information Disclosure - Full Path"]
        self.assertTrue(fp_items)
        self.assertEqual(fp_items[0]["cwe_id"], "CWE-209")
        self.assertEqual(fp_items[0]["cwe_ids"], ["CWE-209"])
        self.assertEqual(fp_items[0]["owasp_2025_categories"], ["A10:2025-Mishandling of Exceptional Conditions"])
        self.assertEqual(fp_items[0]["owasp_2021_categories"], ["A04:2021-Insecure Design"])
        self.assertEqual(fp_items[0]["enrichment_status"], "VERIFIED")

        # Nuclei git-config WITH real `/.git/config` body ([core]/[remote]) preserves raw CWE-200
        # in scanner_cwe_ids AND promotes evidence-verified CWE-527 + Path 2 A01:2025/A02:2025, cvss=None
        git_items = [s for s in ser_1615 if s["raw_output"].get("template_id") == "git-config"]
        self.assertEqual(len(git_items), 1)
        self.assertEqual(git_items[0]["cwe_id"], "CWE-527")
        self.assertEqual(git_items[0]["cwe_status"], "VERIFIED")
        self.assertEqual(git_items[0]["cwe_mapping_method"], "official_cwe_definition_review")
        self.assertEqual(git_items[0]["scanner_cwe_ids"], ["CWE-200"])
        self.assertIn("A01:2025-Broken Access Control", git_items[0]["owasp_2025_categories"])
        self.assertIn("A02:2025-Security Misconfiguration", git_items[0]["owasp_2025_categories"])
        self.assertEqual(git_items[0]["owasp_mapping_method"], "evidence_based_official_owasp_doc")
        self.assertEqual(git_items[0]["enrichment_status"], "VERIFIED")
        self.assertIsNone(git_items[0]["cvss_score"])
        self.assertEqual(git_items[0]["scanner_cvss_score"], 5.3)

        # 2. Replay scan 162502 (SQLi, LDAPi, XSS, CSP with raw `default-src *` header, Full Path)
        w_1625, _ = parse_wapiti_json_output(s1625_wap, "https://skyway-trave.onrender.com")
        d2 = os.path.join(self.tmp_dir, "replay_1625")
        os.makedirs(d2, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_DISABLE_REDIRECT_TRIAGE": "true"}), \
             patch("core.stage3_vulnerabilities.filter_redirect_header_false_positives", side_effect=lambda x: (x, [], 0)), \
             patch("core.injection_verifier.filter_unverified_injection_false_positives", side_effect=lambda x: (x, [])):
            u_1625 = unify_and_save_vulnerabilities(d2, "replay_1625", [], w_1625)

        by_rule_1625 = {x.get("source_rule"): x for x in u_1625}
        self.assertEqual(by_rule_1625["SQL Injection"]["severity"], "CRITICAL")
        self.assertEqual(by_rule_1625["SQL Injection"]["wapiti_level"], 4)
        self.assertEqual(by_rule_1625["LDAP Injection"]["severity"], "CRITICAL")
        self.assertEqual(by_rule_1625["LDAP Injection"]["wapiti_level"], 4)
        self.assertEqual(by_rule_1625["Reflected Cross Site Scripting"]["severity"], "MEDIUM")
        self.assertEqual(by_rule_1625["Reflected Cross Site Scripting"]["wapiti_level"], 2)
        self.assertEqual(by_rule_1625["Content Security Policy Configuration"]["severity"], "MEDIUM")
        self.assertEqual(by_rule_1625["Content Security Policy Configuration"]["wapiti_level"], 2)
        # In 162502 (detailed-report=2), Wapiti captured `content-security-policy: default-src * 'unsafe-inline' 'unsafe-eval'`
        # -> verified CWE-942 + A02:2025 + VERIFIED status!
        csp_1625_norm = normalize_vulnerability(by_rule_1625["Content Security Policy Configuration"], db=self.db)
        self.assertEqual(csp_1625_norm["cwe_id"], "CWE-942")
        self.assertEqual(csp_1625_norm["cwe_mapping_method"], "official_cwe_definition_review")
        self.assertIn("permissive_untrusted_source", csp_1625_norm["csp_violation_types"])
        self.assertIn("A02:2025-Security Misconfiguration", csp_1625_norm["owasp_2025_categories"])
        self.assertEqual(csp_1625_norm["enrichment_status"], "VERIFIED")

        # 3. Replay post-update scan 190848 (level=1 CSP is not set, MIME, Unencrypted Channels)
        w_1908, _ = parse_wapiti_json_output(s1908_wap, "http://skyway-trave.onrender.com:8080")
        self.assertEqual(len(w_1908), 3)
        for item in w_1908:
            self.assertEqual(item["wapiti_level"], 1)
            self.assertEqual(item["severity"], "LOW")
            n_item = normalize_vulnerability(item, db=self.db)
            self.assertIsNone(n_item["cwe_id"])
            self.assertEqual(n_item["cwe_status"], "UNMAPPED")
            self.assertEqual(n_item["owasp_status"], "VERIFIED")
            self.assertEqual(n_item["owasp_mapping_method"], "evidence_based_official_owasp_doc")
            self.assertEqual(n_item["enrichment_status"], "PARTIAL")

        # Assert zero raw disk files were touched
        for fp, h_before in hashes_before.items():
            self.assertEqual(hashlib.sha256(open(fp, "rb").read()).hexdigest(), h_before)

    def test_26_evidence_based_cwe_review_two_path_owasp_cookies_eol_and_api_context(self):
        """
        Comprehensive verification of Maximum Verified Enrichment Coverage Without
        Sacrificing Reference Accuracy:
          1. git-config WITH vs WITHOUT `.git/config` body -> CWE-527 vs DISCOURAGED CWE-200.
          2. CSP 3-way evidence split: wildcard (`default-src *`) -> CWE-942; `CSP is not set`
             and `'unsafe-inline'` without wildcard -> CWE=None (UNMAPPED) + Path 2 A02:2025.
          3. HSTS, MIME Type Confusion, Clickjacking Protection, Missing Security Headers ->
             CWE=None (never CWE-319/CWE-693) + Path 2 OWASP + PARTIAL status.
          4. Independent Cookie Security (Secure / HttpOnly / SameSite never merged):
             - Sensitive session cookie `PHPSESSID` over HTTPS -> CWE-614 / CWE-1004 / CWE-1275
             - Non-sensitive `currentLocale` / `__cf_bm` -> UNMAPPED
             - Double-submit `XSRF-TOKEN` / unknown `recent_write` -> NEEDS_REVIEW
          5. `nginx-eol` (1.18.0) -> CWE-1104 + A03:2025 & A06:2021, preserving INFORMATIONAL.
          6. `Allowed-with-Review` CWE without contextual corroboration stays NEEDS_REVIEW even
             for official NVD/CNA CVE catalog sources.
          7. Verified API context on `/swagger.json` (200 application/json) and same-origin
             API prefix (`/api/v1/flights` + application/json + Kiterunner asset) without ever
             trusting bare URL strings or tags alone.
        """
        # 1. git-config WITH real `.git/config` body
        git_with_body = normalize_vulnerability(
            {
                "id": "git-config",
                "template_id": "git-config",
                "source": "nuclei",
                "title": "Git Configuration - Detect",
                "severity": "MEDIUM",
                "url": "https://example.org/.git/config",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n",
                "info": {
                    "name": "Git Configuration - Detect",
                    "severity": "medium",
                    "classification": {"cwe-id": ["cwe-200"], "cvss-score": 5.3},
                },
            },
            db=self.db,
        )
        self.assertEqual(git_with_body["cwe_id"], "CWE-527")
        self.assertEqual(git_with_body["scanner_cwe_ids"], ["CWE-200"])
        self.assertEqual(git_with_body["cwe_mapping_method"], "official_cwe_definition_review")
        self.assertIn("A01:2025-Broken Access Control", git_with_body["owasp_2025_categories"])
        self.assertIn("A02:2025-Security Misconfiguration", git_with_body["owasp_2025_categories"])
        self.assertEqual(git_with_body["owasp_mapping_method"], "evidence_based_official_owasp_doc")
        self.assertEqual(git_with_body["enrichment_status"], "VERIFIED")
        self.assertIsNone(git_with_body["cvss_score"])

        # 2. CSP wildcard vs unsafe-inline-only vs missing CSP
        csp_wildcard = normalize_vulnerability(
            {
                "id": "WAP-CSP-1",
                "source": "Wapiti DAST",
                "source_rule": "Content Security Policy Configuration",
                "wapiti_category": "Content Security Policy Configuration",
                "wapiti_module": "csp",
                "severity": "MEDIUM",
                "url": "https://example.org/",
                "description": 'CSP "default-src" value is not safe',
                "response_evidence": {"headers": {"content-security-policy": "default-src * 'unsafe-inline'"}},
            },
            db=self.db,
        )
        self.assertEqual(csp_wildcard["cwe_id"], "CWE-942")
        self.assertEqual(csp_wildcard["cwe_status"], "VERIFIED")
        self.assertIn("permissive_untrusted_source", csp_wildcard["csp_violation_types"])
        self.assertEqual(csp_wildcard["owasp_2025_categories"], ["A02:2025-Security Misconfiguration"])
        self.assertEqual(csp_wildcard["enrichment_status"], "VERIFIED")

        csp_unsafe_only = normalize_vulnerability(
            {
                "id": "WAP-CSP-2",
                "source": "Wapiti DAST",
                "source_rule": "Content Security Policy Configuration",
                "wapiti_category": "Content Security Policy Configuration",
                "wapiti_module": "csp",
                "severity": "LOW",
                "url": "https://example.org/",
                "description": 'CSP "script-src" value is not safe',
                "response_evidence": {"headers": {"content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}},
            },
            db=self.db,
        )
        self.assertIsNone(csp_unsafe_only["cwe_id"])
        self.assertEqual(csp_unsafe_only["cwe_status"], "UNMAPPED")
        self.assertIn("unsafe_directive_value", csp_unsafe_only["csp_violation_types"])
        self.assertEqual(csp_unsafe_only["owasp_2025_categories"], ["A02:2025-Security Misconfiguration"])
        self.assertEqual(csp_unsafe_only["owasp_mapping_method"], "evidence_based_official_owasp_doc")
        self.assertEqual(csp_unsafe_only["enrichment_status"], "PARTIAL")

        # 3. HSTS + Nuclei http-missing-security-headers (never using CWE-319 or CWE-693)
        hsts = normalize_vulnerability(
            {
                "id": "WAP-HSTS-1",
                "source": "Wapiti DAST",
                "source_rule": "HTTP Strict Transport Security (HSTS)",
                "wapiti_category": "HTTP Strict Transport Security (HSTS)",
                "wapiti_module": "http_headers",
                "severity": "LOW",
                "url": "https://example.org/",
                "description": "Strict-Transport-Security is not set",
            },
            db=self.db,
        )
        self.assertIsNone(hsts["cwe_id"])
        self.assertEqual(hsts["cwe_status"], "UNMAPPED")
        self.assertIn("A02:2025-Security Misconfiguration", hsts["owasp_2025_categories"])
        self.assertIn("A04:2025-Cryptographic Failures", hsts["owasp_2025_categories"])
        self.assertEqual(hsts["enrichment_status"], "PARTIAL")

        missing_hdr = normalize_vulnerability(
            {
                "id": "http-missing-security-headers",
                "template_id": "http-missing-security-headers",
                "matcher_name": "strict-transport-security",
                "source": "nuclei",
                "title": "HTTP Missing Security Headers",
                "severity": "INFO",
                "tags": ["misconfig", "headers", "generic", "vuln"],
                "url": "https://example.org/",
                "info": {"name": "HTTP Missing Security Headers", "severity": "info", "classification": {"cwe-id": ["CWE-693"]}},
            },
            db=self.db,
        )
        self.assertIsNone(missing_hdr["cwe_id"])
        self.assertEqual(missing_hdr["scanner_cwe_ids"], ["CWE-693"])
        self.assertEqual(missing_hdr["cwe_status"], "DISCOURAGED")
        self.assertEqual(missing_hdr["effective_severity"], "INFORMATIONAL")
        self.assertEqual(missing_hdr["finding_category"], "vulnerability")
        self.assertIn("A02:2025-Security Misconfiguration", missing_hdr["owasp_2025_categories"])
        self.assertEqual(missing_hdr["enrichment_status"], "PARTIAL")

        # 4. Independent Cookie Flag Evaluation & Non-Merging Unification
        cookie_raw_path = os.path.join(self.tmp_dir, "cookies_raw.json")
        with open(cookie_raw_path, "w", encoding="utf-8") as fh:
            json.dump({
                "vulnerabilities": {
                    "Secure Flag cookie": [
                        {"path": "/login", "method": "GET", "level": 1, "module": "cookieflags", "info": "Secure flag is not set in the cookie : 'PHPSESSID' set at 'https://example.org/login'"},
                    ],
                    "HttpOnly Flag cookie": [
                        {"path": "/login", "method": "GET", "level": 1, "module": "cookieflags", "info": "HttpOnly flag is not set in the cookie : 'PHPSESSID' set at 'https://example.org/login'"},
                    ],
                }
            }, fh)
        w_ck, _ = parse_wapiti_json_output(cookie_raw_path, "https://example.org")
        d_ck = os.path.join(self.tmp_dir, "u_ck")
        os.makedirs(d_ck, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_DISABLE_REDIRECT_TRIAGE": "true"}):
            u_ck = unify_and_save_vulnerabilities(d_ck, "scan_ck", [], w_ck)
        # Secure Flag and HttpOnly Flag MUST remain 2 separate findings!
        self.assertEqual(len(u_ck), 2)
        ck_by_rule = {x["source_rule"]: normalize_vulnerability(x, db=self.db) for x in u_ck}
        self.assertEqual(ck_by_rule["Secure Flag cookie"]["cwe_id"], "CWE-614")
        self.assertEqual(ck_by_rule["HttpOnly Flag cookie"]["cwe_id"], "CWE-1004")

        ck_nonsens = normalize_vulnerability(
            {
                "id": "WAP-CK-NS",
                "source": "Wapiti DAST",
                "source_rule": "HttpOnly Flag cookie",
                "wapiti_category": "HttpOnly Flag cookie",
                "severity": "LOW",
                "url": "https://example.org/",
                "description": "HttpOnly flag is not set in the cookie : 'currentLocale' set at 'https://example.org/'",
            },
            db=self.db,
        )
        self.assertIsNone(ck_nonsens["cwe_id"])
        self.assertEqual(ck_nonsens["cwe_status"], "UNMAPPED")
        self.assertEqual(ck_nonsens["enrichment_status"], "UNMAPPED")

        ck_csrf = normalize_vulnerability(
            {
                "id": "WAP-CK-CSRF",
                "source": "Wapiti DAST",
                "source_rule": "HttpOnly Flag cookie",
                "wapiti_category": "HttpOnly Flag cookie",
                "severity": "LOW",
                "url": "https://example.org/",
                "description": "HttpOnly flag is not set in the cookie : 'XSRF-TOKEN' set at 'https://example.org/'",
            },
            db=self.db,
        )
        self.assertIsNone(ck_csrf["cwe_id"])
        self.assertEqual(ck_csrf["cwe_status"], "NEEDS_REVIEW")
        self.assertEqual(ck_csrf["enrichment_status"], "NEEDS_REVIEW")

        # 5. Nginx End-of-Life -> CWE-1104 + A03:2025/A06:2021, preserving INFORMATIONAL severity
        eol = normalize_vulnerability(
            {
                "id": "nginx-eol",
                "template_id": "nginx-eol",
                "source": "nuclei",
                "title": "Nginx End-of-Life - Detect",
                "severity": "INFO",
                "tags": ["tech", "nginx", "eol"],
                "extracted_results": ["1.18.0"],
                "url": "https://example.org/",
            },
            db=self.db,
        )
        self.assertEqual(eol["cwe_id"], "CWE-1104")
        self.assertEqual(eol["cwe_mapping_method"], "official_cwe_definition_review")
        self.assertEqual(eol["owasp_2025_categories"], ["A03:2025-Software Supply Chain Failures"])
        self.assertEqual(eol["owasp_2021_categories"], ["A06:2021-Vulnerable and Outdated Components"])
        self.assertEqual(eol["effective_severity"], "INFORMATIONAL")
        self.assertEqual(eol["finding_category"], "vulnerability")
        self.assertEqual(eol["enrichment_status"], "VERIFIED")

        # 6. Allowed-with-Review without contextual corroboration stays NEEDS_REVIEW even for official_cve_catalog
        uncorroborated = evaluate_cwe_mapping_policy(
            ["CWE-77"],
            mapping_source="official_cve_catalog",
            trust_allowed_with_review=True,
            context_text="Unspecified vulnerability in example component version 1.0.",
        )
        self.assertEqual(uncorroborated["cwe_status"], "NEEDS_REVIEW")
        self.assertEqual(uncorroborated["approved_cwe_ids"], [])

        # 7. Verified API context via same-origin Kiterunner prefix + application/json
        from core.db_service import save_discovered_assets
        create_target_and_session(self.db, "api-ctx.example.org", "scan_api_prefix", owner_id=self._default_owner_id())
        save_discovered_assets(
            self.db,
            "scan_api_prefix",
            [],
            [{"url": "https://api-ctx.example.org:443/api/v1/users", "status_code": 405}],
        )
        api_findings = ingest_vulnerabilities(
            self.db,
            "scan_api_prefix",
            [{
                "id": "WAP-API-CSP",
                "source": "Wapiti DAST",
                "source_rule": "Content Security Policy Configuration",
                "wapiti_category": "Content Security Policy Configuration",
                "wapiti_module": "csp",
                "severity": "MEDIUM",
                "url": "https://api-ctx.example.org/api/v1/flights",
                "description": 'CSP "default-src" value is not safe',
                "response_evidence": {
                    "status_code": 200,
                    "headers": {
                        "content-type": "application/json; charset=utf-8",
                        "content-security-policy": "default-src *",
                    },
                },
            }],
        )
        self.assertTrue(api_findings[0].is_api_context)
        ser_api = _serialize_finding_with_catalog(
            api_findings[0],
            self.db.query(VulnerabilityCatalog).get(api_findings[0].catalog_id),
            db=self.db,
        )
        self.assertTrue(ser_api["is_api_context"])
        self.assertIn("API8:2023-Security Misconfiguration", ser_api["owasp_api_2023_categories"])

    def test_27_cvss_reference_retrieval_scanner_separation_zero_score_and_conflict(self):
        """
        Comprehensive isolated CVSS-only verification covering all 11 CVSS integrity cases:
          1. CVE with NVD published CVSS.
          2. Multi-authority NVD Primary + CNA + ADP distinct assessments (all retained).
          3. CVSS v4.0 published assessment.
          4. Non-CVE Nuclei template with signed official CVSS vs untrusted custom template.
          5. Real executed `git-config` (v10.5.1, 5.3 / CVSS:3.1) full round-trip preservation.
          6. Wapiti findings without published CVSS remain NULL/N/A with original severity.
          7. Severity-only finding without CVSS keeps effective_severity = scanner_severity.
          8. Exact CVSS 0.0 (NONE) never dropped as falsy in parser, normalizer, DB, or serializer.
          9. STALE reference CVSS retained with explicit STALE flag.
         10. Internally conflicting CVSS (CONFLICT) withheld from top-level verified score.
         11. Non-CVE official `reference_cvss_assessments` supported without forcing CVE,
             while Scanner-Published CVSS NEVER pollutes Reference `cvss_score`.
        """
        from core.cvss_validator import validate_scanner_published_cvss

        # Case 1, 2, 3: CVE with NVD Primary v3.1 + CNA v4.0 + CISA-ADP v3.1
        nvd_multi = parse_nvd_cve_item({
            "id": "CVE-2024-88881",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Sample SQL injection flaw."}],
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }],
            },
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-89"}]}],
        })
        mitre_multi = parse_mitre_cve_record({
            "cveMetadata": {"cveId": "CVE-2024-88881", "state": "PUBLISHED", "assignerShortName": "VendorCNA"},
            "containers": {
                "cna": {
                    "providerMetadata": {"shortName": "VendorCNA"},
                    "descriptions": [{"lang": "en", "value": "Sample SQL injection flaw."}],
                    "metrics": [{
                        "cvssV4_0": {
                            "version": "4.0",
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            "baseScore": 9.3,
                            "baseSeverity": "CRITICAL",
                        },
                    }],
                },
                "adp": [{
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [{
                        "cvssV3_1": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 8.8,
                            "baseSeverity": "HIGH",
                        },
                    }],
                }],
            },
        })
        create_target_and_session(self.db, "cvss-test.example.org", "scan_cvss_27", owner_id=self._default_owner_id())
        f_multi = ingest_vulnerabilities(self.db, "scan_cvss_27", [{
            "id": "CVE-2024-88881",
            "title": "CVE-2024-88881 Multi-Authority Test",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://cvss-test.example.org/app",
            "cve_id": "CVE-2024-88881",
        }])[0]
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_multi), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=mitre_multi), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-88881"], force_refresh=True)

        self.db.refresh(f_multi)
        cat_multi = self.db.get(VulnerabilityCatalog, f_multi.catalog_id)
        ser_multi = _serialize_finding_with_catalog(f_multi, cat_multi, db=self.db)
        self.assertEqual(ser_multi["cvss_score"], 9.8)
        self.assertEqual(ser_multi["cvss_source"], "nvd@nist.gov")
        self.assertEqual(ser_multi["cvss_version"], "3.1")
        self.assertEqual(ser_multi["cvss_status"], "VERIFIED")
        self.assertEqual({a["cvss_version"] for a in ser_multi["cvss_assessments"]}, {"3.1", "4.0"})
        self.assertEqual({a["cvss_source_type"] for a in ser_multi["cvss_assessments"]}, {"Primary", "CNA", "ADP"})
        self.assertTrue(ser_multi["has_source_divergence"])
        self.assertFalse(ser_multi["has_internal_conflict"])

        # Case 4 & 5: Real official `git-config` (v10.5.1, 5.3 / CVSS:3.1) full round-trip + untrusted template guard
        git_jsonl = os.path.join(self.tmp_dir, "git_cvss.jsonl")
        with open(git_jsonl, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "template-id": "git-config",
                "template-path": "/app/nuclei_runtime_templates/http/exposures/configs/git-config.yaml",
                "matched-at": "https://cvss-test.example.org/.git/config",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n[core]\n\trepositoryformatversion = 0\n",
                "info": {
                    "name": "Git Configuration - Detect",
                    "severity": "medium",
                    "classification": {
                        "cwe-id": ["cwe-200"],
                        "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "cvss-score": 5.3,
                    },
                },
            }) + "\n")
            # Case 8 (Nuclei 0.0 score): MUST NOT be dropped by Python falsiness (`0.0 or None`)!
            fh.write(json.dumps({
                "template-id": "zero-cvss-check",
                "matched-at": "https://cvss-test.example.org/zero",
                "info": {
                    "name": "Zero CVSS Informational Check",
                    "severity": "info",
                    "classification": {
                        "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        "cvss-score": 0.0,
                    },
                },
            }) + "\n")

        nuc_parsed, _ = parse_nuclei_json_output(git_jsonl)
        by_tid = {x["template_id"]: x for x in nuc_parsed}
        self.assertEqual(by_tid["git-config"]["scanner_cvss_score"], 5.3)
        self.assertEqual(by_tid["git-config"]["scanner_cvss_version"], "3.1")
        self.assertTrue(by_tid["git-config"]["scanner_cvss_trusted"])
        self.assertTrue(by_tid["git-config"]["scanner_cvss_display_eligible"])
        self.assertIn("79fb682760ab3d5b0e22afbb44709353cbebf023/http/exposures/configs/git-config.yaml", by_tid["git-config"]["scanner_cvss_reference_url"])
        self.assertEqual(by_tid["zero-cvss-check"]["scanner_cvss_score"], 0.0)
        self.assertEqual(by_tid["zero-cvss-check"]["scanner_cvss_version"], "3.1")

        # Full unify -> ingest -> serialize round-trip on `git-config` (Case 5 & 11)
        d_git = os.path.join(self.tmp_dir, "u_git_27")
        os.makedirs(d_git, exist_ok=True)
        with patch.dict(os.environ, {"YEMENSCAN_DISABLE_REDIRECT_TRIAGE": "true"}), \
             patch("core.stage3_vulnerabilities.filter_redirect_header_false_positives", side_effect=lambda x: (x, [], 0)):
            u_git = unify_and_save_vulnerabilities(d_git, "scan_cvss_27_git", [by_tid["git-config"]], [])
        create_target_and_session(self.db, "cvss-test.example.org", "scan_cvss_27_git", owner_id=self._default_owner_id())
        f_git = ingest_vulnerabilities(self.db, "scan_cvss_27_git", u_git)[0]
        ser_git = _serialize_finding_with_catalog(f_git, self.db.get(VulnerabilityCatalog, f_git.catalog_id), db=self.db)
        # Reference CVSS remains NULL/UNAVAILABLE; Scanner-Published CVSS fully preserved & eligible!
        self.assertIsNone(ser_git["cvss_score"])
        self.assertEqual(ser_git["cvss_status"], "UNAVAILABLE")
        self.assertEqual(ser_git["effective_severity"], "MEDIUM")
        self.assertEqual(ser_git["scanner_cvss_score"], 5.3)
        self.assertEqual(ser_git["scanner_cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        self.assertEqual(ser_git["scanner_cvss_version"], "3.1")
        self.assertEqual(ser_git["scanner_cvss_source"], "ProjectDiscovery nuclei-templates (v10.5.1)")
        self.assertIn("http/exposures/configs/git-config.yaml", ser_git["scanner_cvss_reference_url"])
        self.assertTrue(ser_git["scanner_cvss_trusted"])
        self.assertTrue(ser_git["scanner_cvss_display_eligible"])
        self.assertEqual(ser_git["template_id"], "git-config")
        self.assertEqual(ser_git["template_version"], "v10.5.1")

        # Locally modified / unsigned custom template MUST NOT be trusted or display-eligible
        untrusted = validate_scanner_published_cvss(
            9.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            template_id="custom-local-template",
            template_source="local-custom",
            template_signed=False,
            scanner_severity="CRITICAL",
            source="nuclei",
        )
        self.assertEqual(untrusted["scanner_cvss_score"], 9.8)
        self.assertFalse(untrusted["scanner_cvss_trusted"])
        self.assertFalse(untrusted["scanner_cvss_display_eligible"])
        self.assertEqual(untrusted["scanner_cvss_validation_status"], "UNTRUSTED_TEMPLATE")

        # Case 6 & 7: Wapiti findings without published CVSS remain NULL/N/A with original severity
        for wap_rule, wap_sev in (
            ("SQL Injection", "CRITICAL"),
            ("Content Security Policy Configuration", "MEDIUM"),
            ("HTTP Strict Transport Security (HSTS)", "LOW"),
            ("MIME Type Confusion", "LOW"),
            ("Clickjacking Protection", "LOW"),
            ("Stack Trace Disclosure", "MEDIUM"),
            ("Reflected Cross Site Scripting", "MEDIUM"),
            ("Secure Flag cookie", "LOW"),
        ):
            w_norm = normalize_vulnerability({
                "id": f"WAP-{wap_rule}",
                "source": "Wapiti DAST",
                "source_rule": wap_rule,
                "wapiti_category": wap_rule,
                "severity": wap_sev,
                "url": "https://cvss-test.example.org/",
            }, db=self.db)
            self.assertIsNone(w_norm["cvss_score"])
            self.assertEqual(w_norm["cvss_status"], "UNAVAILABLE")
            self.assertIsNone(w_norm["scanner_cvss_score"])
            self.assertFalse(w_norm["scanner_cvss_display_eligible"])
            self.assertEqual(w_norm["effective_severity"], wap_sev)

        # Case 8 (Official Reference CVSS 0.0 -> NONE, never dropped to None!)
        nvd_zero = parse_nvd_cve_item({
            "id": "CVE-2024-88880",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Zero-impact informational CVE."}],
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                        "baseScore": 0.0,
                        "baseSeverity": "NONE",
                    },
                }],
            },
            "weaknesses": [],
        })
        f_zero = ingest_vulnerabilities(self.db, "scan_cvss_27", [{
            "id": "CVE-2024-88880",
            "title": "CVE-2024-88880 Zero Score",
            "severity": "INFO",
            "source": "nuclei",
            "url": "https://cvss-test.example.org/zero-ref",
            "cve_id": "CVE-2024-88880",
        }])[0]
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_zero), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-88880"], force_refresh=True)
        self.db.refresh(f_zero)
        ser_zero = _serialize_finding_with_catalog(f_zero, self.db.get(VulnerabilityCatalog, f_zero.catalog_id), db=self.db)
        self.assertEqual(ser_zero["cvss_score"], 0.0)
        self.assertEqual(ser_zero["cvss_severity"], "NONE")
        self.assertEqual(ser_zero["cvss_status"], "VERIFIED")
        self.assertEqual(ser_zero["effective_severity"], "NONE")

        # Case 9 & 10: STALE retained with flag; CONFLICT withheld from verified top-level score!
        cat_conflict = VulnerabilityCatalog(
            cve_id="CVE-2024-88889",
            cve_ids=["CVE-2024-88889"],
            title="Conflicting CVSS CVE",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_version="3.1",
            cvss_severity="LOW",
            cvss_source="broken-cna@example.org",
            cvss_status="CONFLICT",
            cvss_assessments=[{"cvss_score": 9.8, "cvss_severity": "LOW", "validation_status": "CONFLICT"}],
            source_provenance={"cvss": {"has_internal_conflict": True, "internal_conflict_details": ["Score 9.8 contradicts LOW"]}},
            enrichment_status="CONFLICT",
        )
        self.db.add(cat_conflict)
        self.db.flush()
        f_conf = VulnerabilityFindings(
            scan_id="scan_cvss_27",
            catalog_id=cat_conflict.id,
            affected_url="https://cvss-test.example.org/conf",
            severity="medium",
            scanner_severity="MEDIUM",
            effective_severity="MEDIUM",
            severity_source="scanner_nuclei_cvss_conflict",
            source="nuclei",
            raw_output={"title": "Conflicting CVSS CVE", "scanner_severity": "MEDIUM"},
        )
        ser_conf = _serialize_finding_with_catalog(f_conf, cat_conflict, db=self.db)
        self.assertIsNone(ser_conf["cvss_score"])
        self.assertEqual(ser_conf["cvss_status"], "CONFLICT")
        self.assertTrue(ser_conf["has_internal_conflict"])
        self.assertEqual(len(ser_conf["cvss_assessments"]), 1)
        self.assertEqual(ser_conf["effective_severity"], "MEDIUM")

        # Case 11: Non-CVE finding with explicit published `reference_cvss_assessments` (per FIRST FAQ)
        non_cve_with_ref = normalize_vulnerability({
            "id": "ADVISORY-NON-CVE-1",
            "title": "Non-CVE Vendor Advisory With Published CVSS",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://cvss-test.example.org/adv",
            "reference_cvss_assessments": [{
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cvss_version": "3.1",
                "cvss_severity": "HIGH",
                "cvss_source": "vendor-psirt@example.org",
                "cvss_source_type": "CNA",
                "cvss_reference_url": "https://example.org/advisory/1",
            }],
        }, db=self.db)
        self.assertIsNone(non_cve_with_ref["cve_id"])
        self.assertEqual(non_cve_with_ref["cvss_score"], 7.5)
        self.assertEqual(non_cve_with_ref["cvss_status"], "VERIFIED")
        self.assertEqual(non_cve_with_ref["effective_severity"], "HIGH")

    # =========================================================================
    # Phase 5: Wapiti CWE-22/91 Fix, Nuclei DAST Map, NVD Allowed-with-Review,
    #          EPSS Sync Metadata, JSONB Identity Lookup, Admin RBAC & KEV UI
    # =========================================================================
    def test_28_wapiti_cwe22_cwe91_renormalization_and_extended_modules(self):
        from core.cwe_owasp_kb import (
            WAPITI_OFFICIAL_CATEGORY_CWE_MAP,
            WAPITI_OFFICIAL_MODULE_CWE_MAP,
        )

        # Re-normalizing Wapiti Path Traversal with cwe_id="CWE-22" and missing/generic
        # cwe_mapping_source MUST preserve CWE-22 (VERIFIED) + OWASP 2025/2021.
        renorm_pt = normalize_vulnerability({
            "id": "WAP-FILE_INC-67DB",
            "source": "Wapiti DAST",
            "source_rule": "Path Traversal",
            "wapiti_category": "Path Traversal",
            "wapiti_module": "file",
            "cwe_id": "CWE-22",
            "cwe_mapping_source": "scanner_classification",
            "severity": "HIGH",
            "url": "https://example.org/brochures",
        }, db=self.db)
        self.assertEqual(renorm_pt["cwe_id"], "CWE-22")
        self.assertEqual(renorm_pt["cwe_status"], "VERIFIED")
        self.assertEqual(renorm_pt["cwe_mapping_source"], "wapiti_332_official_definition")
        self.assertIn("A01:2025-Broken Access Control", renorm_pt["owasp_2025_categories"])
        self.assertIn("A01:2021-Broken Access Control", renorm_pt["owasp_2021_categories"])
        self.assertTrue(any("Allowed-with-Review" in n for n in renorm_pt["cwe_review_notes"]))

        # Re-normalizing Wapiti XPATH Injection with CWE-91 and NO cwe_mapping_source
        renorm_xpath = normalize_vulnerability({
            "id": "WAP-XPATH-1111",
            "source": "Wapiti DAST",
            "wapiti_category": "XPATH Injection",
            "wapiti_module": "xpath",
            "cwe_id": "CWE-91",
            "severity": "HIGH",
            "url": "https://example.org/search",
        }, db=self.db)
        self.assertEqual(renorm_xpath["cwe_id"], "CWE-91")
        self.assertEqual(renorm_xpath["cwe_status"], "VERIFIED")
        self.assertIn("A05:2025-Injection", renorm_xpath["owasp_2025_categories"])

        # Generic Internal Server Error / HTTP 500 from `file` or `sql` MUST remain None
        for mod_name in ("file", "sql", "ssrf", "xss"):
            self.assertIsNone(match_wapiti_official_cwe("Internal Server Error", mod_name))
            self.assertIsNone(match_wapiti_official_cwe("HTTP 500", mod_name))

        # Extended Wapiti allowed modules (SSTI, Log4Shell, Spring4Shell, upload, shellshock)
        self.assertEqual(WAPITI_OFFICIAL_CATEGORY_CWE_MAP["ssti"], ["CWE-1336"])
        self.assertEqual(WAPITI_OFFICIAL_CATEGORY_CWE_MAP["server side template injection"], ["CWE-1336"])
        self.assertEqual(WAPITI_OFFICIAL_CATEGORY_CWE_MAP["log4shell"], ["CWE-917", "CWE-502"])
        self.assertEqual(WAPITI_OFFICIAL_CATEGORY_CWE_MAP["spring4shell"], ["CWE-94"])
        for m_key in ("ssti", "upload", "log4shell", "spring4shell", "shellshock"):
            self.assertIn(m_key, WAPITI_OFFICIAL_MODULE_CWE_MAP)

        ssti_norm = normalize_vulnerability({
            "id": "WAP-SSTI-0001",
            "source": "Wapiti DAST",
            "wapiti_category": "Server Side Template Injection",
            "wapiti_module": "ssti",
            "severity": "CRITICAL",
            "url": "https://example.org/render",
        }, db=self.db)
        self.assertEqual(ssti_norm["cwe_id"], "CWE-1336")
        self.assertEqual(ssti_norm["cwe_status"], "VERIFIED")

        # Spring4Shell uses Allowed-with-Review CWE-94 approved under Wapiti review notes
        s4s_norm = normalize_vulnerability({
            "id": "WAP-SPRING4S-0001",
            "source": "Wapiti DAST",
            "wapiti_category": "Spring4Shell",
            "wapiti_module": "spring4shell",
            "severity": "CRITICAL",
            "url": "https://example.org/app",
        }, db=self.db)
        self.assertEqual(s4s_norm["cwe_id"], "CWE-94")
        self.assertEqual(s4s_norm["cwe_status"], "VERIFIED")

    def test_29_nuclei_dast_exact_template_id_map(self):
        from core.cwe_owasp_kb import match_nuclei_dast_verified_cwe

        expected_cases = [
            ("sqli-error-based", "CWE-89", "A05:2025-Injection"),
            ("time-based-sqli", "CWE-89", "A05:2025-Injection"),
            ("reflected-xss", "CWE-79", "A05:2025-Injection"),
            ("dom-xss", "CWE-79", "A05:2025-Injection"),
            ("lfi-keyed", "CWE-22", "A01:2025-Broken Access Control"),
            ("xinclude-injection", "CWE-611", "A02:2025-Security Misconfiguration"),
            ("open-redirect", "CWE-601", "A01:2025-Broken Access Control"),
            ("blind-ssrf", "CWE-918", "A01:2025-Broken Access Control"),
            ("reflection-ssti", "CWE-1336", None),
        ]
        for tid, exp_cwe, exp_ow25 in expected_cases:
            norm = normalize_vulnerability({
                "id": tid,
                "template_id": tid,
                "source": "nuclei",
                "title": f"Test {tid}",
                "severity": "HIGH",
                "url": "https://example.org/test",
            }, db=self.db)
            self.assertEqual(norm["cwe_id"], exp_cwe, msg=f"Mismatch CWE for {tid}")
            self.assertEqual(norm["cwe_status"], "VERIFIED", msg=f"Expected VERIFIED for {tid}")
            self.assertEqual(norm["cwe_mapping_source"], "nuclei_dast_verified_definition")
            if exp_ow25:
                self.assertIn(exp_ow25, norm["owasp_2025_categories"])

        # Unknown template ID MUST remain UNMAPPED (zero title/regex guessing)
        self.assertIsNone(match_nuclei_dast_verified_cwe("custom-unknown-sqli-looking-id"))
        unknown_norm = normalize_vulnerability({
            "id": "custom-unknown-sqli-looking-id",
            "template_id": "custom-unknown-sqli-looking-id",
            "source": "nuclei",
            "title": "Possible SQL Injection Pattern",
            "severity": "HIGH",
            "url": "https://example.org/q",
        }, db=self.db)
        self.assertIsNone(unknown_norm["cwe_id"])
        self.assertEqual(unknown_norm["cwe_status"], "UNMAPPED")

    def test_30_nvd_allowed_with_review_cve_2024_2961_and_epss_metadata(self):
        from core.cwe_owasp_kb import verify_allowed_with_review_context

        # Contextual synonym corroboration: "overflow" + "overwrite" matches CWE-787
        desc_2961 = (
            "The iconv() function in the GNU C Library versions 2.39 and older may overflow "
            "the output buffer passed to it by up to 4 bytes when converting strings to the "
            "ISO-2022-CN-EXT character set, which may be used to crash an application or overwrite "
            "a neighbouring variable."
        )
        ok, reason = verify_allowed_with_review_context("CWE-787", context_text=desc_2961)
        self.assertTrue(ok)
        self.assertIn("overflow", reason)
        self.assertIn("overwrite", reason)

        # Direct upstream NVD Allowed-with-Review CWE without literal token match still accepted
        # with explicit analyst context-review advisory; Prohibited CWE-16 remains blocked!
        pol_adv = evaluate_cwe_mapping_policy(
            ["CWE-787"],
            mapping_source="nist_nvd_v2",
            trust_allowed_with_review=True,
            context_text="Memory safety issue in library version 1.0.",
            mapping_method="official_cve_catalog",
        )
        self.assertEqual(pol_adv["cwe_id"], "CWE-787")
        self.assertEqual(pol_adv["cwe_status"], "VERIFIED")
        self.assertTrue(pol_adv["cwe_assessments"][0].get("requires_analyst_review"))
        self.assertTrue(any("advisory" in n.lower() for n in pol_adv["cwe_review_notes"]))

        pol_proh = evaluate_cwe_mapping_policy(
            ["CWE-16"],
            mapping_source="nist_nvd_v2",
            trust_allowed_with_review=True,
            context_text="Configuration issue in server.",
        )
        self.assertIsNone(pol_proh["cwe_id"])
        self.assertEqual(pol_proh["cwe_status"], "PROHIBITED")

        # Enriching CVE-2024-2961 with EPSS updates BOTH CVE catalog AND enrichment_sync_metadata['first_epss']
        nvd_2961 = parse_nvd_cve_item({
            "id": "CVE-2024-2961",
            "vulnStatus": "Undergoing Analysis",
            "descriptions": [{"lang": "en", "value": desc_2961}],
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:H",
                        "baseScore": 7.3,
                        "baseSeverity": "HIGH",
                    },
                }],
            },
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-787"}]}],
        })
        epss_stub = {
            "CVE-2024-2961": {
                "epss_score": 0.8833,
                "epss_percentile": 0.9942,
                "epss_date": "2026-12-25",
                "source_version": "1.0",
            }
        }
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_2961), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value=epss_stub):
            enrich_cve_batch(self.db, ["CVE-2024-2961"], force_refresh=True)

        cat_2961 = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-2961").one()
        self.assertEqual(cat_2961.cwe_id, "CWE-787")
        self.assertEqual(cat_2961.cwe_status, "VERIFIED")
        self.assertEqual(cat_2961.epss_score, 0.8833)

        epss_meta = self.db.query(EnrichmentSyncMetadata).filter_by(source_name="first_epss").one()
        self.assertEqual(epss_meta.status, "VERIFIED")
        self.assertEqual(epss_meta.source_published_at, "2026-12-25")
        self.assertEqual(epss_meta.record_count, 1)

    def test_31_jsonb_catalog_identity_lookup_admin_rbac_and_models_exports(self):
        import models as root_models
        from core.db_service import get_or_create_catalog_entry

        # Root models.py exports parity with models/__init__.py
        for name in ("FindingCVELink", "CWEDefinition", "CISAKEVEntry", "EnrichmentSyncMetadata"):
            self.assertTrue(hasattr(root_models, name), msg=f"models.py missing {name}")

        # Repeated get_or_create_catalog_entry hits exact same non-CVE row via PG JSONB query
        vuln_a = {
            "id": "sqli-error-based",
            "template_id": "sqli-error-based",
            "source": "nuclei",
            "title": "Error based SQL Injection",
            "severity": "CRITICAL",
            "url": "https://example.org/item?id=1",
        }
        vuln_b = {
            "id": "reflected-xss",
            "template_id": "reflected-xss",
            "source": "nuclei",
            "title": "Reflected Cross-Site Scripting",
            "severity": "MEDIUM",
            "url": "https://example.org/search?q=1",
        }
        cat_a1 = get_or_create_catalog_entry(self.db, vuln_a)
        cat_a2 = get_or_create_catalog_entry(self.db, vuln_a)
        cat_b = get_or_create_catalog_entry(self.db, vuln_b)
        self.assertEqual(cat_a1.id, cat_a2.id)
        self.assertNotEqual(cat_a1.id, cat_b.id)
        self.assertEqual(cat_a1.cwe_id, "CWE-89")
        self.assertEqual(cat_b.cwe_id, "CWE-79")

        # Admin RBAC on all enrichment management endpoints
        admin_u = User(username="adm_p5", email="adm_p5@yemscan.ye", hashed_password=get_password_hash("AdminP@ss2026!"), role=UserRole.admin.value, is_active=True)
        user_u = User(username="usr_p5", email="usr_p5@yemscan.ye", hashed_password=get_password_hash("UserP@ss2026!"), role=UserRole.user.value, is_active=True)
        self.db.add_all([admin_u, user_u])
        self.db.commit()
        h_adm = self._session_headers(admin_u)
        h_usr = self._session_headers(user_u)
        client = TestClient(app)

        for ep in (
            "/api/enrichment/sync-kev",
            "/api/enrichment/sync-epss",
            "/api/enrichment/check-cwe-version",
            "/api/enrichment/sync-cwe-owasp",
        ):
            client.cookies.clear()
            self.assertEqual(client.post(ep).status_code, 401, msg=f"Expected 401 anon on {ep}")
            self.assertEqual(client.post(ep, headers=h_usr).status_code, 403, msg=f"Expected 403 user on {ep}")

        with patch("core.enrichment_service.check_mitre_cwe_release_version", return_value={"status": "VERIFIED", "local_version": "4.21", "upstream_version": "4.21", "update_available": False}):
            r_adm = client.post("/api/enrichment/check-cwe-version", headers=h_adm)
            self.assertEqual(r_adm.status_code, 200)
            self.assertEqual(r_adm.json()["status"], "VERIFIED")

        # Verify serializer exposes canonical cisa_kev_* fields expected by frontend
        cat_kev = VulnerabilityCatalog(
            cve_id="CVE-2024-9988",
            title="Test KEV CVE",
            is_cisa_kev=True,
            kev_status="VERIFIED",
            cisa_kev_date_added="2024-05-01",
            cisa_kev_due_date="2024-05-22",
            cisa_ransomware_use="Known",
            enrichment_status="VERIFIED",
        )
        self.db.add(cat_kev)
        self.db.flush()
        f_kev = VulnerabilityFindings(
            scan_id="scan_kev_ser",
            catalog_id=cat_kev.id,
            affected_url="https://example.org/",
            severity="high",
            scanner_severity="HIGH",
            effective_severity="HIGH",
            source="nuclei",
            raw_output={"title": "Test KEV CVE"},
        )
        ser_kev = _serialize_finding_with_catalog(f_kev, cat_kev, db=self.db)
        self.assertTrue(ser_kev["is_cisa_kev"])
        self.assertEqual(ser_kev["cisa_kev_date_added"], "2024-05-01")
        self.assertEqual(ser_kev["cisa_kev_due_date"], "2024-05-22")
        self.assertEqual(ser_kev["cisa_ransomware_use"], "Known")

    def test_32_cwe_kb_ensure_official_dataset_fresh_reloads_on_disk_change(self):
        from pathlib import Path
        import core.cwe_owasp_kb as cwe_kb
        from core.fs_utils import atomic_write_json

        tmp_dir = tempfile.mkdtemp(prefix="yemenscan_cwe_fresh_")
        orig_data_file = cwe_kb._DATA_FILE
        orig_version = cwe_kb.CWE_CONTENT_VERSION
        try:
            tmp_json = Path(tmp_dir) / "mitre_cwe_owasp_official.json"
            raw = json.loads(orig_data_file.read_text(encoding="utf-8"))
            tmp_json.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")

            cwe_kb._DATA_FILE = tmp_json
            cwe_kb.reload_official_dataset()
            self.assertFalse(cwe_kb.ensure_official_dataset_fresh())

            # Simulate atomic worker replacement with updated metadata version
            updated = dict(raw)
            updated_meta = dict(raw.get("metadata") or {})
            updated_meta["cwe_content_version"] = "4.99-test"
            updated["metadata"] = updated_meta
            atomic_write_json(tmp_json, updated, indent=2, ensure_ascii=False)

            self.assertTrue(cwe_kb.ensure_official_dataset_fresh())
            self.assertEqual(cwe_kb.CWE_CONTENT_VERSION, "4.99-test")
            self.assertFalse(cwe_kb.ensure_official_dataset_fresh())
        finally:
            cwe_kb._DATA_FILE = orig_data_file
            cwe_kb.reload_official_dataset()
            self.assertEqual(cwe_kb.CWE_CONTENT_VERSION, orig_version)
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_33_sync_cwe_owasp_endpoint_async_mode_schedules_celery(self):
        from types import SimpleNamespace

        admin_u = User(
            username="adm_cwe_async",
            email="adm_cwe_async@yemscan.ye",
            hashed_password=get_password_hash("AdminP@ss2026!"),
            role=UserRole.admin.value,
            is_active=True,
        )
        self.db.add(admin_u)
        self.db.commit()
        h_adm = self._session_headers(admin_u)
        client = TestClient(app)

        dummy_task = SimpleNamespace(id="task-cwe-async-123")
        with patch("core.celery_app.is_celery_broker_reachable", return_value=True), \
             patch("core.tasks.celery_sync_cwe_owasp.apply_async", return_value=dummy_task) as mock_apply:
            res = client.post("/api/enrichment/sync-cwe-owasp?async_mode=true", headers=h_adm)
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertEqual(body["status"], "scheduled")
            self.assertEqual(body["mode"], "celery")
            self.assertEqual(body["task_id"], "task-cwe-async-123")
            self.assertTrue(bool(body.get("message")))
            mock_apply.assert_called_once_with(ignore_result=True)

        # Fallback to synchronous execution when Celery broker is unreachable
        sync_stub = {"status": "VERIFIED", "cwe_version": "4.21", "weaknesses_synced": 330}
        with patch("core.celery_app.is_celery_broker_reachable", return_value=False), \
             patch("core.enrichment_service.sync_official_cwe_owasp_dataset", return_value=sync_stub) as mock_sync:
            res_fb = client.post("/api/enrichment/sync-cwe-owasp?async_mode=true", headers=h_adm)
            self.assertEqual(res_fb.status_code, 200)
            body_fb = res_fb.json()
            self.assertEqual(body_fb["status"], "VERIFIED")
            self.assertEqual(body_fb["mode"], "synchronous")
            self.assertEqual(body_fb["weaknesses_synced"], 330)
            mock_sync.assert_called_once()

    def test_34_mitre_cwe_resilient_get_retries_ssl_eof_and_splits_categories(self):
        from pathlib import Path
        from types import SimpleNamespace
        import requests
        import core.cwe_owasp_kb as cwe_kb
        from core.enrichment_service import sync_official_cwe_owasp_dataset
        from core.threat_intel_client import resilient_get

        # 1) resilient_get retries transient SSLEOFError and succeeds on 3rd attempt
        call_count = {"n": 0}

        class _DummySession:
            def __init__(self):
                self.adapters = {"https://": SimpleNamespace(close=lambda: None)}

            def get(self, url, headers=None, timeout=30):
                call_count["n"] += 1
                if call_count["n"] < 3:
                    raise requests.exceptions.SSLError("UNEXPECTED_EOF_WHILE_READING")
                return SimpleNamespace(status_code=200, text="ok", json=lambda: {"ok": True})

        with patch("core.threat_intel_client.time.sleep") as mock_sleep:
            resp = resilient_get("https://cwe-api.mitre.org/api/v1/cwe/version", session=_DummySession())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(call_count["n"], 3)
        self.assertEqual(mock_sleep.call_count, 2)

        # 2) sync_official_cwe_owasp_dataset separates Categories from Weaknesses in batches
        tmp_dir = tempfile.mkdtemp(prefix="yemenscan_cwe_split_")
        orig_data_file = cwe_kb._DATA_FILE
        orig_ver = cwe_kb.CWE_CONTENT_VERSION
        requested_urls = []
        try:
            raw = json.loads(orig_data_file.read_text(encoding="utf-8"))
            tmp_json = Path(tmp_dir) / "mitre_cwe_owasp_official.json"
            tmp_json.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
            cwe_kb._DATA_FILE = tmp_json
            cwe_kb.reload_official_dataset()

            known_cats = {
                k for k, v in (raw.get("weaknesses") or {}).items()
                if str(v.get("abstraction") or "").strip().lower() == "category"
            }
            self.assertIn("CWE-16", known_cats)

            # Build fake OWASP markdown containing the exact real CWE lists from raw
            owasp_2025_md = {
                v["source_url"]: "## List of Mapped CWEs\n" + "\n".join(f"- {c}" for c in v["cwes"])
                for v in (raw.get("owasp_2025_categories") or {}).values()
            }
            owasp_2021_md = {
                v["source_url"]: "## List of Mapped CWEs\n" + "\n".join(f"- {c}" for c in v["cwes"])
                for v in (raw.get("owasp_2021_categories") or {}).values()
            }
            owasp_api_md = {
                v["source_url"]: "### External\n" + "\n".join(f"- {c}" for c in v["cwes"])
                for v in (raw.get("owasp_api_2023_categories") or {}).values()
            }
            all_md = {**owasp_2025_md, **owasp_2021_md, **owasp_api_md}

            class _FakeResp:
                def __init__(self, status_code=200, text="", data=None):
                    self.status_code = status_code
                    self.text = text
                    self._data = data or {}

                def raise_for_status(self):
                    if self.status_code >= 400:
                        raise requests.HTTPError(f"HTTP {self.status_code}")

                def json(self):
                    return self._data

            def _fake_get(url, headers=None, timeout=30, session=None):
                requested_urls.append(url)
                if url in all_md:
                    return _FakeResp(200, text=all_md[url])
                if "/cwe/weakness/" in url:
                    nums = [n for n in url.rsplit("/", 1)[1].split(",") if n]
                    # Assert NO known Category ID is ever mixed into a /weakness/ batch!
                    for n in nums:
                        self.assertNotIn(f"CWE-{n}", known_cats, msg=f"Category CWE-{n} leaked into weakness batch {url}")
                    return _FakeResp(200, data={
                        "Weaknesses": [
                            {
                                "ID": int(n),
                                "Name": f"Weakness {n}",
                                "Abstraction": "Base",
                                "Status": "Stable",
                                "Description": f"Desc {n}",
                                "MappingNotes": {"Usage": "Allowed"},
                            }
                            for n in nums
                        ]
                    })
                if "/cwe/category/" in url:
                    nums = [n for n in url.rsplit("/", 1)[1].split(",") if n]
                    return _FakeResp(200, data={
                        "Categories": [
                            {
                                "ID": int(n),
                                "Name": f"Category {n}",
                                "Summary": f"Cat {n}",
                                "Status": "Incomplete",
                                "MappingNotes": {"Usage": "Prohibited"},
                            }
                            for n in nums
                        ]
                    })
                return _FakeResp(404, text="not found")

            with patch("core.enrichment_service.fetch_mitre_cwe_version", return_value={"content_version": "4.22", "content_date": "2026-12-16"}), \
                 patch("core.enrichment_service.resilient_get", side_effect=_fake_get), \
                 patch("core.enrichment_service.fetch_mitre_cwe", return_value=None):
                res = sync_official_cwe_owasp_dataset(self.db)

            self.assertEqual(res["status"], "VERIFIED")
            self.assertEqual(res["cwe_version"], "4.22")
            self.assertTrue(any("/cwe/category/" in u for u in requested_urls))
            self.assertTrue(any("/cwe/weakness/" in u for u in requested_urls))
            cat_batches = [u for u in requested_urls if "/cwe/category/" in u]
            weak_batches = [u for u in requested_urls if "/cwe/weakness/" in u]
            # Batching keeps total MITRE API calls tiny (~14 weakness batches + 1 category batch)
            self.assertLessEqual(len(weak_batches) + len(cat_batches), 20)
        finally:
            cwe_kb._DATA_FILE = orig_data_file
            cwe_kb.reload_official_dataset()
            self.assertEqual(cwe_kb.CWE_CONTENT_VERSION, orig_ver)
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
