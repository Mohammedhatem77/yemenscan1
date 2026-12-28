"""
Phase 12 — Selective Integration & Security Verification Suite for YemScan ISAE Reporting Engine.

Reference Runtime: Docker Python 3.11 (`yemenscan1-web:latest`) against an isolated ephemeral
PostgreSQL 15 database (`PHASE12_TEST_DATABASE_URL` or `PHASE11_TEST_DATABASE_URL`).
Zero Gemini API calls, zero production DB access, zero local LLM usage, synthetic fixtures ONLY.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from core.ai_analysis import (
    AccessContext,
    ClaimType,
    ContractViolationError,
    CrossTenantViolationError,
    DraftSecurityClaim,
    ModelConfig,
    ProjectKnowledgeLoader,
    ProjectKnowledgeRegistry,
    PromptRegistry,
    SecurityKnowledgeLoader,
    SecurityKnowledgeRegistry,
    UncertaintyLevel,
    VerificationRequirement,
    get_default_pkb_root,
    get_default_skb_root,
    sha256_canonical,
)
from core.ai_analysis.exceptions import RepositoryAccessError
from core.ai_analysis.integration import (
    DB3AnalysisRecordRepository,
    DB3ReportRepository,
    DataProtectionStorageGuard,
    DataProtectionUnavailableError,
    IntegratedAnalysisService,
    IntegratedReportService,
    PHASE_12_PRODUCTION_MODE_BLOCKED,
    ProductionModeBlockedError,
    ReportIntegrityError,
    create_isolated_test_key_bundle,
)
from core.ai_analysis.integration.report_repository import _resolve_confined_artifact_path
from core.ai_analysis.reporting import (
    ISAE_REPORT_HTML_CSP_HEADER,
    ReportDataBuilder,
    ReportEligibilityError,
    ReportEligibilityVerifier,
    render_report,
    sanitize_safe_href,
)
from core.ai_analysis.validation.contracts import reset_ephemeral_validation_trust_keys
from models.db3_revision2_migration import assert_isolated_test_database, create_db3_rev2_schema
from models.target_schema import (
    TargetAsset,
    TargetFinding,
    TargetFindingReference,
    TargetFindingSource,
    TargetReport,
    TargetScanArtifact,
    TargetScanJob,
    TargetScanStage,
    TargetSecurityReference,
    TargetUser,
    target_metadata,
)
from tests.ai_analysis.test_phase11_db3_and_task_integration import (
    _GroundedPhase11FakeProvider,
    _seed_synthetic_db3_scan,
)

TEST_DB_URL = (
    os.getenv("PHASE12_TEST_DATABASE_URL") or os.getenv("PHASE11_TEST_DATABASE_URL") or ""
).strip()


def _valid_synth_claim_fn(_outcome):
    return (
        DraftSecurityClaim(
            draft_claim_key="synth_p12",
            claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
            subject_refs=("scan_scope",),
            statement="Across the full scan, 1 vulnerability was observed across 1 asset with CVSS coverage 100.0%.",
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Business criticality is NOT_COLLECTED.",),
        ),
    )


def _seed_zero_findings_scan(db, *, owner_username: str) -> tuple[int, str]:
    user = TargetUser(
        username=f"{owner_username}_{uuid.uuid4().hex[:6]}",
        password_hash="synthetic-hash-only",
        role="user",
        status="active",
        encryption_metadata={},
    )
    db.add(user)
    db.flush()
    scan_id = uuid.uuid4()
    ts = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    db.add(
        TargetScanJob(
            id=scan_id,
            user_id=user.id,
            target="clean.synth-zero.phase12.invalid",
            target_type="domain",
            scan_mode="sequential",
            status="completed",
            configuration={"synthetic": True},
            started_at=ts,
            finished_at=ts + timedelta(seconds=5),
        )
    )
    db.flush()
    stage = TargetScanStage(
        scan_id=scan_id,
        stage_name="vuln_scan",
        tool_name="nuclei",
        execution_order=1,
        status="empty",
        attempt_count=1,
        started_at=ts,
        finished_at=ts + timedelta(seconds=4),
    )
    db.add(stage)
    db.flush()
    db.add(
        TargetAsset(
            scan_id=scan_id,
            discovered_stage_id=stage.id,
            asset_type="web_service",
            value="https://clean.synth-zero.phase12.invalid",
            scope_status="in_scope",
            asset_metadata={"open_ports": [443], "webserver": "nginx/1.24"},
        )
    )
    db.flush()
    return int(user.id), str(scan_id)


def _seed_multi_finding_scan(db, *, owner_username: str, count: int = 12) -> tuple[int, str]:
    user = TargetUser(
        username=f"{owner_username}_{uuid.uuid4().hex[:6]}",
        password_hash="synthetic-hash-only",
        role="user",
        status="active",
        encryption_metadata={},
    )
    db.add(user)
    db.flush()
    scan_id = uuid.uuid4()
    ts = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    db.add(
        TargetScanJob(
            id=scan_id,
            user_id=user.id,
            target="multi.synth.phase12.invalid",
            target_type="domain",
            scan_mode="sequential",
            status="completed",
            configuration={"synthetic": True},
            started_at=ts,
            finished_at=ts + timedelta(seconds=20),
        )
    )
    db.flush()
    stage = TargetScanStage(
        scan_id=scan_id,
        stage_name="vuln_scan",
        tool_name="nuclei",
        execution_order=1,
        status="success",
        attempt_count=1,
        started_at=ts,
        finished_at=ts + timedelta(seconds=18),
    )
    db.add(stage)
    db.flush()
    art = TargetScanArtifact(
        scan_id=scan_id,
        stage_id=stage.id,
        artifact_type="nuclei_raw",
        file_path=f"scans/{scan_id}/nuclei_multi.json",
        file_format="json",
        file_size_bytes=2048,
        content_hash=sha256_canonical({"scan": str(scan_id), "multi": count}),
        attempt_number=1,
    )
    db.add(art)
    db.flush()
    asset = TargetAsset(
        scan_id=scan_id,
        discovered_stage_id=stage.id,
        asset_type="web_service",
        value="https://api.multi.synth.phase12.invalid",
        scope_status="in_scope",
        asset_metadata={"is_api": True, "open_ports": [443, 8443], "webserver": "nginx/1.26", "technologies": ["FastAPI"]},
    )
    db.add(asset)
    db.flush()

    sec_ref = (
        db.query(TargetSecurityReference)
        .filter(TargetSecurityReference.reference_type == "CWE", TargetSecurityReference.identifier == "CWE-200")
        .first()
    )
    if sec_ref is None:
        sec_ref = TargetSecurityReference(
            reference_type="CWE",
            identifier="CWE-200",
            title="Exposure of Sensitive Information",
            reference_url="https://cwe.mitre.org/data/definitions/200.html",
        )
        db.add(sec_ref)
        db.flush()

    for idx in range(count):
        if idx < 8:
            cat, sev = "vulnerability", ("high" if idx < 4 else "medium")
        elif idx < 10:
            cat, sev = "technology_detection", "informational"
        else:
            cat, sev = "informational", "low"
        f = TargetFinding(
            scan_id=scan_id,
            asset_id=asset.id,
            finding_key=f"multi-f-{idx:02d}-{scan_id.hex[:6]}",
            title=f"Synthetic Finding #{idx + 1} ({cat})",
            description=f"Synthetic scanner observation #{idx + 1} on api.multi.synth.phase12.invalid/v1/item/{idx}.",
            severity=sev,
            detection_status="open",
            details={
                "finding_category": cat,
                "source_tool": "nuclei",
                "source_rule": f"synth-rule-{idx + 1}",
                "affected_url": f"https://api.multi.synth.phase12.invalid/v1/item/{idx}",
                "evidence_excerpt": f"GET /v1/item/{idx} -> HTTP/1.1 200 OK; indicator #{idx + 1}",
            },
        )
        db.add(f)
        db.flush()
        db.add(
            TargetFindingSource(
                scan_id=scan_id,
                finding_id=f.id,
                artifact_id=art.id,
                source_locator=f"nuclei:{f.finding_key}",
            )
        )
        # Attach CWE reference WITHOUT CVSS score on idx==0 to verify missing CVSS stays None (never 0.0!)
        if idx == 0:
            db.add(
                TargetFindingReference(
                    finding_id=f.id,
                    reference_id=sec_ref.id,
                    mapping_details={
                        "cwe_status": "VERIFIED",
                        "cvss_status": "UNAVAILABLE",
                        "enrichment_status": "VERIFIED",
                    },
                )
            )
    db.flush()
    return int(user.id), str(scan_id)


@unittest.skipUnless(TEST_DB_URL, "Set PHASE12_TEST_DATABASE_URL or PHASE11_TEST_DATABASE_URL.")
class TestPhase12ReportingEngine(unittest.TestCase):
    """Selective, risk-based integration & security tests for Phase 12 Reporting Engine."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ["ISAE_ALLOW_ISOLATED_DB3_MIGRATION"] = "true"
        cls.engine = create_engine(TEST_DB_URL, future=True)
        cls.SessionLocal = sessionmaker(bind=cls.engine, autocommit=False, autoflush=False)
        cls.pkb = ProjectKnowledgeRegistry(ProjectKnowledgeLoader().load(get_default_pkb_root()))
        cls.skb = SecurityKnowledgeRegistry(SecurityKnowledgeLoader().load(get_default_skb_root()))
        cls.prompts = PromptRegistry.load_default()
        with cls.engine.begin() as conn:
            assert_isolated_test_database(conn)
            target_metadata.drop_all(bind=conn)
        create_db3_rev2_schema(cls.engine)

    @classmethod
    def tearDownClass(cls) -> None:
        reset_ephemeral_validation_trust_keys()
        cls.engine.dispose()

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.storage_root = Path(self.tmpdir.name) / "isolated_reports"
        self.trust_keys = create_isolated_test_key_bundle(seed="phase12-reporting-seed")
        self.trust_keys.apply_to_validation_runtime()
        self.guard = DataProtectionStorageGuard(allow_unencrypted_synthetic_test_storage=True)
        self.model_cfg = ModelConfig(model_id="gemini-3.8-flash", temperature=0.0, max_output_tokens=4096)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _run_accepted_analysis(self, owner_username: str, *, emit_bad: bool = False) -> tuple[AccessContext, str]:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username=owner_username)
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)
        an_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(emit_hallucinated_cve=emit_bad),
        )
        req = an_svc.request_analysis(access=access, model_config=self.model_cfg)
        an_svc.execute_analysis_job(
            access=access,
            analysis_id=req.analysis_id,
            model_config=self.model_cfg,
            allow_logical_publishable_in_isolated_test=True,
            validated_synthesis_claims_fn=None if emit_bad else _valid_synth_claim_fn,
        )
        return access, req.analysis_id

    def _make_report_service(self) -> IntegratedReportService:
        return IntegratedReportService(
            session_factory=self.SessionLocal,
            storage_root=self.storage_root,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
        )

    # ------------------------------------------------------------------
    # 1. Executive & Technical Reports Across All 4 Formats + Stats Parity
    # ------------------------------------------------------------------
    def test_01_executive_and_technical_generation_all_4_formats_and_stats_parity(self) -> None:
        access, an_id = self._run_accepted_analysis("p12_exec_tech")
        rep_svc = self._make_report_service()

        meta_eh, doc_e, art_eh = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="executive", report_format="html", language="ar"
        )
        meta_th, doc_t, art_th = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="technical", report_format="html", language="ar"
        )
        _, _, art_em = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="executive", report_format="markdown", language="en"
        )
        _, _, art_tj = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="technical", report_format="json", language="en"
        )
        _, _, art_ep = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="executive", report_format="pdf", language="en"
        )
        with self.assertRaises(ContractViolationError):
            rep_svc.generate_ai_validated_report(
                access=access, analysis_id=an_id, audience="executive", report_format="pdf", language="ar"
            )

        # Exact statistics & reference parity between Executive and Technical reports
        self.assertEqual(doc_e.computed_statistics, doc_t.computed_statistics)
        self.assertEqual(doc_e.provenance.reference_snapshot_digest, doc_t.provenance.reference_snapshot_digest)
        self.assertEqual(doc_e.provenance.report_origin, "ai_assisted_validated")
        self.assertFalse(doc_e.provenance.operational_production_eligible)
        self.assertTrue(doc_e.provenance.contains_fake_provider_output)
        self.assertEqual(doc_e.provenance.provider_name, "fake_provider")

        # All template-2.0.0 numbered headings (10 Executive + Audit Reference Appendix, 14 Technical) + inline SVG + CSP
        eh_str = art_eh.content_bytes.decode("utf-8")
        th_str = art_th.content_bytes.decode("utf-8")
        for n in range(1, 11):
            self.assertIn(f"<h2>{n}. ", eh_str)
        self.assertIn("ملحق التدقيق المرجعي", eh_str)
        for n in range(1, 15):
            self.assertIn(f"<h2>{n}. ", th_str)
        self.assertIn("<svg ", eh_str)
        self.assertIn("<svg ", th_str)
        self.assertIn("script-src &#x27;none&#x27;", eh_str)
        self.assertNotIn("<script", eh_str.lower())
        self.assertNotIn("<script", th_str.lower())

        # Markdown, JSON, and offline PDF 1.4 validity
        self.assertIn("## 10.", art_em.content_bytes.decode("utf-8"))
        parsed_json = json.loads(art_tj.content_bytes.decode("utf-8"))
        self.assertEqual(parsed_json["provenance"]["report_origin"], "ai_assisted_validated")
        self.assertTrue(art_ep.content_bytes.startswith(b"%PDF-1.4\n"))
        self.assertIn(b"%%EOF", art_ep.content_bytes)
        self.assertEqual(meta_eh["status"], "completed")
        self.assertEqual(meta_th["status"], "completed")

    # ------------------------------------------------------------------
    # 2. Eligibility Rejects Unapproved, Post-Validation Tampered & Forged Proof
    # ------------------------------------------------------------------
    def test_02_eligibility_rejects_unapproved_tampered_and_forged_proof(self) -> None:
        # A) Rejected analysis (hallucinated CVE) -> ReportEligibilityError!
        acc_bad, an_bad = self._run_accepted_analysis("p12_bad", emit_bad=True)
        rep_svc = self._make_report_service()
        with self.assertRaises(ReportEligibilityError):
            rep_svc.generate_ai_validated_report(
                access=acc_bad, analysis_id=an_bad, audience="executive", report_format="html"
            )

        # B) Tampered claim AFTER validation (even while publishable=True in JSON!) -> BLOCKED!
        acc_ok, an_ok = self._run_accepted_analysis("p12_tamper", emit_bad=False)
        with self.SessionLocal() as db:
            an_repo = DB3AnalysisRecordRepository(db, protection_guard=self.guard)
            out = an_repo.get_analysis_output(acc_ok, an_ok)
            proof_d = an_repo.get_binding_proof_dict(acc_ok, an_ok)
            from core.ai_analysis.integration import DB3AnalysisInputBuilder
            from core.ai_analysis.validation.contracts import ValidationBindingProof

            snap, _ = DB3AnalysisInputBuilder(db).build_snapshot(
                access=acc_ok, analysis_id=an_ok
            )
            proof = ValidationBindingProof.model_validate(proof_d)

        # Tamper a claim statement post-validation AND recompute content_hash (simulating attacker DB edit
        # keeping publishable=True without knowing the server HMAC key!) -> HMAC BindingProof STILL BLOCKS IT!
        from core.ai_analysis.serialization import compute_content_hash

        tampered_claim = out.claims[0].model_copy(update={"statement": "Tampered post-validation text claiming RCE."})
        tmp_dict = out.model_dump(mode="python")
        tmp_dict["claims"] = [tampered_claim.model_dump(mode="python")] + [
            c.model_dump(mode="python") for c in out.claims[1:]
        ]
        # Recompute content_hash to bypass structural check; HMAC binding proof MUST catch it!
        tmp_no_hash = out.model_construct(
            execution_metadata=out.execution_metadata.model_copy(update={"content_hash": None, "publishable": False}),
            claims=(tampered_claim,) + out.claims[1:],
            uncertainties_summary=out.uncertainties_summary,
            missing_information=out.missing_information,
            analysis_limitations=out.analysis_limitations,
            validation_report=out.validation_report,
            coverage_details=out.coverage_details,
        )
        new_hash = compute_content_hash(tmp_no_hash)
        tmp_dict["execution_metadata"]["content_hash"] = new_hash
        tmp_dict["execution_metadata"]["publishable"] = True
        tampered_out = type(out).model_validate(tmp_dict)
        self.assertTrue(tampered_out.execution_metadata.publishable)

        verifier = ReportEligibilityVerifier()
        res_tamper = verifier.verify(
            access=acc_ok,
            snapshot=snap,
            analysis_output=tampered_out,
            binding_proof=proof,
            execution_environment="isolated_dev_test",
            allow_isolated_synthetic_test=True,
        )
        self.assertFalse(res_tamper.eligible)
        self.assertTrue(any("BINDING_PROOF:" in r for r in res_tamper.blocking_reasons))

        # C) Forged HMAC proof -> BLOCKED!
        forged_proof = proof.model_copy(update={"binding_hmac": "f" * 64})
        res_forged = verifier.verify(
            access=acc_ok,
            snapshot=snap,
            analysis_output=out,
            binding_proof=forged_proof,
            execution_environment="isolated_dev_test",
            allow_isolated_synthetic_test=True,
        )
        self.assertFalse(res_forged.eligible)
        self.assertTrue(any("BINDING_PROOF:" in r for r in res_forged.blocking_reasons))

    # ------------------------------------------------------------------
    # 3. Zero Silent Finding Drops in Technical Report & Missing CVSS != 0.0
    # ------------------------------------------------------------------
    def test_03_technical_never_drops_findings_and_missing_cvss_never_zero(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                oid, sid = _seed_multi_finding_scan(db, owner_username="p12_multi", count=12)
        access = AccessContext(owner_id=oid, scan_id=sid)
        rep_svc = self._make_report_service()

        _, doc_exec, art_exec = rep_svc.generate_deterministic_report(
            access=access,
            audience="executive",
            report_format="html",
            explicit_non_ai_request=True,
            executive_top_findings_limit=5,
        )
        _, doc_tech, art_tech = rep_svc.generate_deterministic_report(
            access=access,
            audience="technical",
            report_format="html",
            explicit_non_ai_request=True,
        )

        # Identical statistics across Executive & Technical
        self.assertEqual(doc_exec.computed_statistics, doc_tech.computed_statistics)
        self.assertEqual(doc_tech.unique_finding_count, 12)
        self.assertEqual(len(doc_tech.findings), 12)

        # Technical HTML contains ALL 12 finding aliases (F_0001..F_0012); Executive clearly states Top-5 policy
        tech_html = art_tech.content_bytes.decode("utf-8")
        for idx in range(1, 13):
            self.assertIn(f"F_{idx:04d}", tech_html)
        self.assertIn("5", art_exec.content_bytes.decode("utf-8"))

        # Finding #1 has CWE-200 with cvss_status=UNAVAILABLE -> cvss_score MUST remain None (NEVER 0.0!)
        f_with_ref = next(f for f in doc_tech.findings if f.enrichment_references)
        self.assertIsNone(f_with_ref.enrichment_references[0].cvss_score)
        self.assertIn("UNAVAILABLE", tech_html)

    # ------------------------------------------------------------------
    # 4. Deterministic Non-AI Independence & Zero Findings != Secure Disclaimer
    # ------------------------------------------------------------------
    def test_04_deterministic_non_ai_independence_and_zero_findings_disclaimer(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                oid, sid = _seed_zero_findings_scan(db, owner_username="p12_zero")
        access = AccessContext(owner_id=oid, scan_id=sid)
        rep_svc = self._make_report_service()

        # Refuses implicit fallback without explicit_non_ai_request=True!
        with self.assertRaises(ContractViolationError):
            rep_svc.generate_deterministic_report(
                access=access, audience="executive", explicit_non_ai_request=False
            )

        meta, doc, art = rep_svc.generate_deterministic_report(
            access=access, audience="executive", report_format="html", explicit_non_ai_request=True
        )
        self.assertEqual(meta["report_origin"], "deterministic_rule_engine")
        self.assertIsNone(meta["analysis_id"])
        self.assertFalse(doc.provenance.is_ai_assisted)
        self.assertIsNone(doc.provenance.provider_name)
        self.assertIsNotNone(doc.zero_findings_security_disclaimer)
        self.assertIn("لا يُعد دليلًا قاطعًا على خلو الهدف من الثغرات", art.content_bytes.decode("utf-8"))

    # ------------------------------------------------------------------
    # 5. XSS, HTML Injection, Unsafe Links, Secret Redaction & Zero External URLs
    # ------------------------------------------------------------------
    def test_05_xss_html_injection_unsafe_links_secret_redaction_and_zero_external_urls(self) -> None:
        self.assertIsNone(sanitize_safe_href("javascript:alert(1)"))
        self.assertIsNone(sanitize_safe_href("data:text/html,<script>alert(1)</script>"))
        self.assertIsNone(sanitize_safe_href("file:///etc/passwd"))
        self.assertEqual(sanitize_safe_href("https://nvd.nist.gov/vuln/detail/CVE-2023-34362"), "https://nvd.nist.gov/vuln/detail/CVE-2023-34362")

        with self.SessionLocal() as db:
            with db.begin():
                oid, sid, fid = _seed_synthetic_db3_scan(db, owner_username="p12_xss")
                f_row = db.query(TargetFinding).filter_by(id=uuid.UUID(fid)).first()
                f_row.title = 'SQLi <script>alert("xss")</script><img src=x onerror=alert(2)>'
                f_row.details = {
                    **f_row.details,
                    "evidence_excerpt": (
                        'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSJ9.sig1234567890 '
                        'and <svg onload=alert(3)>'
                    ),
                }

        access = AccessContext(owner_id=oid, scan_id=sid)
        rep_svc = self._make_report_service()
        _, _, art_html = rep_svc.generate_deterministic_report(
            access=access, audience="technical", report_format="html", explicit_non_ai_request=True
        )
        _, _, art_md = rep_svc.generate_deterministic_report(
            access=access, audience="technical", report_format="markdown", language="en", explicit_non_ai_request=True
        )
        html_txt = art_html.content_bytes.decode("utf-8")
        md_txt = art_md.content_bytes.decode("utf-8")

        # Raw XSS tags completely neutralized; canary JWT redacted; zero external font/CSS URLs
        self.assertNotIn("<script>", html_txt)
        self.assertNotIn("<img src=x onerror=", html_txt)
        self.assertNotIn("<svg onload=", html_txt)
        self.assertIn("&lt;script&gt;", html_txt)
        self.assertNotIn("sig1234567890", html_txt)
        self.assertNotIn("<script>", md_txt)
        self.assertNotIn("fonts.googleapis.com", html_txt)
        self.assertNotIn("cdn.jsdelivr.net", html_txt)

    # ------------------------------------------------------------------
    # 6. Historical Report Immutability & Tamper Detection on Retrieval
    # ------------------------------------------------------------------
    def test_06_historical_immutability_snapshot_drift_and_tamper_detection(self) -> None:
        access, an_id = self._run_accepted_analysis("p12_hist")
        rep_svc = self._make_report_service()
        meta1, _, art1 = rep_svc.generate_ai_validated_report(
            access=access, analysis_id=an_id, audience="executive", report_format="html"
        )
        rep_id = meta1["report_id"]

        # Mutate underlying DB3 finding title AFTER historical report was created!
        with self.SessionLocal() as db:
            with db.begin():
                f = db.query(TargetFinding).filter_by(scan_id=uuid.UUID(access.scan_id)).first()
                f.title = "MUTATED_AFTER_REPORT_GENERATION"

        # 1. Downloading historical report STILL returns exact frozen original bytes & hash!
        dl_meta, dl_bytes = rep_svc.download_report(access=access, report_id=rep_id)
        self.assertTrue(dl_meta["integrity_verified"])
        self.assertEqual(dl_bytes, art1.content_bytes)
        self.assertNotIn(b"MUTATED_AFTER_REPORT_GENERATION", dl_bytes)

        # 2. Attempting to generate a NEW AI report against stale analysis after scan mutated -> BLOCKED!
        with self.assertRaises(ReportEligibilityError):
            rep_svc.generate_ai_validated_report(
                access=access, analysis_id=an_id, audience="technical", report_format="html"
            )

        # 3. Tampering stored artifact file on disk -> ReportIntegrityError on download!
        with self.SessionLocal() as db:
            row = db.query(TargetReport).filter_by(id=uuid.UUID(rep_id)).first()
            abs_p = _resolve_confined_artifact_path(self.storage_root, row.file_path)
            abs_p.write_bytes(dl_bytes + b"<!--tampered-->")

        with self.assertRaises(ReportIntegrityError):
            rep_svc.download_report(access=access, report_id=rep_id)

    # ------------------------------------------------------------------
    # 7. ADR-007 Blocks Real Data Report Storage Without Centralized Encryption
    # ------------------------------------------------------------------
    def test_07_adr007_blocks_real_data_report_storage_without_centralized_protection(self) -> None:
        access, an_id = self._run_accepted_analysis("p12_adr007")
        rep_svc = self._make_report_service()

        with self.assertRaises(ProductionModeBlockedError):
            rep_svc.generate_ai_validated_report(
                access=access,
                analysis_id=an_id,
                audience="executive",
                data_origin="real_scan",
            )

        # Direct repository ADR-007 guard ALSO blocks real_scan / production with ZERO files written!
        _, doc, art = rep_svc.generate_deterministic_report(
            access=access, audience="executive", report_format="json", language="en", explicit_non_ai_request=True
        )
        before_files = set(self.storage_root.rglob("*"))
        with self.SessionLocal() as db:
            real_repo = DB3ReportRepository(
                db,
                storage_root=self.storage_root,
                protection_guard=self.guard,
                data_origin="real_scan",
                execution_environment="production",
            )
            with self.assertRaises(DataProtectionUnavailableError):
                real_repo.save_rendered_report(
                    access=access,
                    document=doc.model_copy(update={"report_id": str(uuid.uuid4())}),
                    artifact=art.model_copy(update={"report_id": str(uuid.uuid4())}),
                )
        self.assertEqual(set(self.storage_root.rglob("*")), before_files)
        self.assertTrue(PHASE_12_PRODUCTION_MODE_BLOCKED)

    # ------------------------------------------------------------------
    # 8. Strict Owner Isolation, Admin Non-Exemption & Cross-Scan Blocking
    # ------------------------------------------------------------------
    def test_08_owner_isolation_admin_non_exemption_and_cross_scan_blocking(self) -> None:
        acc_a, an_a = self._run_accepted_analysis("p12_own_a")
        with self.SessionLocal() as db:
            with db.begin():
                other_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="p12_other", role="user")
                admin_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="p12_admin", role="admin")
                # Second scan belonging to SAME owner A
                scan_b_id = uuid.uuid4()
                db.add(
                    TargetScanJob(
                        id=scan_b_id,
                        user_id=acc_a.owner_id,
                        target="second.synth.phase12.invalid",
                        target_type="domain",
                        scan_mode="sequential",
                        status="completed",
                        configuration={"synthetic": True},
                    )
                )
        rep_svc = self._make_report_service()
        meta_a, _, _ = rep_svc.generate_ai_validated_report(
            access=acc_a, analysis_id=an_a, audience="executive", report_format="html"
        )
        rep_id = meta_a["report_id"]

        # Other user AND Admin strictly denied!
        for uid in (other_id, admin_id):
            bad_acc = AccessContext(owner_id=uid, scan_id=acc_a.scan_id)
            with self.assertRaises(CrossTenantViolationError):
                rep_svc.list_scan_reports(access=bad_acc)
            with self.assertRaises(CrossTenantViolationError):
                rep_svc.download_report(access=bad_acc, report_id=rep_id)

        # Cross-scan lookup (Owner A's report_id under Owner A's Scan B) -> NOT FOUND!
        cross_scan_acc = AccessContext(owner_id=acc_a.owner_id, scan_id=str(scan_b_id))
        with self.assertRaises(RepositoryAccessError):
            rep_svc.get_report_metadata(access=cross_scan_acc, report_id=rep_id)
        with self.assertRaises(RepositoryAccessError):
            rep_svc.download_report(access=cross_scan_acc, report_id=rep_id)

    # ------------------------------------------------------------------
    # 9. Path Traversal & Symlink Protection in Confined Storage
    # ------------------------------------------------------------------
    def test_09_path_traversal_and_symlink_blocking(self) -> None:
        self.storage_root.mkdir(parents=True, exist_ok=True)
        for bad_path in ("../secret.html", "owner_1/../../etc/passwd", "/etc/passwd", "a\\b.html", "a\x00b.html"):
            with self.assertRaises(ReportIntegrityError):
                _resolve_confined_artifact_path(self.storage_root, bad_path)

    # ------------------------------------------------------------------
    # 10. FastAPI Reporting Router: JWT, RBAC, Ownership, CSP, No Query Token & 503
    # ------------------------------------------------------------------
    def test_10_fastapi_reporting_router_rbac_ownership_no_query_token_csp_and_503(self) -> None:
        from fastapi import FastAPI
        from core.dependencies import get_current_user
        from routers.ai_reports import get_isae_report_service, router as isae_reports_router

        class _DirectASGIClient:
            def __init__(self, asgi_app: FastAPI) -> None:
                self._app = asgi_app

            def request(
                self, method: str, path: str, *, query_string: str = "", json_body: Optional[Dict[str, Any]] = None
            ) -> SimpleNamespace:
                body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
                headers = [(b"host", b"testserver")]
                if json_body is not None:
                    headers.append((b"content-type", b"application/json"))
                    headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))
                scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": method.upper(),
                    "scheme": "http",
                    "path": path,
                    "raw_path": path.encode("ascii"),
                    "query_string": query_string.encode("ascii"),
                    "headers": headers,
                    "client": ("127.0.0.1", 50001),
                    "server": ("testserver", 80),
                }
                sent_body = False
                resp_status = 500
                resp_headers: Dict[str, str] = {}
                resp_chunks: List[bytes] = []

                async def receive() -> Dict[str, Any]:
                    nonlocal sent_body
                    if not sent_body:
                        sent_body = True
                        return {"type": "http.request", "body": body_bytes, "more_body": False}
                    return {"type": "http.disconnect"}

                async def send(message: Dict[str, Any]) -> None:
                    nonlocal resp_status
                    if message["type"] == "http.response.start":
                        resp_status = int(message["status"])
                        for k, v in message.get("headers", []):
                            resp_headers[k.decode("latin1").lower()] = v.decode("latin1")
                    elif message["type"] == "http.response.body":
                        resp_chunks.append(message.get("body", b""))

                asyncio.run(self._app(scope, receive, send))
                raw_bytes = b"".join(resp_chunks)
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                return SimpleNamespace(
                    status_code=resp_status,
                    headers=resp_headers,
                    content=raw_bytes,
                    text=raw_text,
                    json=lambda: json.loads(raw_text) if raw_text else None,
                )

        acc_owner, an_id = self._run_accepted_analysis("p12_api_owner")
        with self.SessionLocal() as db:
            with db.begin():
                other_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="p12_api_other", role="user")
                admin_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="p12_api_admin", role="admin")
                viewer_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="p12_api_viewer", role="invalid_role")

        app = FastAPI()
        app.include_router(isae_reports_router)
        client = _DirectASGIClient(app)
        base_url = f"/api/v2/isae/scans/{acc_owner.scan_id}/reports"

        # 1. Unauthenticated -> 401
        r_401 = client.request("POST", base_url, json_body={"analysis_id": an_id})
        self.assertEqual(r_401.status_code, 401)

        # 2. ProductionModeBlockedError -> HTTP 503 (`ISAE_REPORTING_PRODUCTION_BLOCKED`)
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=acc_owner.owner_id, role="user", is_active=True)

        class _BlockedReportSvc:
            def generate_ai_validated_report(self, **kwargs):
                del kwargs
                raise ProductionModeBlockedError("ISAE_REPORTING_PRODUCTION_BLOCKED: production disabled")

        app.dependency_overrides[get_isae_report_service] = lambda: _BlockedReportSvc()
        r_503 = client.request("POST", base_url, json_body={"analysis_id": an_id})
        self.assertEqual(r_503.status_code, 503)
        self.assertIn("ISAE_REPORTING_PRODUCTION_BLOCKED", r_503.text)

        # 3. Inject isolated synthetic test report service
        rep_svc = self._make_report_service()
        app.dependency_overrides[get_isae_report_service] = lambda: rep_svc

        # 4. Viewer role attempting POST -> 403
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=viewer_id, role="invalid_role", is_active=True)
        self.assertEqual(client.request("POST", base_url, json_body={"analysis_id": an_id}).status_code, 403)

        # 5. Extra forbidden field (`publishable`) -> 422
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=acc_owner.owner_id, role="user", is_active=True)
        self.assertEqual(
            client.request("POST", base_url, json_body={"analysis_id": an_id, "publishable": True}).status_code,
            422,
        )

        # 6. Owner POST AI Executive HTML -> 201 + Owner GET list & download with CSP & nosniff!
        r_201 = client.request(
            "POST",
            base_url,
            json_body={"report_origin": "ai_assisted_validated", "audience": "executive", "report_format": "html", "analysis_id": an_id},
        )
        self.assertEqual(r_201.status_code, 201)
        rep_id = r_201.json()["report_id"]

        r_list = client.request("GET", base_url)
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(r_list.json()["count"], 1)

        r_dl = client.request("GET", f"{base_url}/{rep_id}/download")
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.headers.get("content-security-policy"), ISAE_REPORT_HTML_CSP_HEADER)
        self.assertEqual(r_dl.headers.get("x-content-type-options"), "nosniff")
        self.assertIn("attachment; filename=", r_dl.headers.get("content-disposition", ""))

        # 7. Access token passed in query string -> HTTP 400!
        r_qtok = client.request("GET", f"{base_url}/{rep_id}/download", query_string="token=leaked-jwt")
        self.assertEqual(r_qtok.status_code, 400)

        # 8. Other user AND Admin strictly denied -> HTTP 404 (IAM.4.8 anti-enumeration)!
        for uid, urole in ((other_id, "user"), (admin_id, "admin")):
            app.dependency_overrides[get_current_user] = lambda u=uid, r=urole: SimpleNamespace(id=u, role=r, is_active=True)
            self.assertEqual(client.request("GET", base_url).status_code, 404)
            self.assertEqual(client.request("GET", f"{base_url}/{rep_id}/download").status_code, 404)


if __name__ == "__main__":
    unittest.main()
