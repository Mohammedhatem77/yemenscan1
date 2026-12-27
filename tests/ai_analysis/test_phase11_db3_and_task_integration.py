"""
Phase 11 — Database & Task Integration Selective Test Suite (Section 14).

Covers all 10 mandatory risk-based integration areas against an isolated ephemeral PostgreSQL 15
database (`PHASE11_TEST_DATABASE_URL`) using Fake Provider & synthetic data ONLY:
1. DB3 Revision 1 -> Revision 2 migration, synthetic row preservation, CHECK constraints, downgrade
2. Owner isolation & System Administrator non-exemption across all DB3 repositories
3. Atomic active-run deduplication (`uq_ai_analyses_active_run` -> HTTP 409), history, & config hash
4. Transaction-before-dispatch, minimal safe Celery broker payload, & broker failure compensation
5. Celery `at-least-once` redelivery idempotency, cancellation, & production task block
6. Checkpoints (all 9 bindings + pseudonymizer loss invalidation) & durable `DB3RepairBudgetRepository`
7. Cross-process operational HMAC keys, `ValidationBindingProof`, `HumanReviewAuthorization`, & atomic nonce replay
8. ADR-007 `DataProtectionStorageGuard`: blocks real data & mock encryption, forbids PseudonymizationMap persistence
9. Full DB3 -> InputBuilder -> Orchestrator -> ValidationGateway -> DB3 E2E with Fake Provider + explicit Deterministic Summary
10. FastAPI router (`routers/ai_analysis.py`): JWT, RBAC, ownership, `extra="forbid"`, HTTP 409, & production HTTP 503 block
"""

from __future__ import annotations

import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from core.ai_analysis import (
    AccessContext,
    AIAnalysisPayload,
    ClaimType,
    ContractViolationError,
    CoverageStatus,
    CrossTenantViolationError,
    DraftSecurityClaim,
    ExecutionMetadata,
    ExecutionStatus,
    FakeAIProvider,
    HumanReviewAuthorizationAuthority,
    HumanReviewDecisionRecord,
    ModelConfig,
    PrivacyAttestationError,
    PrivacyAttestationService,
    ProjectKnowledgeLoader,
    ProjectKnowledgeRegistry,
    PromptRegistry,
    PseudonymizationMap,
    SecurityKnowledgeLoader,
    SecurityKnowledgeRegistry,
    UncertaintyLevel,
    VALIDATION_POLICY_VERSION,
    ValidationDecision,
    VerificationRequirement,
    VersionManifest,
    get_default_pkb_root,
    get_default_prompts_root,
    get_default_skb_root,
    sha256_canonical,
    verify_validation_binding_proof,
)
from core.ai_analysis.integration import (
    ActiveAnalysisConflictError,
    BrokerDispatchError,
    DB3AnalysisInputBuilder,
    DB3AnalysisRecordRepository,
    DB3AttestationNonceStore,
    DB3BatchCheckpointRepository,
    DB3HumanReviewRepository,
    DB3RepairBudgetRepository,
    DataProtectionStorageGuard,
    DataProtectionUnavailableError,
    EnvOperationalTrustKeyProvider,
    ForbiddenPersistenceArtifactError,
    IntegratedAnalysisService,
    PHASE_11_PRODUCTION_MODE_BLOCKED,
    ProductionModeBlockedError,
    ResultNotPublishableError,
    TrustKeyConfigurationError,
    TupleLikeServiceContext,
    assert_safe_celery_broker_message,
    celery_isae_run_security_analysis,
    compute_effective_config_hash,
    create_isolated_test_key_bundle,
    register_isolated_worker_service_factory,
)
from core.ai_analysis.privacy.attestation import _GateApprovalProof
from core.ai_analysis.repositories import BatchCheckpointRecord
from core.ai_analysis.validation.contracts import reset_ephemeral_validation_trust_keys
from models.db3_revision2_migration import (
    assert_isolated_test_database,
    create_db3_rev1_ai_tables_for_migration_test,
    create_db3_rev2_schema,
    downgrade_db3_rev2_to_rev1,
    upgrade_db3_rev1_to_rev2,
)
from models.target_schema import (
    TargetAIAnalysis,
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

TEST_DB_URL = os.getenv("PHASE11_TEST_DATABASE_URL", "").strip()
_FIXED_TS = datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc)


def _seed_synthetic_db3_scan(
    db,
    *,
    owner_username: str = "analyst_a",
    role: str = "user",
) -> Tuple[int, str, str]:
    """Seeds one synthetic DB3 user + scan_job + stage + artifact + asset + finding + NVD CVE-2023-34362 ref."""
    user = db.query(TargetUser).filter(TargetUser.username == owner_username).first()
    if user is None:
        user = TargetUser(
            username=owner_username,
            full_name=f"Synthetic {owner_username}",
            password_hash="synthetic-hash-not-real",
            role=role,
            status="active",
        )
        db.add(user)
        db.flush()

    scan_id = uuid.uuid4()
    scan = TargetScanJob(
        id=scan_id,
        user_id=user.id,
        target="synth-mft.phase11.invalid",
        target_type="domain",
        scan_mode="sequential",
        status="completed",
        configuration={"synthetic": True},
        started_at=_FIXED_TS,
        finished_at=_FIXED_TS + timedelta(seconds=12),
    )
    db.add(scan)
    db.flush()

    stage = TargetScanStage(
        scan_id=scan_id,
        stage_name="vuln_scan",
        tool_name="nuclei",
        execution_order=1,
        status="success",
        attempt_count=1,
        started_at=_FIXED_TS,
        finished_at=_FIXED_TS + timedelta(seconds=10),
    )
    db.add(stage)
    db.flush()

    artifact = TargetScanArtifact(
        scan_id=scan_id,
        stage_id=stage.id,
        artifact_type="nuclei_raw",
        file_path=f"scans/{scan_id}/nuclei.json",
        file_format="json",
        file_size_bytes=512,
        content_hash=sha256_canonical({"scan": str(scan_id), "art": "nuclei"}),
        attempt_number=1,
    )
    db.add(artifact)
    db.flush()

    asset = TargetAsset(
        scan_id=scan_id,
        discovered_stage_id=stage.id,
        asset_type="web_service",
        value="https://app.synth-mft.phase11.invalid",
        scope_status="in_scope",
        asset_metadata={
            "is_api": False,
            "open_ports": [443],
            "status_code": 200,
            "webserver": "IIS/10.0",
            "technologies": ["Progress MOVEit Transfer"],
        },
    )
    db.add(asset)
    db.flush()

    finding = TargetFinding(
        scan_id=scan_id,
        asset_id=asset.id,
        finding_key=f"moveit-sqli-{scan_id.hex[:8]}",
        title="SQL Injection Indicator on Progress MOVEit Transfer (CVE-2023-34362)",
        description="Nuclei matched SQL syntax error indicator on app.synth-mft.phase11.invalid/moveitisapi/moveitisapi.dll.",
        severity="critical",
        detection_status="open",
        details={
            "finding_category": "vulnerability",
            "source_tool": "nuclei",
            "source_rule": "CVE-2023-34362",
            "affected_url": "https://app.synth-mft.phase11.invalid/moveitisapi/moveitisapi.dll",
            "evidence_excerpt": (
                "GET https://app.synth-mft.phase11.invalid/moveitisapi/moveitisapi.dll?q=1' -> HTTP/1.1 200 OK; "
                "SQL syntax error indicator observed in MOVEit Transfer query handler (CWE-89, CVE-2023-34362)."
            ),
            "severity_source": "nvd_cvss_v31",
            "scanner_severity": "critical",
        },
    )
    db.add(finding)
    db.flush()

    source = TargetFindingSource(
        scan_id=scan_id,
        finding_id=finding.id,
        artifact_id=artifact.id,
        source_locator=f"nuclei:{finding.finding_key}",
    )
    db.add(source)

    # NVD-verified CVE-2023-34362 + CWE-89 + OWASP A05:2025 references (never altered by ISAE!)
    ref_specs = [
        ("CVE", "CVE-2023-34362", "https://nvd.nist.gov/vuln/detail/CVE-2023-34362"),
        ("CWE", "CWE-89", "https://cwe.mitre.org/data/definitions/89.html"),
        ("OWASP_2025", "A05:2025", "https://owasp.org/Top10/"),
    ]
    for rtype, ident, url in ref_specs:
        sec_ref = (
            db.query(TargetSecurityReference)
            .filter(TargetSecurityReference.reference_type == rtype, TargetSecurityReference.identifier == ident)
            .first()
        )
        if sec_ref is None:
            sec_ref = TargetSecurityReference(
                reference_type=rtype,
                identifier=ident,
                title=f"Official {ident}",
                reference_url=url,
            )
            db.add(sec_ref)
            db.flush()
        db.add(
            TargetFindingReference(
                finding_id=finding.id,
                reference_id=sec_ref.id,
                mapping_details={
                    "cve_status": "VERIFIED",
                    "cwe_status": "VERIFIED",
                    "cvss_score": 9.8,
                    "cvss_version": "3.1",
                    "cvss_severity": "CRITICAL",
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "cvss_source": "NVD",
                    "cvss_source_type": "Primary",
                    "cvss_status": "VERIFIED",
                    "is_cisa_kev": True,
                    "kev_status": "VERIFIED",
                    "epss_status": "NOT_APPLICABLE",
                    "owasp_status": "VERIFIED",
                    "enrichment_status": "VERIFIED",
                },
            )
        )
    db.flush()
    return int(user.id), str(scan_id), str(finding.id)


class _GroundedPhase11FakeProvider(FakeAIProvider):
    """Fake Provider returning strictly grounded claims (or intentionally bad CVE when configured)."""

    def __init__(self, *, emit_hallucinated_cve: bool = False) -> None:
        from core.ai_analysis.providers.config import ProviderRuntimeSettings

        super().__init__(
            settings=ProviderRuntimeSettings(
                provider_name="fake_provider",
                model_id="gemini-3.8-flash",
                execution_mode="isolated_dev_test",
            )
        )
        self._bad = emit_hallucinated_cve
        self.call_count = 0

    def generate_structured(self, prepared, *, access, approval=None, pseudonymization_map=None, execution_mode=None):
        import json

        self.call_count += 1
        req = prepared.gate_approved_request.provider_request
        raw_env = json.loads(req.delimited_user_payload_json)
        ext_dict = raw_env.get("external_payload", raw_env) if isinstance(raw_env, dict) else {}
        findings_list = ext_dict.get("findings") or []
        evidence_list = ext_dict.get("evidence_records") or ext_dict.get("evidence") or []
        claims: List[DraftSecurityClaim] = []
        for idx, fview in enumerate(findings_list):
            falias = fview["finding_alias"]
            ev_refs = tuple(fview.get("evidence_aliases") or ())[:1] or tuple(
                e["evidence_alias"] for e in evidence_list[:1]
            )
            er_refs = tuple(fview.get("enrichment_ref_aliases") or ())[:1]
            if self._bad:
                stmt = f"Finding {falias} SQL error matches fabricated CVE-2025-99999."
            else:
                stmt = (
                    f"Nuclei observed a SQL syntax error indicator on {falias} matching "
                    "CWE-89 (CVE-2023-34362, CVSS v3.1 score 9.8 from NVD); "
                    "verification_status is open and manual verification is required."
                )
            claims.append(
                DraftSecurityClaim(
                    draft_claim_key=f"p11_c_{idx + 1}",
                    claim_type=ClaimType.FINDING_ANALYSIS,
                    subject_refs=(falias,),
                    statement=stmt,
                    evidence_refs=ev_refs,
                    enrichment_refs=er_refs,
                    knowledge_refs=(),
                    uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                    verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                    limitations=("Scanner signal is open; active exploitation is not proven.",),
                )
            )
        payload = AIAnalysisPayload(
            claims=tuple(claims),
            uncertainties_summary=("Business criticality is NOT_COLLECTED.",) if claims else (),
            missing_information=("Manual verification trace.",),
            analysis_limitations=("Isolated synthetic Phase 11 test run.",),
        )
        from core.ai_analysis.contracts.provider import ProviderResponse, TokenUsage
        from core.ai_analysis.providers.base import ProviderGenerationResult

        resp = ProviderResponse(
            request_id=req.request_id,
            provider_name="fake_provider",
            requested_model_id=req.model_config_override.model_id,
            actual_model_id=req.model_config_override.model_id,
            finish_reason="STOP",
            raw_json_text=payload.model_dump_json(),
            token_usage=TokenUsage(prompt_tokens=200, output_tokens=150, total_tokens=350),
            latency_ms=5,
        )
        return ProviderGenerationResult(
            provider_response=resp,
            parsed_payload=payload,
            response_provenance="fake_provider",
        )


@unittest.skipUnless(TEST_DB_URL, "Set PHASE11_TEST_DATABASE_URL to an isolated PostgreSQL 15 database.")
class TestPhase11DB3AndTaskIntegration(unittest.TestCase):
    """Selective, risk-based integration verification for all 10 Phase 11 security & DB3 pillars."""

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
        register_isolated_worker_service_factory(None)
        reset_ephemeral_validation_trust_keys()
        cls.engine.dispose()

    def setUp(self) -> None:
        register_isolated_worker_service_factory(None)
        self.trust_keys = create_isolated_test_key_bundle(seed="phase11-shared-test-seed")
        self.trust_keys.apply_to_validation_runtime()
        self.guard = DataProtectionStorageGuard(allow_unencrypted_synthetic_test_storage=True)
        self.model_cfg = ModelConfig(model_id="gemini-3.8-flash", temperature=0.0, max_output_tokens=4096)

    # ------------------------------------------------------------------
    # 1. DB3 Revision 1 -> Revision 2 Migration, Constraints & Downgrade
    # ------------------------------------------------------------------
    def test_01_db3_rev1_to_rev2_migration_preservation_constraints_and_downgrade(self) -> None:
        # Production DB safety guard must fail closed on `yemenscan_db`
        class _FakeProdConn:
            def execute(self, _stmt):
                class _Res:
                    def scalar(self):
                        return "yemenscan_db"
                return _Res()

        with self.assertRaises(RuntimeError) as prod_err:
            assert_isolated_test_database(_FakeProdConn())  # type: ignore[arg-type]
        self.assertIn("PRODUCTION_MIGRATION_BLOCKED", str(prod_err.exception))

        # Test clean Rev1 -> Rev2 upgrade preserving synthetic rows + downgrade + re-create
        with self.engine.begin() as conn:
            target_metadata.drop_all(bind=conn)
            create_db3_rev1_ai_tables_for_migration_test(conn)

        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="mig_owner")
                legacy_an_id = uuid.uuid4()
                db.execute(
                    text(
                        "INSERT INTO ai_analyses (id, scan_id, model_name, status) "
                        "VALUES (:id, :sid, 'gemini-3.8-flash', 'legacy_done')"
                    ),
                    {"id": legacy_an_id, "sid": uuid.UUID(scan_id)},
                )
                db.execute(
                    text(
                        "INSERT INTO reports (scan_id, analysis_id, report_type, status) "
                        "VALUES (:sid, :aid, 'technical', 'created')"
                    ),
                    {"sid": uuid.UUID(scan_id), "aid": legacy_an_id},
                )

        # Apply Rev1 -> Rev2 upgrade
        with self.engine.begin() as conn:
            upgrade_db3_rev1_to_rev2(conn)

        with self.SessionLocal() as db:
            row = db.query(TargetAIAnalysis).filter(TargetAIAnalysis.id == legacy_an_id).one()
            self.assertEqual(row.status, "failed")  # non-ISAE status normalized safely
            self.assertEqual(row.validation_status, "not_validated")
            self.assertEqual(row.coverage_status, "incomplete")
            self.assertFalse(row.publishable)

            # DB CHECK constraint MUST reject setting publishable=TRUE on unaccepted/incomplete analysis!
            with self.assertRaises(IntegrityError):
                with db.begin_nested():
                    row.publishable = True
                    db.flush()

            # TargetReport supports BOTH `ai_assisted_validated` (existing row) AND `deterministic_rule_engine` (analysis_id=NULL)
            det_rep = TargetReport(
                scan_id=uuid.UUID(scan_id),
                analysis_id=None,
                report_origin="deterministic_rule_engine",
                report_type="deterministic_summary",
                status="created",
            )
            db.add(det_rep)
            db.flush()

            # TargetReport CHECK rejects `ai_assisted_validated` with NULL analysis_id!
            with self.assertRaises(IntegrityError):
                with db.begin_nested():
                    db.add(
                        TargetReport(
                            scan_id=uuid.UUID(scan_id),
                            analysis_id=None,
                            report_origin="ai_assisted_validated",
                            report_type="executive",
                            status="created",
                        )
                    )
                    db.flush()
            db.rollback()

        # Verify downgrade & clean restore to Rev2 for remaining tests
        with self.engine.begin() as conn:
            downgrade_db3_rev2_to_rev1(conn)
            upgrade_db3_rev1_to_rev2(conn)

    # ------------------------------------------------------------------
    # 2. Owner Isolation & Admin Non-Exemption Across All Repositories
    # ------------------------------------------------------------------
    def test_02_owner_isolation_and_admin_non_exemption(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_a, scan_a, _ = _seed_synthetic_db3_scan(db, owner_username="iso_owner_a", role="user")
                owner_b, _, _ = _seed_synthetic_db3_scan(db, owner_username="iso_owner_b", role="user")
                admin_c, _, _ = _seed_synthetic_db3_scan(db, owner_username="iso_admin_c", role="admin")

        acc_a = AccessContext(owner_id=owner_a, scan_id=scan_a)
        acc_b = AccessContext(owner_id=owner_b, scan_id=scan_a)
        acc_admin = AccessContext(owner_id=admin_c, scan_id=scan_a)

        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
        )
        receipt = svc.request_analysis(access=acc_a, model_config=self.model_cfg)

        # Neither User B nor System Administrator C can read, list, cancel, or inspect User A's scan/analysis!
        for foreign_acc in (acc_b, acc_admin):
            with self.assertRaises(CrossTenantViolationError):
                svc.request_analysis(access=foreign_acc, model_config=self.model_cfg)
            with self.assertRaises(CrossTenantViolationError):
                svc.list_scan_analyses(access=foreign_acc)
            with self.assertRaises(Exception):
                svc.get_analysis_status(access=foreign_acc, analysis_id=receipt.analysis_id)
            with self.assertRaises(Exception):
                svc.request_cancellation(access=foreign_acc, analysis_id=receipt.analysis_id)

    # ------------------------------------------------------------------
    # 3. Atomic Active-Run Deduplication (409), History & Config Hash
    # ------------------------------------------------------------------
    def test_03_atomic_active_run_dedup_history_and_intentional_rerun(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="dedup_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)
        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
        )

        # 1. First request succeeds (`pending`)
        r1 = svc.request_analysis(access=access, model_config=self.model_cfg)

        # 2. Exact duplicate active request hits PostgreSQL `uq_ai_analyses_active_run` -> ActiveAnalysisConflictError!
        with self.assertRaises(ActiveAnalysisConflictError) as conflict:
            svc.request_analysis(access=access, model_config=self.model_cfg)
        self.assertEqual(conflict.exception.active_analysis_id, r1.analysis_id)

        # 3. Different effective config (different temperature -> distinct `effective_config_hash`) allowed cleanly
        r_diff_cfg = svc.request_analysis(
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash", temperature=0.1, max_output_tokens=4096),
        )
        self.assertNotEqual(r_diff_cfg.effective_config_hash, r1.effective_config_hash)

        # 4. After cancelling r1 (terminal), intentional re-run with original config succeeds & preserves history!
        svc.request_cancellation(access=access, analysis_id=r1.analysis_id)
        r2 = svc.request_analysis(access=access, model_config=self.model_cfg)
        self.assertNotEqual(r2.analysis_id, r1.analysis_id)
        history = svc.list_scan_analyses(access=access)
        self.assertEqual(len(history), 3)

    # ------------------------------------------------------------------
    # 4. Transaction-Before-Dispatch & Broker Failure Compensation
    # ------------------------------------------------------------------
    def test_04_transaction_before_dispatch_safe_broker_msg_and_compensation(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="dispatch_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)

        # Broker payload schema guard forbids secrets/evidence/pseudonymization_map!
        for bad_key in ("evidence", "secret", "api_key", "pseudonymization_map", "raw_response"):
            with self.assertRaises(ContractViolationError):
                assert_safe_celery_broker_message(
                    {
                        "analysis_id": "a1",
                        "scan_id": scan_id,
                        "owner_id": owner_id,
                        "execution_environment": "isolated_dev_test",
                        bad_key: "forbidden",
                    }
                )

        # Verify DB row is ALREADY committed on a separate session before dispatch runs!
        seen_committed_in_dispatch = []

        class _CheckingDispatcher:
            def dispatch(self, *, analysis_id, scan_id, owner_id, execution_environment):
                with TestPhase11DB3AndTaskIntegration.SessionLocal() as other_db:
                    row = other_db.query(TargetAIAnalysis).filter(TargetAIAnalysis.id == uuid.UUID(analysis_id)).first()
                    seen_committed_in_dispatch.append(row is not None and row.status == "pending")
                return f"celery-task-{analysis_id[:8]}"

        svc_ok = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
            task_dispatcher=_CheckingDispatcher(),
        )
        r_ok = svc_ok.request_analysis(access=access, model_config=self.model_cfg)
        self.assertEqual(seen_committed_in_dispatch, [True])
        self.assertEqual(r_ok.celery_task_id, f"celery-task-{r_ok.analysis_id[:8]}")
        svc_ok.request_cancellation(access=access, analysis_id=r_ok.analysis_id)

        # Simulate broker failure -> compensating transaction transitions row `pending -> failed` cleanly!
        class _FailingDispatcher:
            def dispatch(self, **kwargs):
                raise ConnectionError("Redis broker unreachable")

        svc_fail = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
            task_dispatcher=_FailingDispatcher(),
        )
        with self.assertRaises(BrokerDispatchError):
            svc_fail.request_analysis(access=access, model_config=self.model_cfg)
        rows = svc_fail.list_scan_analyses(access=access)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertFalse(rows[0]["publishable"])

    # ------------------------------------------------------------------
    # 5. Celery At-Least-Once Redelivery, Cancellation & Production Block
    # ------------------------------------------------------------------
    def test_05_celery_at_least_once_redelivery_cancellation_and_production_block(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="celery_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)
        fake_prov = _GroundedPhase11FakeProvider()
        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=fake_prov,
        )
        register_isolated_worker_service_factory(
            lambda: TupleLikeServiceContext(service=svc, model_config=self.model_cfg)
        )

        # Production Celery task is hard-blocked!
        with self.assertRaises(ProductionModeBlockedError):
            celery_isae_run_security_analysis.run(
                analysis_id=str(uuid.uuid4()),
                scan_id=scan_id,
                owner_id=owner_id,
                execution_environment="production",
            )

        # First delivery executes; second duplicate delivery (`at-least-once`) is a safe no-op!
        r1 = svc.request_analysis(access=access, model_config=self.model_cfg)
        res1 = celery_isae_run_security_analysis.run(
            analysis_id=r1.analysis_id,
            scan_id=scan_id,
            owner_id=owner_id,
            execution_environment="isolated_dev_test",
        )
        self.assertEqual(res1["worker_action"], "executed")
        calls_after_first = fake_prov.call_count
        self.assertGreaterEqual(calls_after_first, 1)

        # Re-delivering the exact same Celery message MUST NOT re-invoke the AI provider!
        res2 = celery_isae_run_security_analysis.run(
            analysis_id=r1.analysis_id,
            scan_id=scan_id,
            owner_id=owner_id,
            execution_environment="isolated_dev_test",
        )
        self.assertIn(res2["worker_action"], ("noop_already_running", "noop_already_terminal"))
        self.assertEqual(fake_prov.call_count, calls_after_first)

        # Cancel before execution -> Celery task observes cancellation cleanly!
        r_cancel = svc.request_analysis(
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash", temperature=0.1, max_output_tokens=4096),
        )
        svc.request_cancellation(access=access, analysis_id=r_cancel.analysis_id)
        res_c = celery_isae_run_security_analysis.run(
            analysis_id=r_cancel.analysis_id,
            scan_id=scan_id,
            owner_id=owner_id,
            execution_environment="isolated_dev_test",
        )
        self.assertEqual(res_c["worker_action"], "noop_already_terminal")
        self.assertEqual(res_c["status"], "cancelled")

    # ------------------------------------------------------------------
    # 6. Checkpoints (9 Bindings + Pseudonymizer Loss) & Durable Repair Budget
    # ------------------------------------------------------------------
    def test_06_checkpoints_invalidation_and_durable_repair_budget_across_restarts(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="ckpt_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)
        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
        )
        receipt = svc.request_analysis(access=access, model_config=self.model_cfg)

        snap_hash = "a" * 64
        ctx_ver_hash = "b" * 64
        prov_cfg_hash = "c" * 64
        pseudo_digest = "d" * 64
        ckpt_rec = BatchCheckpointRecord(
            checkpoint_id="ckpt-b0",
            analysis_id=receipt.analysis_id,
            scan_id=scan_id,
            owner_id=owner_id,
            batch_index=0,
            unit_keys=("finding_analysis:f1",),
            input_fingerprint=receipt.input_fingerprint,
            checkpoint_hash="e" * 64,
            created_at=_FIXED_TS,
        )

        # Save valid checkpoint; verify PseudonymizationMap is forbidden inside checkpoint payload!
        with self.SessionLocal() as db:
            with db.begin():
                cp_repo = DB3BatchCheckpointRepository(db, protection_guard=self.guard)
                pmap = PseudonymizationMap(access=access, analysis_id=receipt.analysis_id)
                with self.assertRaises(ForbiddenPersistenceArtifactError):
                    cp_repo.save_checkpoint(access, ckpt_rec, batch_payload={"map": pmap})
                cp_repo.save_checkpoint(
                    access,
                    ckpt_rec,
                    batch_id="batch_0001",
                    snapshot_digest=snap_hash,
                    context_versions_hash=ctx_ver_hash,
                    provider_config_hash=prov_cfg_hash,
                    validation_policy_version=VALIDATION_POLICY_VERSION,
                    pseudonymizer_context_digest=pseudo_digest,
                    batch_payload={"claims_count": 1},
                )

        # Matching invariants -> reusable payload returned; lost pseudonymizer context (`None`) -> invalidated!
        with self.SessionLocal() as db:
            with db.begin():
                cp_repo = DB3BatchCheckpointRepository(db, protection_guard=self.guard)
                ok_payload, reason = cp_repo.load_reusable_checkpoint_payload(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    batch_index=0,
                    batch_id="batch_0001",
                    expected_input_fingerprint=receipt.input_fingerprint,
                    expected_snapshot_digest=snap_hash,
                    expected_context_versions_hash=ctx_ver_hash,
                    expected_provider_config_hash=prov_cfg_hash,
                    expected_validation_policy_version=VALIDATION_POLICY_VERSION,
                    expected_pseudonymizer_context_digest=pseudo_digest,
                )
                self.assertEqual(ok_payload, {"claims_count": 1})
                self.assertIsNone(reason)

                lost_payload, inv_reason = cp_repo.load_reusable_checkpoint_payload(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    batch_index=0,
                    batch_id="batch_0001",
                    expected_input_fingerprint=receipt.input_fingerprint,
                    expected_snapshot_digest=snap_hash,
                    expected_context_versions_hash=ctx_ver_hash,
                    expected_provider_config_hash=prov_cfg_hash,
                    expected_validation_policy_version=VALIDATION_POLICY_VERSION,
                    expected_pseudonymizer_context_digest=None,
                )
                self.assertIsNone(lost_payload)
                self.assertEqual(inv_reason, "PSEUDONYMIZATION_CONTEXT_LOST_OR_UNVERIFIABLE")

        # Durable DB3RepairBudgetRepository survives fresh session ("worker restart") & batch_id renaming!
        with self.SessionLocal() as db:
            with db.begin():
                rb = DB3RepairBudgetRepository(db, max_analysis_attempts=3)
                a1, b1 = rb.try_consume_attempt(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    input_fingerprint=receipt.input_fingerprint,
                    batch_id="batch_0001",
                    subject_signature=("F_0001",),
                )
                a2, b2 = rb.try_consume_attempt(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    input_fingerprint=receipt.input_fingerprint,
                    batch_id="batch_0001",
                    subject_signature=("F_0001",),
                )
                self.assertEqual((a1, b1, a2, b2), (1, None, 2, None))

        # Brand-new session + renamed batch_id for SAME subject ("F_0001",) -> STILL BLOCKED!
        with self.SessionLocal() as db:
            with db.begin():
                rb_restarted = DB3RepairBudgetRepository(db, max_analysis_attempts=3)
                a3, b3 = rb_restarted.try_consume_attempt(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    input_fingerprint=receipt.input_fingerprint,
                    batch_id="batch_RENAMED_99",
                    subject_signature=("F_0001",),
                )
                self.assertIsNone(a3)
                self.assertEqual(b3, "REPAIR_ATTEMPT_LIMIT_EXCEEDED")

                # Different subject F_0002 uses 3rd global slot; 4th hits ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED!
                a4, b4 = rb_restarted.try_consume_attempt(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    input_fingerprint=receipt.input_fingerprint,
                    batch_id="batch_0002",
                    subject_signature=("F_0002",),
                )
                self.assertEqual((a4, b4), (1, None))
                a5, b5 = rb_restarted.try_consume_attempt(
                    access=access,
                    analysis_id=receipt.analysis_id,
                    input_fingerprint=receipt.input_fingerprint,
                    batch_id="batch_0002",
                    subject_signature=("F_0002",),
                )
                self.assertIsNone(a5)
                self.assertEqual(b5, "ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED")

    # ------------------------------------------------------------------
    # 7. Cross-Process HMAC Trust Keys & Atomic Nonce Replay Prevention
    # ------------------------------------------------------------------
    def test_07_cross_process_hmac_trust_keys_and_atomic_attestation_replay(self) -> None:
        # Purpose-separation & API key collision check
        with patch.dict(
            os.environ,
            {
                "GEMINI_API_KEY": "a" * 64,
                "ISAE_HMAC_KEY_VALIDATION_BINDING": "a" * 64,
                "ISAE_HMAC_KEY_PRIVACY_ATTESTATION": "b" * 64,
                "ISAE_HMAC_KEY_HUMAN_REVIEW_AUTH": "c" * 64,
            },
            clear=False,
        ):
            with self.assertRaises(TrustKeyConfigurationError):
                EnvOperationalTrustKeyProvider().load_bundle()

        # Simulate Process A (Worker) issuing attestation & Process B (other Worker) verifying with shared DB nonce store!
        bundle_a = create_isolated_test_key_bundle(seed="cross-proc-seed")
        bundle_b = create_isolated_test_key_bundle(seed="cross-proc-seed")
        nonce_store = DB3AttestationNonceStore(self.SessionLocal)

        att_a = PrivacyAttestationService(signing_key=bundle_a.privacy_attestation_key, nonce_store=nonce_store)
        att_b = PrivacyAttestationService(signing_key=bundle_b.privacy_attestation_key, nonce_store=nonce_store)

        access = AccessContext(owner_id=11, scan_id=str(uuid.uuid4()))
        token, claims = att_a.issue(
            gate_proof=_GateApprovalProof("gate-p11"),
            access=access,
            analysis_id="an-cross-1",
            payload_sha256="1" * 64,
            provider_name="fake_provider",
            model_config=self.model_cfg,
            contract_version="1.1.0",
            privacy_policy_version="privacy-1.0.0",
            redaction_policy_version="redaction-1.0.0",
            request_purpose="batch_analysis",
            max_uses=1,
        )
        # First verification on Worker B succeeds!
        verified = att_b.verify(
            token=token,
            access=access,
            analysis_id="an-cross-1",
            payload_sha256="1" * 64,
            provider_name="fake_provider",
            model_config=self.model_cfg,
            contract_version="1.1.0",
            privacy_policy_version="privacy-1.0.0",
            redaction_policy_version="redaction-1.0.0",
            request_purpose="batch_analysis",
            claims_override=claims,
        )
        self.assertEqual(verified.nonce, claims.nonce)

        # Replay of the SAME single-use attestation token on Worker B -> ATOMICALLY REJECTED via PostgreSQL!
        with self.assertRaises(PrivacyAttestationError):
            att_b.verify(
                token=token,
                access=access,
                analysis_id="an-cross-1",
                payload_sha256="1" * 64,
                provider_name="fake_provider",
                model_config=self.model_cfg,
                contract_version="1.1.0",
                privacy_policy_version="privacy-1.0.0",
                redaction_policy_version="redaction-1.0.0",
                request_purpose="batch_analysis",
                claims_override=claims,
            )

        # Cross-process HumanReviewAuthorization verification + SKB remains 0/55
        bundle_a.apply_to_validation_runtime()
        hr_auth = HumanReviewAuthorizationAuthority.issue_authorization(
            reviewer_id="analyst-11",
            reviewer_role="security_analyst",
            authorized_owner_id=11,
            authorized_scan_id=access.scan_id,
            authorized_analysis_id="an-cross-1",
            authorization_token_id="tok-cross-0001",
            issued_at=_FIXED_TS,
        )
        bundle_b.apply_to_validation_runtime()
        self.assertTrue(HumanReviewAuthorizationAuthority.verify_authorization(hr_auth))
        # Different key MUST reject!
        create_isolated_test_key_bundle(seed="different-seed").apply_to_validation_runtime()
        self.assertFalse(HumanReviewAuthorizationAuthority.verify_authorization(hr_auth))
        self.trust_keys.apply_to_validation_runtime()

        # Verify SKB Human Signoff remains strictly 0/55
        from core.ai_analysis.knowledge import KnowledgeUsagePolicy

        self.assertEqual(self.skb.count(include_all_loaded=True), 55)
        self.assertEqual(self.skb.count(policy=KnowledgeUsagePolicy.production_default()), 0)

    # ------------------------------------------------------------------
    # 8. ADR-007 Data Protection Fail-Closed (No Real Data / No Mock Crypto)
    # ------------------------------------------------------------------
    def test_08_adr007_blocks_real_data_and_mock_encryption_without_centralized_service(self) -> None:
        # 1. Real data without Centralized Data Protection -> FAIL CLOSED!
        with self.assertRaises(DataProtectionUnavailableError):
            self.guard.prepare_for_storage(
                artifact_kind="analysis_result",
                owner_id=1,
                scan_id=str(uuid.uuid4()),
                analysis_id=str(uuid.uuid4()),
                payload={"claims": []},
                data_origin="real_scan",
                execution_environment="isolated_dev_test",
            )

        # 2. Production environment without Centralized Data Protection -> FAIL CLOSED!
        with self.assertRaises(DataProtectionUnavailableError):
            self.guard.prepare_for_storage(
                artifact_kind="analysis_result",
                owner_id=1,
                scan_id=str(uuid.uuid4()),
                analysis_id=str(uuid.uuid4()),
                payload={"claims": []},
                data_origin="synthetic_test",
                execution_environment="production",
            )

        # 3. Mock/identity boundary (`is_production_ready=False`) -> REJECTED!
        class _MockIdentityBoundary:
            is_production_ready = False

            def protect_payload(self, **kwargs):
                return kwargs["plaintext_payload"], {"status": "mock"}

            def unprotect_payload(self, **kwargs):
                return kwargs["protected_payload"]

        mock_guard = DataProtectionStorageGuard(centralized_boundary=_MockIdentityBoundary())
        with self.assertRaises(DataProtectionUnavailableError):
            mock_guard.prepare_for_storage(
                artifact_kind="reference_snapshot",
                owner_id=1,
                scan_id=str(uuid.uuid4()),
                analysis_id=str(uuid.uuid4()),
                payload={"stats": {}},
                data_origin="real_scan",
                execution_environment="production",
            )

        # 4. Forbidden HMAC key field inside persisted payload -> REJECTED!
        with self.assertRaises(ForbiddenPersistenceArtifactError):
            self.guard.prepare_for_storage(
                artifact_kind="batch_checkpoint",
                owner_id=1,
                scan_id=str(uuid.uuid4()),
                analysis_id=str(uuid.uuid4()),
                payload={"hmac_key": "should-never-persist"},
                data_origin="synthetic_test",
                execution_environment="isolated_dev_test",
            )

    # ------------------------------------------------------------------
    # 9. Full E2E Fake Provider Integration + Publishability + Explicit Non-AI Summary
    # ------------------------------------------------------------------
    def test_09_full_e2e_fake_provider_validation_publishability_and_explicit_summary(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="e2e_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)

        # Verify DB3AnalysisInputBuilder preserves authoritative NVD CVE-2023-34362 / CWE-89 / CVSS 9.8 untouched
        with self.SessionLocal() as db:
            inp, _ = DB3AnalysisInputBuilder(db).build_input_and_pseudonymizer(
                access=access, analysis_id=str(uuid.uuid4())
            )
            self.assertEqual(len(inp.findings), 1)
            self.assertEqual(inp.findings[0].finding_alias, "F_0001")
            self.assertEqual(inp.enrichment_references[0].cve_id, "CVE-2023-34362")
            self.assertEqual(inp.enrichment_references[0].cvss_score, 9.8)

        # A) Hallucinated CVE -> REJECTED, publishable=False, get_authorized_result BLOCKED (no silent summary fallback!)
        bad_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(emit_hallucinated_cve=True),
        )
        r_bad = bad_svc.request_analysis(access=access, model_config=self.model_cfg)
        s_bad = bad_svc.execute_analysis_job(
            access=access,
            analysis_id=r_bad.analysis_id,
            model_config=self.model_cfg,
            allow_logical_publishable_in_isolated_test=True,
        )
        self.assertEqual(s_bad.status, "rejected")
        self.assertEqual(s_bad.validation_status, "rejected")
        self.assertFalse(s_bad.publishable)
        self.assertFalse(s_bad.operational_production_publishable)
        with self.assertRaises(ResultNotPublishableError):
            bad_svc.get_authorized_result(access=access, analysis_id=r_bad.analysis_id)

        # B) Valid grounded Fake Provider + Validated Synthesis -> logically accepted in isolated test,
        #    cross-process HMAC binding verified, operational production STILL BLOCKED!
        good_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(emit_hallucinated_cve=False),
        )
        r_good = good_svc.request_analysis(access=access, model_config=self.model_cfg)

        def _valid_synth(_outcome):
            return (
                DraftSecurityClaim(
                    draft_claim_key="synth_p11",
                    claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
                    subject_refs=("scan_scope",),
                    statement="Across the full scan, 1 vulnerability was observed across 1 asset with CVSS coverage 100.0%.",
                    uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                    verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                    limitations=("Business criticality is NOT_COLLECTED.",),
                ),
            )

        s_good = good_svc.execute_analysis_job(
            access=access,
            analysis_id=r_good.analysis_id,
            model_config=self.model_cfg,
            allow_logical_publishable_in_isolated_test=True,
            validated_synthesis_claims_fn=_valid_synth,
        )
        self.assertEqual(s_good.status, "completed")
        self.assertEqual(s_good.validation_status, "accepted")
        self.assertEqual(s_good.coverage_status, "complete")
        self.assertTrue(s_good.logical_validation_eligible)
        self.assertFalse(s_good.operational_production_publishable)
        self.assertTrue(PHASE_11_PRODUCTION_MODE_BLOCKED)

        # Cross-process result retrieval verifies ValidationBindingProof and returns ONLY accepted claims
        res_payload = good_svc.get_authorized_result(access=access, analysis_id=r_good.analysis_id)
        self.assertFalse(res_payload["operational_production_publishable"])
        self.assertGreaterEqual(len(res_payload["claims"]), 2)
        self.assertNotIn("raw_json_text", res_payload)

        # Explicit independent Deterministic Summary works separately without AI!
        det = good_svc.generate_explicit_deterministic_summary(access=access, analysis_id=r_good.analysis_id)
        self.assertFalse(det.is_ai_generated)
        self.assertFalse(det.is_fallback_for_ai)

    # ------------------------------------------------------------------
    # 10. FastAPI Router: JWT, RBAC, Ownership, extra="forbid", 409, & Production 503
    # ------------------------------------------------------------------
    def test_10_fastapi_router_security_rbac_ownership_409_and_production_503(self) -> None:
        import asyncio
        import json
        from types import SimpleNamespace
        from fastapi import FastAPI
        from core.dependencies import get_current_user
        from routers.ai_analysis import get_isae_analysis_service, router as isae_router

        class _DirectASGIClient:
            """Zero-dependency ASGI requester exercising the real FastAPI app stack in Docker."""

            def __init__(self, asgi_app: FastAPI) -> None:
                self._app = asgi_app

            def request(
                self, method: str, path: str, *, json_body: Optional[Dict[str, Any]] = None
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
                    "query_string": b"",
                    "headers": headers,
                    "client": ("127.0.0.1", 50000),
                    "server": ("testserver", 80),
                }
                sent_body = False
                resp_status = 500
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
                    elif message["type"] == "http.response.body":
                        resp_chunks.append(message.get("body", b""))

                asyncio.run(self._app(scope, receive, send))
                raw_text = b"".join(resp_chunks).decode("utf-8", errors="replace")
                return SimpleNamespace(
                    status_code=resp_status,
                    text=raw_text,
                    json=lambda: json.loads(raw_text) if raw_text else None,
                )

            def post(self, path: str, *, json: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
                return self.request("POST", path, json_body=json)

            def get(self, path: str) -> SimpleNamespace:
                return self.request("GET", path)

        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="api_owner", role="user")
                other_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="api_other", role="user")
                admin_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="api_admin", role="admin")
                viewer_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="api_viewer", role="invalid_role")

        app = FastAPI()
        app.include_router(isae_router)
        client = _DirectASGIClient(app)

        # 1. Unauthenticated request -> HTTP 401
        r_unauth = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json={})
        self.assertEqual(r_unauth.status_code, 401)

        # 2. ProductionModeBlockedError -> HTTP 503 (`ISAE_PRODUCTION_MODE_BLOCKED`)
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=owner_id, role="user", is_active=True)

        class _BlockedProdSvc:
            def request_analysis(self, **kwargs):
                del kwargs
                raise ProductionModeBlockedError("ISAE_PRODUCTION_MODE_BLOCKED: production disabled")

        app.dependency_overrides[get_isae_analysis_service] = lambda: _BlockedProdSvc()
        r_prod_503 = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json={})
        self.assertEqual(r_prod_503.status_code, 503)
        self.assertIn("ISAE_PRODUCTION_MODE_BLOCKED", r_prod_503.text)

        # 3. Override with isolated synthetic service for API contract & authorization verification
        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
        )
        app.dependency_overrides[get_isae_analysis_service] = lambda: svc

        # 4. Invalid/non-allowed role attempting POST -> HTTP 403
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=viewer_id, role="invalid_role", is_active=True)
        r_viewer = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json={})
        self.assertEqual(r_viewer.status_code, 403)

        # 5. Client attempting to inject manual `model_id`, `publishable=True`, or `api_key` -> HTTP 422 (`extra="forbid"`)
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=owner_id, role="user", is_active=True)
        for bad_body in (
            {"model_id": "gemini-3.8-flash"},
            {"publishable": True},
            {"api_key": "forged-key"},
        ):
            r_forbid = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json=bad_body)
            self.assertEqual(r_forbid.status_code, 422)

        # 6. Owner POST -> HTTP 202; duplicate active POST -> HTTP 409 Conflict with `active_analysis_id`!
        r_202 = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json={})
        self.assertEqual(r_202.status_code, 202)
        an_id = r_202.json()["analysis_id"]
        self.assertFalse(r_202.json()["publishable"])

        r_409 = client.post(f"/api/v2/isae/scans/{scan_id}/analyses", json={})
        self.assertEqual(r_409.status_code, 409)
        self.assertEqual(r_409.json()["detail"]["active_analysis_id"], an_id)

        # 7. Other user AND Admin CANNOT view or cancel owner's scan/analysis -> HTTP 404 (IAM.4.8 anti-enumeration)!
        for uid, urole in ((other_id, "user"), (admin_id, "admin")):
            app.dependency_overrides[get_current_user] = lambda u=uid, r=urole: SimpleNamespace(id=u, role=r, is_active=True)
            self.assertEqual(client.get(f"/api/v2/isae/scans/{scan_id}/analyses").status_code, 404)
            self.assertEqual(client.post(f"/api/v2/isae/scans/{scan_id}/analyses/{an_id}/cancel").status_code, 404)

        # 8. Owner GET status & POST cancel -> HTTP 200
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=owner_id, role="user", is_active=True)
        r_stat = client.get(f"/api/v2/isae/scans/{scan_id}/analyses/{an_id}")
        self.assertEqual(r_stat.status_code, 200)
        self.assertEqual(r_stat.json()["status"], "pending")
        r_can = client.post(f"/api/v2/isae/scans/{scan_id}/analyses/{an_id}/cancel")
        self.assertEqual(r_can.status_code, 200)
        self.assertEqual(r_can.json()["status"], "cancelled")

    # ------------------------------------------------------------------
    # 11. Task Recovery: Stale Pending, Crashed Worker Lease Reclaim, Fencing, & Mid-Run Cancel
    # ------------------------------------------------------------------
    def test_11_task_recovery_crash_fencing_and_mid_execution_cancellation(self) -> None:
        from core.ai_analysis.integration import WorkerLeaseLostError

        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="rec_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)

        svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),
        )

        # A) App crash after committing `pending` row & BEFORE dispatch (`celery_task_id IS NULL`)
        r_stale = svc.request_analysis(access=access, model_config=self.model_cfg)
        with self.SessionLocal() as db:
            with db.begin():
                row = db.query(TargetAIAnalysis).filter_by(id=uuid.UUID(r_stale.analysis_id)).first()
                self.assertIsNone(row.celery_task_id)
                # Simulate row created 120 seconds ago before app crashed
                row.created_at = datetime.now(timezone.utc) - timedelta(seconds=120)

        # Active run still blocks duplicate requests until recovered
        with self.assertRaises(ActiveAnalysisConflictError):
            svc.request_analysis(access=access, model_config=self.model_cfg)

        rec = svc.recover_stale_active_runs(pending_dispatch_timeout_seconds=60)
        self.assertIn(r_stale.analysis_id, rec["recovered_stale_pending"])
        st_failed = svc.get_analysis_status(access=access, analysis_id=r_stale.analysis_id)
        self.assertEqual(st_failed["status"], "failed")
        self.assertEqual(st_failed["error_message"], "DISPATCH_TIMEOUT_OR_APP_CRASH")
        self.assertFalse(st_failed["publishable"])

        # B) Worker crash AFTER claiming (`analyzing`) -> active lease blocks concurrent Worker 2,
        #    expired lease allows atomic reclaim on redelivery, and zombie Worker 1 is fenced!
        r_crash = svc.request_analysis(access=access, model_config=self.model_cfg)
        t0 = datetime.now(timezone.utc)
        with self.SessionLocal() as db:
            with db.begin():
                repo = DB3AnalysisRecordRepository(db, protection_guard=self.guard)
                c1, _ = repo.claim_execution_for_worker(
                    access, r_crash.analysis_id, worker_task_id="w1-task", worker_claim_id="claim-w1", lease_ttl_seconds=10, now=t0
                )
                self.assertEqual(c1, "claimed")
                cur = repo.get_execution(access, r_crash.analysis_id)
                repo.transition_execution(
                    access,
                    r_crash.analysis_id,
                    cur.model_copy(update={"status": ExecutionStatus.ANALYZING, "publishable": False}),
                    expected_worker_claim_id="claim-w1",
                    now=t0,
                )

        # Concurrent Worker 2 while lease is STILL VALID (t0 + 2s) -> strictly blocked (`noop_already_running`)!
        s_blocked = svc.execute_analysis_job(
            access=access,
            analysis_id=r_crash.analysis_id,
            model_config=self.model_cfg,
            worker_task_id="w2-early",
            worker_claim_id="claim-w2-early",
            now=t0 + timedelta(seconds=2),
        )
        self.assertEqual(s_blocked.worker_action, "noop_already_running")

        # Worker 1 crashed and lease expired (t0 + 30s) -> Redelivered Worker 2 atomically RECLAIMS and completes!
        def _reclaim_synth(_outcome):
            return (
                DraftSecurityClaim(
                    draft_claim_key="reclaim_synth_1",
                    claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
                    subject_refs=("scan_scope",),
                    statement=(
                        "Across the full scan, 1 vulnerability was observed across 1 asset "
                        "with CVSS coverage 100.0%."
                    ),
                    uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                    verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                    limitations=("Business criticality is NOT_COLLECTED.",),
                ),
            )

        s_reclaimed = svc.execute_analysis_job(
            access=access,
            analysis_id=r_crash.analysis_id,
            model_config=self.model_cfg,
            worker_task_id="w2-redelivered",
            worker_claim_id="claim-w2-reclaim",
            lease_ttl_seconds=60,
            allow_logical_publishable_in_isolated_test=True,
            validated_synthesis_claims_fn=_reclaim_synth,
            now=t0 + timedelta(seconds=30),
        )
        self.assertEqual(s_reclaimed.worker_action, "reclaimed_executed")
        self.assertEqual(s_reclaimed.status, "completed")

        # Zombie Worker 1 waking up with stale `claim-w1` MUST be fenced (`WorkerLeaseLostError`)!
        with self.SessionLocal() as db:
            with db.begin():
                repo = DB3AnalysisRecordRepository(db, protection_guard=self.guard)
                cur = repo.get_execution(access, r_crash.analysis_id)
                with self.assertRaises(WorkerLeaseLostError):
                    repo.transition_execution(
                        access,
                        r_crash.analysis_id,
                        cur.model_copy(update={"status": ExecutionStatus.FAILED, "publishable": False}),
                        expected_worker_claim_id="claim-w1",
                    )

        # C) Mid-execution cancellation: `request_cancellation` arrives WHILE provider is running!
        r_mid = svc.request_analysis(access=access, model_config=self.model_cfg)

        class _MidCancelTriggerFakeProvider(_GroundedPhase11FakeProvider):
            def generate_structured(self_p, prepared, **kwargs):
                # Trigger user cancellation while analysis is actively in ANALYZING
                svc.request_cancellation(access=access, analysis_id=r_mid.analysis_id)
                return super().generate_structured(prepared, **kwargs)

        mid_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_MidCancelTriggerFakeProvider(),
        )
        s_mid = mid_svc.execute_analysis_job(
            access=access,
            analysis_id=r_mid.analysis_id,
            model_config=self.model_cfg,
            allow_logical_publishable_in_isolated_test=True,
        )
        self.assertEqual(s_mid.worker_action, "cancelled")
        self.assertEqual(s_mid.status, "cancelled")
        self.assertFalse(s_mid.publishable)
        st_mid = mid_svc.get_analysis_status(access=access, analysis_id=r_mid.analysis_id)
        self.assertEqual(st_mid["status"], "cancelled")
        self.assertFalse(st_mid["publishable"])

    # ------------------------------------------------------------------
    # 12. Migration Isolation Guard: Rejects Missing Opt-In, Prod Env, & Renamed Legacy DB
    # ------------------------------------------------------------------
    def test_12_migration_guard_rejects_renamed_legacy_db_and_missing_opt_in(self) -> None:
        # 1. Missing explicit opt-in -> BLOCKED!
        old_opt = os.environ.pop("ISAE_ALLOW_ISOLATED_DB3_MIGRATION", None)
        try:
            with self.engine.connect() as conn:
                with self.assertRaisesRegex(RuntimeError, "PRODUCTION_MIGRATION_BLOCKED"):
                    assert_isolated_test_database(conn)
        finally:
            if old_opt is not None:
                os.environ["ISAE_ALLOW_ISOLATED_DB3_MIGRATION"] = old_opt

        # 2. Production env variable -> BLOCKED even with opt-in!
        os.environ["YEMENSCAN_ENV"] = "production"
        try:
            with self.engine.connect() as conn:
                with self.assertRaisesRegex(RuntimeError, "PRODUCTION_MIGRATION_BLOCKED"):
                    assert_isolated_test_database(conn, allow_isolated_test_context=True)
        finally:
            os.environ.pop("YEMENSCAN_ENV", None)

        # 3. Renamed real production DB containing legacy table `scan_sessions` -> BLOCKED!
        with self.engine.begin() as conn:
            conn.execute(text("CREATE TABLE IF NOT EXISTS scan_sessions (id SERIAL PRIMARY KEY);"))
        try:
            with self.engine.connect() as conn:
                with self.assertRaisesRegex(RuntimeError, "LEGACY_LIVE_TABLES_DETECTED"):
                    assert_isolated_test_database(conn, allow_isolated_test_context=True)
        finally:
            with self.engine.begin() as conn:
                conn.execute(text("DROP TABLE IF EXISTS scan_sessions;"))

    # ------------------------------------------------------------------
    # 13. PKB Repo-Backed Validation (VG-07) Without Fabricated HTTP URLs
    # ------------------------------------------------------------------
    def test_13_pkb_repo_backed_vg07_validation_without_fabricated_url(self) -> None:
        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="pkb_val_owner")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)

        class _PKBCitingFakeProvider(_GroundedPhase11FakeProvider):
            def __init__(self, *, cite_unretrieved_pkb: bool = False) -> None:
                super().__init__(emit_hallucinated_cve=False)
                self._cite_unretrieved = cite_unretrieved_pkb

            def generate_structured(self_p, prepared, **kwargs):
                res = super().generate_structured(prepared, **kwargs)
                if not res.parsed_payload.claims:
                    return res
                # Inspect actually retrieved PKB IDs from this batch's retrieval manifest
                rm = prepared.retrieval_manifest
                retrieved_pkbs = [s.knowledge_id for s in rm.selected_items if s.knowledge_id.startswith("PKB-")]
                if not retrieved_pkbs:
                    return res
                chosen_kb = "PKB-FAKE-NONEXISTENT-99" if self_p._cite_unretrieved else retrieved_pkbs[0]
                updated_claims = tuple(
                    c.model_copy(update={"knowledge_refs": (chosen_kb,)}) for c in res.parsed_payload.claims
                )
                new_payload = res.parsed_payload.model_copy(update={"claims": updated_claims})
                new_resp = res.provider_response.model_copy(update={"raw_json_text": new_payload.model_dump_json()})
                return res.model_copy(update={"parsed_payload": new_payload, "provider_response": new_resp})

        # A) Citing a genuinely retrieved repository-backed PKB item (NO public HTTP URL) -> PASSES VG-07!
        ok_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_PKBCitingFakeProvider(cite_unretrieved_pkb=False),
        )
        def _pkb_synth(_outcome):
            return (
                DraftSecurityClaim(
                    draft_claim_key="pkb_synth_1",
                    claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
                    subject_refs=("scan_scope",),
                    statement=(
                        "Across the full scan, 1 vulnerability was observed across 1 asset "
                        "with CVSS coverage 100.0%."
                    ),
                    uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                    verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                    limitations=("Business criticality is NOT_COLLECTED.",),
                ),
            )

        r_ok = ok_svc.request_analysis(access=access, model_config=self.model_cfg)
        s_ok = ok_svc.execute_analysis_job(
            access=access,
            analysis_id=r_ok.analysis_id,
            model_config=self.model_cfg,
            allow_logical_publishable_in_isolated_test=True,
            validated_synthesis_claims_fn=_pkb_synth,
        )
        self.assertEqual(s_ok.status, "completed")
        self.assertIn(s_ok.validation_status, ("accepted", "accepted_with_warnings"))
        self.assertTrue(s_ok.publishable)
        # Verify ValidationBindingProof & owner isolation remain 100% intact for PKB-citing output
        res_ok = ok_svc.get_authorized_result(access=access, analysis_id=r_ok.analysis_id)
        self.assertEqual(res_ok["analysis_id"], r_ok.analysis_id)
        self.assertFalse(res_ok["operational_production_publishable"])

        # Confirm zero fabricated URLs were added to the underlying PKB item!
        pkb_item = self.pkb.get("PKB-ANALYSIS-CLAIMS-01")
        self.assertIsNone(pkb_item.source_url)

        # B) Citing a non-existent/unretrieved PKB ID -> STILL REJECTED by VG-07!
        bad_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=self.trust_keys,
            protection_guard=self.guard,
            provider=_PKBCitingFakeProvider(cite_unretrieved_pkb=True),
        )
        r_bad = bad_svc.request_analysis(access=access, model_config=self.model_cfg)
        s_bad = bad_svc.execute_analysis_job(access=access, analysis_id=r_bad.analysis_id, model_config=self.model_cfg)
        self.assertEqual(s_bad.status, "rejected")
        self.assertEqual(s_bad.validation_status, "rejected")
        self.assertFalse(s_bad.publishable)

    # ------------------------------------------------------------------
    # 14. Live Redis + Real Celery Worker E2E (Run when PHASE11_LIVE_CELERY_REDIS_TEST=true)
    # ------------------------------------------------------------------
    @unittest.skipUnless(
        os.getenv("PHASE11_LIVE_CELERY_REDIS_TEST", "").strip().lower() == "true",
        "Run against live isolated Redis + Celery Worker containers with PHASE11_LIVE_CELERY_REDIS_TEST=true.",
    )
    def test_14_live_redis_and_real_celery_worker_e2e_redelivery_and_cross_process_proof(self) -> None:
        import time
        import redis as redis_lib
        from core.ai_analysis.integration import (
            CeleryAnalysisTaskDispatcher,
            EnvOperationalTrustKeyProvider,
        )

        # Use shared env HMAC keys (same keys loaded by the separate Celery Worker OS process!)
        shared_keys = EnvOperationalTrustKeyProvider().load_bundle()
        shared_keys.apply_to_validation_runtime()

        with self.SessionLocal() as db:
            with db.begin():
                owner_id, scan_id, _ = _seed_synthetic_db3_scan(db, owner_username="live_celery_owner")
                other_id, _, _ = _seed_synthetic_db3_scan(db, owner_username="live_celery_other")
        access = AccessContext(owner_id=owner_id, scan_id=scan_id)
        other_access = AccessContext(owner_id=other_id, scan_id=scan_id)

        dispatcher = CeleryAnalysisTaskDispatcher()
        producer_svc = IntegratedAnalysisService(
            session_factory=self.SessionLocal,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            trust_keys=shared_keys,
            protection_guard=self.guard,
            provider=_GroundedPhase11FakeProvider(),  # NOT executed in producer; executed in live Worker!
            task_dispatcher=dispatcher,
        )

        # 1. Schedule via REAL CeleryAnalysisTaskDispatcher -> live Redis -> live Celery Worker!
        receipt = producer_svc.request_analysis(access=access, model_config=self.model_cfg)
        self.assertIsNotNone(receipt.celery_task_id)
        self.assertEqual(receipt.status, "pending")

        # 2. Poll DB3 until separate Celery Worker OS process finishes (up to 30s)
        deadline = time.monotonic() + 30.0
        final_status = None
        while time.monotonic() < deadline:
            st = producer_svc.get_analysis_status(access=access, analysis_id=receipt.analysis_id)
            if st["status"] in ("completed", "rejected", "failed", "cancelled"):
                final_status = st
                break
            time.sleep(0.25)

        self.assertIsNotNone(final_status, "Live Celery Worker did not complete analysis within 30s.")
        self.assertEqual(final_status["status"], "completed")
        self.assertIn(final_status["validation_status"], ("accepted", "accepted_with_warnings"))
        self.assertTrue(final_status["publishable"])

        # 3. Verify Redis contains ZERO raw target domains / findings / prompts (`ignore_result=True`)
        r_client = redis_lib.from_url(os.environ["CELERY_BROKER_URL"], decode_responses=True)
        for key in r_client.keys("*"):
            ktype = r_client.type(key)
            if ktype == "string":
                val = r_client.get(key) or ""
                self.assertNotIn("synth-mft.phase11.invalid", val)
                self.assertNotIn("CVE-2023-34362", val)

        # 4. Cross-process HMAC ValidationBindingProof verification in Producer OS process!
        res = producer_svc.get_authorized_result(access=access, analysis_id=receipt.analysis_id)
        self.assertEqual(res["analysis_id"], receipt.analysis_id)
        self.assertFalse(res["operational_production_publishable"])
        self.assertGreaterEqual(len(res["claims"]), 1)

        # Other user still strictly blocked (opaque RepositoryAccessError — zero existence leakage!)
        from core.ai_analysis.exceptions import RepositoryAccessError

        with self.assertRaises((CrossTenantViolationError, RepositoryAccessError)):
            producer_svc.get_authorized_result(access=other_access, analysis_id=receipt.analysis_id)

        # 5. Simulate broker redelivery of the SAME analysis_id through live Redis to live Celery Worker!
        orig_hash = final_status["content_hash"]
        orig_completed = final_status["completed_at"]
        dispatcher.dispatch(
            analysis_id=receipt.analysis_id,
            scan_id=scan_id,
            owner_id=owner_id,
            execution_environment="isolated_dev_test",
        )
        time.sleep(2.0)
        after_redelivery = producer_svc.get_analysis_status(access=access, analysis_id=receipt.analysis_id)
        self.assertEqual(after_redelivery["status"], "completed")
        self.assertEqual(after_redelivery["content_hash"], orig_hash)
        self.assertEqual(after_redelivery["completed_at"], orig_completed)


if __name__ == "__main__":
    unittest.main()
