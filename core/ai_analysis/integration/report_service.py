"""
Integrated Security Reporting Service (Phase 12 — Sections 3, 4, 8, 9, 10, 11).

Coordinates:
- `DB3AnalysisRecordRepository` (loading verified historical `AnalysisOutput`, `ValidationBindingProof`,
  and `reference_snapshot` strictly within owner/scan scope)
- `DB3AnalysisInputBuilder` (building verified `DeepImmutableSnapshot` from DB3)
- `ReportEligibilityVerifier` (9-pillar fail-closed check; NEVER trusts `publishable=True` alone!)
- `ReportDataBuilder` (unified Executive/Technical `ReportDocument` for `ai_assisted_validated`
  or explicit `deterministic_rule_engine` Non-AI reports)
- Offline renderers (`html`, `markdown`, `json`, `pdf`)
- `DB3ReportRepository` (immutable `TargetReport` persistence + ADR-007 fail-closed guard +
  SHA-256 integrity verification on every retrieval/download)

Production Guard:
- `PHASE_12_PRODUCTION_MODE_BLOCKED = True` remains strictly enforced until all production gates
  (Gemini live compatibility, SKB human sign-off, ADR-007 Centralized Data Protection, Phase 14) pass.
"""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Literal, Optional, Tuple

from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.analysis_service import ProductionModeBlockedError
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.db3_repositories import DB3AnalysisRecordRepository
from core.ai_analysis.integration.input_builder import DB3AnalysisInputBuilder
from core.ai_analysis.integration.report_repository import DB3ReportRepository
from core.ai_analysis.integration.trust_keys import OperationalTrustKeyBundle
from core.ai_analysis.knowledge import ProjectKnowledgeRegistry, SecurityKnowledgeRegistry
from core.ai_analysis.reporting.builder import ReportDataBuilder
from core.ai_analysis.reporting.contracts import (
    DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    RenderedReportArtifact,
    ReportAudience,
    ReportDocument,
    ReportExecutionEnv,
    ReportFormat,
    ReportLanguage,
)
from core.ai_analysis.reporting.eligibility import ReportEligibilityError
from core.ai_analysis.reporting.renderers import render_report
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.validation.contracts import ValidationBindingProof

PHASE_12_PRODUCTION_MODE_BLOCKED: bool = True


class IntegratedReportService:
    """
    Central Phase 12 Reporting Service wiring DB3, ISAE Eligibility Verification,
    Report Data Builder, Safe Offline Renderers, and ADR-007 Storage Guard.
    """

    def __init__(
        self,
        *,
        session_factory: Callable[[], Any],
        storage_root: Path,
        trust_keys: OperationalTrustKeyBundle,
        protection_guard: DataProtectionStorageGuard,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        report_builder: Optional[ReportDataBuilder] = None,
        execution_environment: ReportExecutionEnv = "isolated_dev_test",
        data_origin: str = "synthetic_test",
    ) -> None:
        self._session_factory = session_factory
        self._storage_root = Path(storage_root)
        self._trust_keys = trust_keys
        self._guard = protection_guard
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._builder = report_builder or ReportDataBuilder()
        self._env = execution_environment
        self._data_origin = data_origin

    @staticmethod
    def _assert_not_production_blocked(env: ReportExecutionEnv, data_origin: str) -> None:
        if PHASE_12_PRODUCTION_MODE_BLOCKED and (env == "production" or data_origin != "synthetic_test"):
            raise ProductionModeBlockedError(
                "PHASE_12_PRODUCTION_MODE_BLOCKED: Production ISAE report generation and real scan "
                "report persistence remain disabled pending ADR-007 Centralized Data Protection, "
                "SKB human sign-off (0/55), and Gemini live compatibility."
            )

    def generate_ai_validated_report(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        audience: ReportAudience,
        report_format: ReportFormat = "html",
        language: ReportLanguage = "ar",
        allow_isolated_synthetic_test: bool = True,
        de_pseudonymize_for_owner: bool = False,
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
        execution_environment: Optional[ReportExecutionEnv] = None,
        data_origin: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[Dict[str, Any], ReportDocument, RenderedReportArtifact]:
        """
        Generates, validates, renders, and persists an immutable `ai_assisted_validated` report.
        Verifies owner isolation, `ValidationBindingProof` HMAC, `AnalysisOutput` content_hash,
        and `reference_snapshot` alignment BEFORE rendering or saving!
        """
        env = execution_environment or self._env
        origin = data_origin or self._data_origin
        if language == "ar" and report_format != "html":
            raise ContractViolationError(
                f"LANGUAGE_FORMAT_UNSUPPORTED: Arabic ('ar') is supported only for 'html' reports (got {report_format!r})."
            )
        self._assert_not_production_blocked(env, origin)
        self._trust_keys.apply_to_validation_runtime()

        ts = now if now is not None else datetime.now(timezone.utc)

        with self._session_factory() as db:
            an_repo = DB3AnalysisRecordRepository(
                db,
                protection_guard=self._guard,
                data_origin=origin,
                execution_environment=env,
            )
            details = an_repo.get_row_details(access, analysis_id)
            if details is None:
                raise RepositoryAccessError("ANALYSIS_NOT_FOUND: Analysis does not exist in authorized owner/scan scope.")
            output = an_repo.get_analysis_output(access, analysis_id)
            proof_dict = an_repo.get_binding_proof_dict(access, analysis_id)
            if output is None or proof_dict is None:
                raise ReportEligibilityError(
                    "MISSING_VALIDATED_OUTPUT_OR_PROOF: Analysis has no finalized validated output or binding proof.",
                    blocking_reasons=("MISSING_VALIDATED_OUTPUT_OR_PROOF",),
                )
            binding_proof = ValidationBindingProof.model_validate(proof_dict)

            # Build immutable snapshot for the exact analysis scope (matching execute_analysis_job)
            snapshot, _ = DB3AnalysisInputBuilder(db).build_snapshot(
                access=access,
                analysis_id=analysis_id,
            )

            # Check if live DB3 scan enrichment drifted after the historical analysis ran
            stale_notice: Optional[str] = None
            if not hmac.compare_digest(snapshot.analysis_input.input_fingerprint, output.execution_metadata.input_fingerprint):
                raise ReportEligibilityError(
                    "REFERENCE_SNAPSHOT_DRIFT: Underlying scan findings or enrichment changed after analysis validation; "
                    "historical report cannot silently mix new values — re-run analysis first.",
                    blocking_reasons=("INPUT_FINGERPRINT_MISMATCH",),
                )

            doc = self._builder.build_ai_validated_report(
                access=access,
                snapshot=snapshot,
                analysis_output=output,
                binding_proof=binding_proof,
                audience=audience,
                language=language,
                execution_environment=env,
                allow_isolated_synthetic_test=allow_isolated_synthetic_test,
                expected_reference_snapshot_digest=binding_proof.snapshot_digest,
                de_pseudonymize_for_owner=de_pseudonymize_for_owner,
                executive_top_findings_limit=executive_top_findings_limit,
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                stale_enrichment_notice=stale_notice,
                now=ts,
            )
            artifact = render_report(doc, report_format, now=ts)

        with self._session_factory() as db_write:
            with db_write.begin():
                rep_repo = DB3ReportRepository(
                    db_write,
                    storage_root=self._storage_root,
                    protection_guard=self._guard,
                    data_origin=origin,
                    execution_environment=env,
                )
                saved_meta = rep_repo.save_rendered_report(access=access, document=doc, artifact=artifact)

        return saved_meta, doc, artifact

    def generate_deterministic_report(
        self,
        *,
        access: AccessContext,
        audience: ReportAudience,
        report_format: ReportFormat = "html",
        explicit_non_ai_request: bool = False,
        language: ReportLanguage = "ar",
        de_pseudonymize_for_owner: bool = False,
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
        execution_environment: Optional[ReportExecutionEnv] = None,
        data_origin: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[Dict[str, Any], ReportDocument, RenderedReportArtifact]:
        """
        Generates an explicitly requested Non-AI report (`report_origin = 'deterministic_rule_engine'`,
        `analysis_id = None`). NEVER used as an automatic AI fallback!
        """
        if explicit_non_ai_request is not True:
            raise ContractViolationError(
                "EXPLICIT_NON_AI_REQUEST_REQUIRED: Deterministic report must be explicitly requested."
            )
        if language == "ar" and report_format != "html":
            raise ContractViolationError(
                f"LANGUAGE_FORMAT_UNSUPPORTED: Arabic ('ar') is supported only for 'html' reports (got {report_format!r})."
            )
        env = execution_environment or self._env
        origin = data_origin or self._data_origin
        self._assert_not_production_blocked(env, origin)
        ts = now if now is not None else datetime.now(timezone.utc)

        with self._session_factory() as db:
            snapshot, _ = DB3AnalysisInputBuilder(db).build_snapshot(
                access=access,
                analysis_id=f"det-{access.scan_id[:8]}",
            )
            doc = self._builder.build_deterministic_report(
                access=access,
                snapshot=snapshot,
                audience=audience,
                explicit_non_ai_request=True,
                language=language,
                execution_environment=env,
                de_pseudonymize_for_owner=de_pseudonymize_for_owner,
                executive_top_findings_limit=executive_top_findings_limit,
                now=ts,
            )
            artifact = render_report(doc, report_format, now=ts)

        with self._session_factory() as db_write:
            with db_write.begin():
                rep_repo = DB3ReportRepository(
                    db_write,
                    storage_root=self._storage_root,
                    protection_guard=self._guard,
                    data_origin=origin,
                    execution_environment=env,
                )
                saved_meta = rep_repo.save_rendered_report(access=access, document=doc, artifact=artifact)

        return saved_meta, doc, artifact

    def list_scan_reports(self, *, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        with self._session_factory() as db:
            repo = DB3ReportRepository(
                db,
                storage_root=self._storage_root,
                protection_guard=self._guard,
                data_origin=self._data_origin,
                execution_environment=self._env,
            )
            return repo.list_reports_for_scan(access)

    def get_report_metadata(self, *, access: AccessContext, report_id: str) -> Dict[str, Any]:
        with self._session_factory() as db:
            repo = DB3ReportRepository(
                db,
                storage_root=self._storage_root,
                protection_guard=self._guard,
                data_origin=self._data_origin,
                execution_environment=self._env,
            )
            meta = repo.get_report_metadata(access, report_id)
            if meta is None:
                raise RepositoryAccessError("REPORT_NOT_FOUND: Report does not exist in authorized owner/scan scope.")
            return meta

    def download_report(self, *, access: AccessContext, report_id: str) -> Tuple[Dict[str, Any], bytes]:
        with self._session_factory() as db:
            repo = DB3ReportRepository(
                db,
                storage_root=self._storage_root,
                protection_guard=self._guard,
                data_origin=self._data_origin,
                execution_environment=self._env,
            )
            return repo.load_verified_report_artifact(access, report_id)
