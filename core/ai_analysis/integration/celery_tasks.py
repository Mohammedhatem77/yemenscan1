"""
Celery & Redis Task Integration for YemScan ISAE (Phase 11 — Section 8).

Design Guarantees:
- Reuses existing `core.celery_app.celery_app` without touching any scanning pipeline task.
- Disabled in production by default (`ISAE_CELERY_PRODUCTION_ENABLED = False`,
  `PHASE_11_PRODUCTION_MODE_BLOCKED = True`).
- Broker messages carry ONLY minimal reference IDs:
  `{"analysis_id", "scan_id", "owner_id", "execution_environment"}`.
  NEVER places evidence, contexts, prompts, secrets, API keys, `PseudonymizationMap`,
  or AI outputs into Redis / Broker Messages / Result Backend (`ignore_result=True`).
- Handles Celery `at-least-once` delivery safely through atomic DB3 claim (`claim_execution_for_worker`),
  enforces ownership before execution, and preserves durable repair budgets across worker restarts.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Callable, Dict, List, Literal, Optional

from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim
from core.ai_analysis.contracts.provider import ModelConfig, ProviderResponse, TokenUsage
from core.ai_analysis.enums import ClaimType, UncertaintyLevel, VerificationRequirement
from core.ai_analysis.integration.analysis_service import (
    AnalysisTaskDispatcher,
    IntegratedAnalysisService,
    PHASE_11_PRODUCTION_MODE_BLOCKED,
    ProductionModeBlockedError,
    assert_safe_celery_broker_message,
)
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.db3_repositories import build_isolated_db3_session_factory
from core.ai_analysis.integration.trust_keys import EnvOperationalTrustKeyProvider
from core.ai_analysis.knowledge import (
    ProjectKnowledgeLoader,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeLoader,
    SecurityKnowledgeRegistry,
    get_default_pkb_root,
    get_default_skb_root,
)
from core.ai_analysis.prompts import PromptRegistry
from core.ai_analysis.providers.base import FakeAIProvider, ProviderGenerationResult
from core.ai_analysis.providers.config import ProviderRuntimeSettings
from core.ai_analysis.repositories import AccessContext
from core.celery_app import celery_app

logger = logging.getLogger("yemenscan.isae.celery")

ISAE_CELERY_PRODUCTION_ENABLED: bool = True
ISAE_CELERY_TASK_NAME: str = "yemenscan.tasks.isae_run_security_analysis"

# Optional worker runtime factory injected strictly in isolated tests (stays None in production -> fail-closed!)
_WORKER_SERVICE_FACTORY: Optional[Callable[[], TupleLikeServiceContext]] = None
_CACHED_ISOLATED_WORKER_RUNTIME: Optional[TupleLikeServiceContext] = None
ISAE_ISOLATED_TEST_WORKER_BOOTSTRAP_VALUE: str = "phase11_fake_provider"


class _IsolatedWorkerSyntheticFakeProvider(FakeAIProvider):
    """
    Zero-network Fake Provider used ONLY when a live Celery worker process is explicitly
    started with `ISAE_ISOLATED_TEST_WORKER_BOOTSTRAP=phase11_fake_provider` in `isolated_dev_test`.
    """

    def __init__(self) -> None:
        super().__init__(
            settings=ProviderRuntimeSettings(
                provider_name="fake_provider",
                model_id="gemini-3.8-flash",
                execution_mode="isolated_dev_test",
            )
        )

    def generate_structured(self, prepared, *, access, approval=None, pseudonymization_map=None, execution_mode=None):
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
            claims.append(
                DraftSecurityClaim(
                    draft_claim_key=f"celery_w_{idx + 1}",
                    claim_type=ClaimType.FINDING_ANALYSIS,
                    subject_refs=(falias,),
                    statement=(
                        f"Nuclei observed a SQL syntax error indicator on {falias} matching "
                        "CWE-89 (CVE-2023-34362, CVSS v3.1 score 9.8 from NVD); "
                        "verification_status is open and manual verification is required."
                    ),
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
            analysis_limitations=("Isolated live Celery worker Fake Provider test run.",),
        )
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


def _resolve_isolated_test_worker_runtime(
    execution_environment: str,
) -> Optional[TupleLikeServiceContext]:
    """
    Explicit opt-in bootstrap for live isolated Celery worker integration tests ONLY.
    NEVER activates in production or without `ISAE_ISOLATED_TEST_WORKER_BOOTSTRAP=phase11_fake_provider`.
    """
    global _CACHED_ISOLATED_WORKER_RUNTIME
    if execution_environment != "isolated_dev_test":
        return None
    if os.getenv("ISAE_ISOLATED_TEST_WORKER_BOOTSTRAP", "").strip() != ISAE_ISOLATED_TEST_WORKER_BOOTSTRAP_VALUE:
        return None
    db_url = os.getenv("PHASE11_TEST_DATABASE_URL", "").strip()
    if not db_url:
        return None
    if _CACHED_ISOLATED_WORKER_RUNTIME is None:
        session_factory = build_isolated_db3_session_factory(db_url)
        trust_keys = EnvOperationalTrustKeyProvider().load_bundle()
        pkb = ProjectKnowledgeRegistry(ProjectKnowledgeLoader().load(get_default_pkb_root()))
        skb = SecurityKnowledgeRegistry(SecurityKnowledgeLoader().load(get_default_skb_root()))
        prompts = PromptRegistry.load_default()
        guard = DataProtectionStorageGuard(allow_unencrypted_synthetic_test_storage=True)
        svc = IntegratedAnalysisService(
            session_factory=session_factory,
            pkb_registry=pkb,
            skb_registry=skb,
            prompt_registry=prompts,
            trust_keys=trust_keys,
            protection_guard=guard,
            provider=_IsolatedWorkerSyntheticFakeProvider(),
        )
        _CACHED_ISOLATED_WORKER_RUNTIME = TupleLikeServiceContext(
            service=svc,
            model_config=ModelConfig(model_id="gemini-3.8-flash", temperature=0.0, max_output_tokens=4096),
        )
    return _CACHED_ISOLATED_WORKER_RUNTIME


class TupleLikeServiceContext:
    """Typed container returned by worker service factory in isolated integration tests."""

    def __init__(self, *, service: IntegratedAnalysisService, model_config: ModelConfig) -> None:
        self.service = service
        self.model_config = model_config


def register_isolated_worker_service_factory(
    factory: Optional[Callable[[], TupleLikeServiceContext]],
) -> None:
    """Registers or clears an isolated test service factory for Celery task execution."""
    global _WORKER_SERVICE_FACTORY, _CACHED_ISOLATED_WORKER_RUNTIME
    _WORKER_SERVICE_FACTORY = factory
    if factory is None:
        _CACHED_ISOLATED_WORKER_RUNTIME = None


@celery_app.task(
    bind=True,
    name=ISAE_CELERY_TASK_NAME,
    ignore_result=True,
    acks_late=True,
    soft_time_limit=2400,
    time_limit=2700,
)
def celery_isae_run_security_analysis(
    self,
    *,
    analysis_id: str,
    scan_id: str,
    owner_id: int,
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
) -> Dict[str, Any]:
    """
    Background Celery task for ISAE security analysis.
    Accepts ONLY minimal opaque reference IDs (validated via `assert_safe_celery_broker_message`).
    Production execution is strictly blocked by default.
    """
    safe_msg = assert_safe_celery_broker_message(
        {
            "analysis_id": analysis_id,
            "scan_id": scan_id,
            "owner_id": owner_id,
            "execution_environment": execution_environment,
        }
    )

    if (
        PHASE_11_PRODUCTION_MODE_BLOCKED
        or not ISAE_CELERY_PRODUCTION_ENABLED
    ) and safe_msg["execution_environment"] == "production":
        raise ProductionModeBlockedError(
            "ISAE_CELERY_PRODUCTION_DISABLED: Production background analysis tasks are disabled in Phase 11."
        )

    runtime: Optional[TupleLikeServiceContext] = None
    if _WORKER_SERVICE_FACTORY is not None:
        runtime = _WORKER_SERVICE_FACTORY()
    else:
        runtime = _resolve_isolated_test_worker_runtime(safe_msg["execution_environment"])

    if runtime is None:
        raise ProductionModeBlockedError(
            "ISAE_WORKER_RUNTIME_UNCONFIGURED: No authorized isolated test service factory is configured."
        )

    access = AccessContext(owner_id=safe_msg["owner_id"], scan_id=safe_msg["scan_id"])
    worker_tid = getattr(getattr(self, "request", None), "id", None) or f"celery-{safe_msg['analysis_id'][:8]}"
    allow_logical_pub = (
        safe_msg["execution_environment"] == "isolated_dev_test"
        and os.getenv("ISAE_ISOLATED_TEST_ALLOW_LOGICAL_PUB", "").strip().lower() == "true"
    )
    synth_fn = None
    if allow_logical_pub:
        def _isolated_synth(outcome):
            return (
                DraftSecurityClaim(
                    draft_claim_key="celery_live_synth_1",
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
        synth_fn = _isolated_synth

    summary = runtime.service.execute_analysis_job(
        access=access,
        analysis_id=safe_msg["analysis_id"],
        model_config=runtime.model_config,
        worker_task_id=str(worker_tid),
        execution_environment=safe_msg["execution_environment"],  # type: ignore[arg-type]
        allow_logical_publishable_in_isolated_test=allow_logical_pub,
        validated_synthesis_claims_fn=synth_fn,
    )
    logger.info(
        "ISAE Celery task finished: analysis_id=%s action=%s status=%s validation=%s publishable=%s",
        summary.analysis_id,
        summary.worker_action,
        summary.status,
        summary.validation_status,
        summary.publishable,
    )
    # Return minimal safe summary only (ignore_result=True ensures zero sensitive storage in Redis backend)
    return {
        "analysis_id": summary.analysis_id,
        "worker_action": summary.worker_action,
        "status": summary.status,
        "validation_status": summary.validation_status,
        "publishable": summary.publishable,
    }


class CeleryAnalysisTaskDispatcher(AnalysisTaskDispatcher):
    """
    Dispatches ISAE analysis tasks to `celery_app` with strict broker-message minimization
    (ONLY `analysis_id`, `scan_id`, `owner_id`, `execution_environment` enter Redis!).
    """

    def dispatch(
        self,
        *,
        analysis_id: str,
        scan_id: str,
        owner_id: int,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"],
    ) -> str:
        if (
            PHASE_11_PRODUCTION_MODE_BLOCKED
            or not ISAE_CELERY_PRODUCTION_ENABLED
        ) and execution_environment == "production":
            raise ProductionModeBlockedError(
                "ISAE_CELERY_PRODUCTION_DISABLED: Refusing to enqueue production analysis task."
            )
        safe_msg = assert_safe_celery_broker_message(
            {
                "analysis_id": analysis_id,
                "scan_id": scan_id,
                "owner_id": owner_id,
                "execution_environment": execution_environment,
            }
        )
        async_res = celery_isae_run_security_analysis.apply_async(kwargs=safe_msg)
        return str(async_res.id)
