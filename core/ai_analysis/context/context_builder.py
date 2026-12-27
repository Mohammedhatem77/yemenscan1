"""
Central Context Builder & Context Manifest Generator (Phase 7 — Sections 11, 16, 17).

Orchestrates the exact Phase 7 context pipeline BEFORE FinalPayloadValidator & FinalPrivacyPolicyGate:
1. Verify `DeepImmutableSnapshot` integrity and `AccessContext` ownership isolation.
2. Build `RetrievalQuery` (sanitized structural metadata ONLY — never raw target data).
3. Execute `DeterministicKnowledgeRetriever` enforcing `KnowledgeUsagePolicy`.
4. Build allowlisted, pseudonymized, redacted `ExternalAnalysisPayload` via Phase 4 `ExternalPayloadBuilder`.
5. Inspect untrusted evidence texts with Phase 4 `UntrustedContentGuard` (preserving Control Plane immutability).
6. Fit optional knowledge & verify token budget via `TokenBudgetManager`.
7. Wrap untrusted scan payload with clear trust-boundary delimiters (`UntrustedContentGuard.wrap_untrusted_data`)
   keeping Trusted System Instructions strictly separate from Untrusted Data.
8. Generate deterministic `ContextManifest` (internal audit artifact ONLY) with `context_content_hash`.
"""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from core.ai_analysis.contracts.inputs import AnalysisInput, VersionManifest
from core.ai_analysis.contracts.provenance import DataLimitationRecord
from core.ai_analysis.exceptions import ContractViolationError, CrossTenantViolationError
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy import (
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    ExternalPayloadBuilder,
    ExternalTransportPolicy,
    PayloadBuildResult,
    PrivacyPolicyConfig,
    SensitiveDataRedactor,
    StrictPseudonymizer,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.security import UntrustedContentGuard
from core.ai_analysis.serialization import CANONICAL_SERIALIZATION_VERSION, canonical_dumps, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.contracts import (
    CONTEXT_CONTRACT_VERSION,
    ContextManifest,
    PlannedBatch,
    RetrievalManifest,
    RetrievalPolicyConfig,
    StructuredContextEnvelope,
    TokenBudgetConfig,
)
from core.ai_analysis.context.retrieval import DeterministicKnowledgeRetriever, build_retrieval_query
from core.ai_analysis.context.token_budget import TokenBudgetManager

MANDATORY_CONTEXT_SECTIONS: Tuple[str, ...] = (
    "trusted_system_instructions",
    "task_definition",
    "project_scope_and_boundaries",
    "project_knowledge",
    "security_knowledge",
    "observed_facts",
    "enriched_facts",
    "computed_facts",
    "asset_context",
    "finding_context",
    "evidence_context",
    "data_availability",
    "scan_coverage",
    "analysis_scope",
    "data_limitations",
    "prohibited_inferences",
    "output_contract",
)

CORE_PROHIBITED_INFERENCES: Tuple[str, ...] = (
    "Never treat an open port automatically as a vulnerability.",
    "Never claim HTTP 500 proves SQL Injection, an unhandled exception, database access, or a confirmed vulnerability.",
    "Never conclude BOLA solely from API route or Swagger/OpenAPI discovery.",
    "Never treat technology/banner detection alone as proof that a CVE applies.",
    "Never treat missing CVSS as CVSS 0.0 or zero severity.",
    "Never treat absence from CISA KEV as proof of non-exploitation.",
    "Never interpret EPSS as the probability a specific organization will be breached.",
    "Never treat High/Critical CVSS as proof of active or successful exploitation.",
    "Never conclude Zero Findings proves the target is secure or safe.",
    "Never present a cross-finding correlation as a confirmed attack path.",
)


class BuiltContextPackage:
    """Immutable in-memory package pairing `StructuredContextEnvelope`, `ContextManifest`, `RetrievalManifest`, and `PayloadBuildResult`."""

    def __init__(
        self,
        *,
        envelope: StructuredContextEnvelope,
        context_manifest: ContextManifest,
        retrieval_manifest: RetrievalManifest,
        payload_build_result: PayloadBuildResult,
    ) -> None:
        self.envelope = envelope
        self.context_manifest = context_manifest
        self.retrieval_manifest = retrieval_manifest
        self.payload_build_result = payload_build_result


class ContextBuilder:
    """
    Central Phase 7 Context Builder. Strictly assembles governed, trust-separated, pseudonymized,
    and token-budgeted contexts WITHOUT invoking any AI model or modifying authoritative facts.
    """

    def __init__(
        self,
        *,
        pkb_registry: ProjectKnowledgeRegistry,
        skb_registry: SecurityKnowledgeRegistry,
        prompt_registry: PromptRegistry,
        retrieval_policy: Optional[RetrievalPolicyConfig] = None,
        token_budget_config: Optional[TokenBudgetConfig] = None,
        payload_builder: Optional[ExternalPayloadBuilder] = None,
        untrusted_guard: Optional[UntrustedContentGuard] = None,
    ) -> None:
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._prompts = prompt_registry
        self._retrieval_policy = retrieval_policy if retrieval_policy is not None else RetrievalPolicyConfig()
        self._retriever = DeterministicKnowledgeRetriever(
            pkb_registry=pkb_registry,
            skb_registry=skb_registry,
            policy_config=self._retrieval_policy,
        )
        self._budget = TokenBudgetManager(token_budget_config if token_budget_config is not None else TokenBudgetConfig())
        self._payload_builder = payload_builder if payload_builder is not None else ExternalPayloadBuilder()
        self._guard = untrusted_guard if untrusted_guard is not None else UntrustedContentGuard()

    def build_context(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        pseudonymizer: StrictPseudonymizer,
        task_type: AnalysisTaskType,
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        planned_batch: Optional[PlannedBatch] = None,
        privacy_policy_config: Optional[PrivacyPolicyConfig] = None,
        model_id_for_control_plane: str = "gemini-3.8-flash",
        extra_origin_ips: Tuple[str, ...] = (),
        trusted_repair_directive: Optional[str] = None,
    ) -> BuiltContextPackage:
        """
        Constructs a complete, verified `BuiltContextPackage` for either a full-scan task or one `PlannedBatch`.
        Strictly enforces `KnowledgeUsagePolicy` (defaults to `production_default()`).
        """
        if not snapshot.verify_integrity():
            raise ContractViolationError("DeepImmutableSnapshot failed integrity verification before context build.")

        inp: AnalysisInput = snapshot.analysis_input
        if inp.owner_id != access.owner_id or inp.scan_id != access.scan_id:
            raise CrossTenantViolationError("AccessContext does not match snapshot owner_id/scan_id.")

        active_usage_policy = usage_policy if usage_policy is not None else KnowledgeUsagePolicy.production_default()
        effective_task = planned_batch.task_type if planned_batch is not None else task_type
        batch_id = planned_batch.batch_id if planned_batch is not None else "batch_full_0001"
        payload_scope = planned_batch.payload_scope if planned_batch is not None else "full_scan"
        batch_fids: Optional[Sequence[str]] = (
            planned_batch.finding_ids if (planned_batch is not None and payload_scope == "batch") else None
        )
        batch_aids: Optional[Sequence[str]] = (
            planned_batch.asset_ids if (planned_batch is not None and payload_scope == "batch" and planned_batch.asset_ids) else None
        )
        allow_empty_fbatch: bool = bool(planned_batch is not None and payload_scope == "batch" and not batch_fids)

        # 1. Trusted System Instruction & Output Schema (immutable Control Plane)
        cleaned_repair_dir = trusted_repair_directive.strip() if trusted_repair_directive else None
        sys_instruction = self._prompts.compose_trusted_system_instruction(
            effective_task,
            trusted_repair_directive=cleaned_repair_dir,
        )
        output_schema_json = self._prompts.output_schema_json

        cp_policy = privacy_policy_config if privacy_policy_config is not None else PrivacyPolicyConfig()
        cp_transport = ExternalTransportPolicy()
        cp_before = UntrustedContentGuard.capture_control_plane_snapshot(
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            privacy_policy=cp_policy,
            transport_policy=cp_transport,
            system_instruction=sys_instruction,
            model_id=model_id_for_control_plane,
        )

        # 2. Deterministic Knowledge Retrieval (enforcing KnowledgeUsagePolicy BEFORE ranking)
        query = build_retrieval_query(inp, task_type=effective_task, batch_finding_ids=batch_fids)
        retrieval_res = self._retriever.retrieve(query, usage_policy=active_usage_policy)

        # 3. Initial External Payload build (without knowledge yet) to measure exact payload/evidence budget
        prelim_build = self._payload_builder.build(
            snapshot,
            access=access,
            pseudonymizer=pseudonymizer,
            payload_scope=payload_scope,  # type: ignore[arg-type]
            batch_finding_ids=batch_fids,
            batch_asset_ids=batch_aids,
            allow_empty_finding_batch=allow_empty_fbatch,
            external_knowledge_snippets=(),
            extra_origin_ips=extra_origin_ips,
        )
        ev_combined = "\n".join(e.sanitized_pseudonymized_excerpt or "" for e in prelim_build.payload.evidence)

        # 4. Fit Knowledge & Verify Conservative Token Budget
        fitted_snippets, budget_report = self._budget.fit_knowledge_and_evaluate(
            system_instruction=sys_instruction,
            output_schema_json=output_schema_json,
            payload_without_knowledge_json=prelim_build.payload.model_dump_json(),
            evidence_text_combined=ev_combined,
            knowledge_snippets=retrieval_res.external_snippets,
            selection_records=retrieval_res.manifest.selected_items,
            fail_if_over_budget=True,
        )

        # 5. Final Allowlisted External Payload with fitted governed snippets
        final_build = self._payload_builder.build(
            snapshot,
            access=access,
            pseudonymizer=pseudonymizer,
            payload_scope=payload_scope,  # type: ignore[arg-type]
            batch_finding_ids=batch_fids,
            batch_asset_ids=batch_aids,
            allow_empty_finding_batch=allow_empty_fbatch,
            external_knowledge_snippets=fitted_snippets,
            extra_origin_ips=extra_origin_ips,
        )

        # 6. Inspect Untrusted Evidence for prompt-injection signals (heuristic, non-destructive) & wrap boundary
        signals: List[str] = []
        for ev in final_build.payload.evidence:
            if ev.sanitized_pseudonymized_excerpt:
                insp = self._guard.inspect_text(ev.sanitized_pseudonymized_excerpt, source_kind="evidence_excerpt")
                for sig in insp.risk_indicators:
                    if sig not in signals:
                        signals.append(sig)
        for f in final_build.payload.findings:
            insp = self._guard.inspect_text(
                f"{f.title_sanitized} {f.description_sanitized or ''}", source_kind="finding_text"
            )
            for sig in insp.risk_indicators:
                if sig not in signals:
                    signals.append(sig)

        raw_external_json = canonical_dumps(final_build.payload.model_dump(mode="json"))
        delimited_payload = self._guard.wrap_untrusted_data_envelope(
            "EXTERNAL_ANALYSIS_PAYLOAD_JSON",
            raw_external_json,
        )

        # 7. Assert Control Plane remained 100% immutable across untrusted evidence inspection
        cp_after = UntrustedContentGuard.capture_control_plane_snapshot(
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            privacy_policy=cp_policy,
            transport_policy=cp_transport,
            system_instruction=sys_instruction,
            model_id=model_id_for_control_plane,
        )
        UntrustedContentGuard.assert_control_plane_unchanged(cp_before, cp_after)

        # 8. Build StructuredContextEnvelope & ContextManifest
        envelope = StructuredContextEnvelope(
            task_type=effective_task,
            batch_id=batch_id,
            prompt_bundle_version=self._prompts.prompt_bundle_version,
            system_instruction=sys_instruction,
            trusted_repair_directive=cleaned_repair_dir,
            output_json_schema_json=output_schema_json,
            external_payload=final_build.payload,
            delimited_untrusted_payload_json=delimited_payload,
            sections_present=MANDATORY_CONTEXT_SECTIONS,
            prohibited_inferences=CORE_PROHIBITED_INFERENCES,
            untrusted_signals_detected=tuple(sorted(signals)),
            token_budget_report=budget_report,
        )

        fitted_ids = {s.knowledge_id for s in fitted_snippets}
        selected_pkb_ids = tuple(sorted(it.knowledge_id for it in retrieval_res.pkb_items if it.knowledge_id in fitted_ids))
        selected_skb_ids = tuple(sorted(it.knowledge_id for it in retrieval_res.skb_items if it.knowledge_id in fitted_ids))

        expected_units = (
            planned_batch.owned_unit_keys
            if planned_batch is not None
            else (f"scan_level_synthesis:{inp.scan_id}",)
        )
        kb_lims = list(retrieval_res.manifest.limitations)
        if budget_report.dropped_optional_knowledge_ids:
            kb_lims.append(
                f"Optional knowledge snippets excluded for token budget: {', '.join(budget_report.dropped_optional_knowledge_ids)}."
            )

        context_hash = sha256_canonical(
            {
                "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
                "context_contract_version": CONTEXT_CONTRACT_VERSION,
                "input_fingerprint": inp.input_fingerprint,
                "task_type": effective_task.value,
                "batch_id": batch_id,
                "usage_mode": active_usage_policy.mode,
                "pkb_version": self._pkb.kb_version,
                "skb_version": self._skb.kb_version,
                "pkb_bundle_fingerprint": self._pkb.manifest.bundle_fingerprint,
                "skb_bundle_fingerprint": self._skb.bundle_fingerprint,
                "prompt_bundle_version": self._prompts.prompt_bundle_version,
                "prompt_bundle_fingerprint": self._prompts.bundle_fingerprint,
                "retrieval_policy_version": self._retrieval_policy.retrieval_policy_version,
                "retrieval_fingerprint": retrieval_res.manifest.retrieval_fingerprint,
                "privacy_policy_version": cp_policy.privacy_policy_version,
                "redaction_policy_version": cp_policy.redaction_policy_version,
                "external_payload": final_build.payload.model_dump(mode="json"),
                "system_instruction": sys_instruction,
                "output_schema_sha256": self._prompts.output_schema_sha256,
            }
        )

        ctx_manifest = ContextManifest(
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=inp.analysis_id,
            input_fingerprint=inp.input_fingerprint,
            task_type=effective_task,
            batch_id=batch_id,
            usage_mode=active_usage_policy.mode,
            expected_analysis_unit_keys=expected_units,
            included_analysis_unit_keys=expected_units,
            asset_aliases=tuple(sorted(a.asset_alias for a in final_build.payload.assets)),
            finding_aliases=tuple(sorted(f.finding_alias for f in final_build.payload.findings)),
            evidence_aliases=tuple(sorted(e.evidence_alias for e in final_build.payload.evidence)),
            enrichment_ref_aliases=tuple(sorted(r.enrichment_ref_alias for r in final_build.payload.enrichment_references)),
            selected_pkb_ids=selected_pkb_ids,
            selected_skb_ids=selected_skb_ids,
            pkb_version=self._pkb.kb_version,
            skb_version=self._skb.kb_version,
            pkb_bundle_fingerprint=self._pkb.manifest.bundle_fingerprint,
            skb_bundle_fingerprint=self._skb.bundle_fingerprint,
            prompt_bundle_version=self._prompts.prompt_bundle_version,
            prompt_bundle_fingerprint=self._prompts.bundle_fingerprint,
            retrieval_policy_version=self._retrieval_policy.retrieval_policy_version,
            retrieval_fingerprint=retrieval_res.manifest.retrieval_fingerprint,
            privacy_policy_version=cp_policy.privacy_policy_version,
            redaction_policy_version=cp_policy.redaction_policy_version,
            token_budget_config=self._budget.config,
            data_limitations=final_build.payload.data_limitations,
            knowledge_limitations=tuple(kb_lims),
            context_content_hash=context_hash,
        )

        return BuiltContextPackage(
            envelope=envelope,
            context_manifest=ctx_manifest,
            retrieval_manifest=retrieval_res.manifest,
            payload_build_result=final_build,
        )
