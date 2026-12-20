"""
Final Payload Validator for YemScan ISAE (Phase 7 — Section 14).

Executes strict deterministic structural, referential, statistical, budget, prompt-integrity,
and knowledge-governance validation on a `BuiltContextPackage` BEFORE it is submitted to
Phase 4 `FinalPrivacyPolicyGate`.

IMPORTANT SECURITY BOUNDARY:
- Passing `FinalPayloadValidator` guarantees structural, referential, schema, budget, and
  knowledge-governance compliance ONLY.
- It does NOT guarantee secret absence, target de-identification, or Privacy Policy approval.
- EVERY outbound request MUST STILL pass `FinalPrivacyPolicyGate` to obtain an HMAC-signed
  `PrivacyAttestation` before any future Phase 8 provider dispatch.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, List, Optional, Set

from pydantic import ValidationError

from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.contracts.inputs import ExternalAnalysisPayload
from core.ai_analysis.exceptions import CanonicalSerializationError, PayloadValidationError
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy.gate import FORBIDDEN_OUTBOUND_KEYS
from core.ai_analysis.prompts.registry import (
    SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS,
    PromptRegistry,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import canonical_dumps
from core.ai_analysis.context.context_builder import (
    CORE_PROHIBITED_INFERENCES,
    MANDATORY_CONTEXT_SECTIONS,
    BuiltContextPackage,
)
from core.ai_analysis.context.contracts import PayloadValidationIssue, PayloadValidationResult


def _scan_forbidden_keys(node: Any, path: str, found: List[str]) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            k_norm = str(k).strip().lower()
            child_path = f"{path}.{k}" if path else str(k)
            if k_norm in FORBIDDEN_OUTBOUND_KEYS:
                found.append(child_path)
            _scan_forbidden_keys(v, child_path, found)
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            _scan_forbidden_keys(item, f"{path}[{idx}]", found)


def _scan_schema_for_system_exclusive_fields(schema_obj: Any, found: List[str]) -> None:
    if isinstance(schema_obj, Mapping):
        props = schema_obj.get("properties")
        if isinstance(props, Mapping):
            for prop_name in props.keys():
                if str(prop_name) in SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS:
                    found.append(str(prop_name))
        for val in schema_obj.values():
            _scan_schema_for_system_exclusive_fields(val, found)
    elif isinstance(schema_obj, (list, tuple)):
        for item in schema_obj:
            _scan_schema_for_system_exclusive_fields(item, found)


class FinalPayloadValidator:
    """
    Deterministic pre-privacy-gate validator enforcing Phase 7 Section 14 invariants.
    """

    def __init__(
        self,
        *,
        pkb_registry: ProjectKnowledgeRegistry,
        skb_registry: SecurityKnowledgeRegistry,
        prompt_registry: PromptRegistry,
        max_payload_bytes: int = 131_072,
    ) -> None:
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._prompts = prompt_registry
        self._max_payload_bytes = max_payload_bytes

    def validate(
        self,
        package: BuiltContextPackage,
        *,
        usage_policy: KnowledgeUsagePolicy,
        access: Optional[AccessContext] = None,
    ) -> PayloadValidationResult:
        """
        Performs all structural, referential, statistical, prompt, schema, budget,
        and knowledge-governance checks. Never raises on validation issues; returns
        an immutable `PayloadValidationResult` (use `assert_valid` for fail-closed raising).
        """
        issues: List[PayloadValidationIssue] = []

        def _block(code: str, detail: str) -> None:
            issues.append(PayloadValidationIssue(code=code, severity="blocking", detail=detail[:400]))

        env = package.envelope
        manifest = package.context_manifest
        payload = env.external_payload

        # 1. Tenant / Scan AccessContext parity
        if access is not None:
            if manifest.owner_id != access.owner_id or manifest.scan_id != access.scan_id:
                _block(
                    "ACCESS_CONTEXT_SCOPE_MISMATCH",
                    "ContextManifest owner_id/scan_id does not match authorized AccessContext.",
                )

        # 2. Usage policy parity
        if manifest.usage_mode != usage_policy.mode:
            _block(
                "USAGE_POLICY_MODE_MISMATCH",
                f"ContextManifest usage_mode {manifest.usage_mode!r} != usage_policy.mode {usage_policy.mode!r}.",
            )
        if usage_policy.policy_source != "control_plane":
            _block(
                "UNTRUSTED_KNOWLEDGE_POLICY_SOURCE",
                "KnowledgeUsagePolicy must originate exclusively from trusted control_plane.",
            )

        # 3. Trusted prompt bundle version, fingerprint, and system instruction match
        if env.prompt_bundle_version != self._prompts.prompt_bundle_version:
            _block(
                "PROMPT_BUNDLE_VERSION_MISMATCH",
                "Envelope prompt_bundle_version does not match active PromptRegistry.",
            )
        if manifest.prompt_bundle_fingerprint != self._prompts.bundle_fingerprint:
            _block(
                "PROMPT_BUNDLE_FINGERPRINT_MISMATCH",
                "ContextManifest prompt_bundle_fingerprint does not match active PromptRegistry.",
            )
        if env.trusted_repair_directive is not None and not env.trusted_repair_directive.strip().startswith(
            "[TARGETED_CLAIM_REPAIR_DIRECTIVE]"
        ):
            _block(
                "SYSTEM_INSTRUCTION_INTEGRITY_MISMATCH",
                "Envelope trusted_repair_directive does not carry the required trusted control-plane header.",
            )
        else:
            try:
                expected_sys = self._prompts.compose_trusted_system_instruction(
                    env.task_type,
                    trusted_repair_directive=env.trusted_repair_directive,
                )
            except Exception:
                expected_sys = None
            if expected_sys is None or env.system_instruction != expected_sys:
                _block(
                    "SYSTEM_INSTRUCTION_INTEGRITY_MISMATCH",
                    "Envelope system_instruction does not match trusted PromptRegistry output.",
                )

        # 4. Output JSON Schema strict JSON + AIAnalysisPayload model-only enforcement
        try:
            parsed_schema = strict_json_loads(env.output_json_schema_json)
            if not isinstance(parsed_schema, Mapping):
                _block("OUTPUT_SCHEMA_NOT_OBJECT", "Output JSON schema must serialize as a JSON object.")
            else:
                forbidden_schema_fields: List[str] = []
                _scan_schema_for_system_exclusive_fields(parsed_schema, forbidden_schema_fields)
                if forbidden_schema_fields:
                    _block(
                        "SYSTEM_EXCLUSIVE_FIELD_IN_MODEL_SCHEMA",
                        f"Model output schema exposes forbidden fields: {sorted(set(forbidden_schema_fields))}",
                    )
        except CanonicalSerializationError:
            _block("INVALID_OUTPUT_SCHEMA_JSON", "Output JSON schema is not valid strict JSON.")

        # 5. Re-validate ExternalAnalysisPayload strictly via round-trip JSON + forbidden key scan
        outbound_json = canonical_dumps(payload.model_dump(mode="json"))
        outbound_json_bytes = len(outbound_json.encode("utf-8"))
        if len(outbound_json) > 65_536:
            _block(
                "OUTBOUND_PAYLOAD_EXCEEDS_REDACTOR_INSPECTION_LIMIT",
                f"Serialized outbound_payload_json length ({len(outbound_json)} chars) exceeds "
                "SensitiveDataRedactor 65,536-char inspection limit; split into smaller batches.",
            )
        total_bytes = (
            outbound_json_bytes
            + len(env.system_instruction.encode("utf-8"))
            + len(env.output_json_schema_json.encode("utf-8"))
        )
        if total_bytes > self._max_payload_bytes:
            _block(
                "PAYLOAD_BYTE_SIZE_EXCEEDED",
                f"Total serialized request size {total_bytes} bytes exceeds limit {self._max_payload_bytes}.",
            )

        try:
            parsed_payload = strict_json_loads(outbound_json)
            ExternalAnalysisPayload.model_validate(parsed_payload)
            forbidden_paths: List[str] = []
            _scan_forbidden_keys(parsed_payload, "", forbidden_paths)
            if forbidden_paths:
                _block(
                    "FORBIDDEN_OUTBOUND_KEY_DETECTED",
                    f"Forbidden internal key(s) detected in outbound payload: {forbidden_paths[:5]}",
                )
        except (CanonicalSerializationError, ValidationError) as exc:
            _block(
                "EXTERNAL_PAYLOAD_CONTRACT_INVALID",
                f"ExternalAnalysisPayload failed strict contract re-validation: {type(exc).__name__}",
            )

        # 6. Mandatory context sections & prohibited inferences presence
        missing_sections = [s for s in MANDATORY_CONTEXT_SECTIONS if s not in env.sections_present]
        if missing_sections:
            _block("MISSING_MANDATORY_CONTEXT_SECTIONS", f"Missing mandatory context sections: {missing_sections}")
        missing_rules = [r for r in CORE_PROHIBITED_INFERENCES if r not in env.prohibited_inferences]
        if missing_rules:
            _block(
                "MISSING_PROHIBITED_INFERENCE_RULES",
                f"Missing {len(missing_rules)} mandatory epistemic prohibition rule(s).",
            )

        # 7. Token budget compliance
        if not env.token_budget_report.within_budget:
            _block(
                "TOKEN_BUDGET_NOT_MET",
                f"Estimated prompt tokens ({env.token_budget_report.total_estimated_input_tokens}) "
                f"exceed usable budget ({env.token_budget_report.available_prompt_budget}).",
            )

        # 8. Referential integrity across ExternalAnalysisPayload & ContextManifest parity
        asset_aliases = {a.asset_alias for a in payload.assets}
        finding_aliases = {f.finding_alias for f in payload.findings}
        evidence_aliases = {e.evidence_alias for e in payload.evidence}
        eref_aliases = {r.enrichment_ref_alias for r in payload.enrichment_references}

        if tuple(sorted(asset_aliases)) != manifest.asset_aliases:
            _block("MANIFEST_ASSET_PARITY_MISMATCH", "ContextManifest asset_aliases != ExternalAnalysisPayload assets.")
        if tuple(sorted(finding_aliases)) != manifest.finding_aliases:
            _block(
                "MANIFEST_FINDING_PARITY_MISMATCH",
                "ContextManifest finding_aliases != ExternalAnalysisPayload findings.",
            )
        if tuple(sorted(evidence_aliases)) != manifest.evidence_aliases:
            _block(
                "MANIFEST_EVIDENCE_PARITY_MISMATCH",
                "ContextManifest evidence_aliases != ExternalAnalysisPayload evidence.",
            )
        if tuple(sorted(eref_aliases)) != manifest.enrichment_ref_aliases:
            _block(
                "MANIFEST_ENRICHMENT_PARITY_MISMATCH",
                "ContextManifest enrichment_ref_aliases != ExternalAnalysisPayload enrichment_references.",
            )

        for f in payload.findings:
            if f.asset_alias not in asset_aliases:
                _block(
                    "DANGLING_FINDING_ASSET_REF",
                    f"Finding {f.finding_alias} references unknown asset_alias {f.asset_alias}.",
                )
            for ea in f.evidence_aliases:
                if ea not in evidence_aliases:
                    _block(
                        "DANGLING_FINDING_EVIDENCE_REF",
                        f"Finding {f.finding_alias} references unknown evidence_alias {ea}.",
                    )
            for er in f.enrichment_ref_aliases:
                if er not in eref_aliases:
                    _block(
                        "DANGLING_FINDING_ENRICHMENT_REF",
                        f"Finding {f.finding_alias} references unknown enrichment_ref_alias {er}.",
                    )

        # 9. Statistics scope consistency (full_scan vs batch)
        if payload.payload_scope == "full_scan":
            if payload.batch_statistics is not None:
                _block(
                    "UNEXPECTED_BATCH_STATISTICS_IN_FULL_SCAN",
                    "batch_statistics must be None when payload_scope='full_scan'.",
                )
            if payload.computed_statistics.total_observations != len(payload.findings):
                _block(
                    "FULL_SCAN_FINDING_COUNT_MISMATCH",
                    "computed_statistics.total_observations != len(payload.findings) in full_scan scope.",
                )
        elif payload.payload_scope == "batch":
            if payload.batch_statistics is None:
                _block("MISSING_BATCH_STATISTICS", "batch_statistics is required when payload_scope='batch'.")
            elif payload.batch_statistics.total_observations != len(payload.findings):
                _block(
                    "BATCH_FINDING_COUNT_MISMATCH",
                    "batch_statistics.total_observations != len(payload.findings) in batch scope.",
                )

        # 10. Knowledge Governance & Registry Re-Verification (ZERO bypass!)
        pkb_ids = set(manifest.selected_pkb_ids)
        skb_ids = set(manifest.selected_skb_ids)
        expected_kb_ids = pkb_ids | skb_ids
        actual_snippet_ids: Set[str] = set()

        for snip in payload.knowledge_snippets:
            if snip.knowledge_id in actual_snippet_ids:
                _block(
                    "DUPLICATE_KNOWLEDGE_SNIPPET",
                    f"Duplicate knowledge snippet {snip.knowledge_id} in outbound payload.",
                )
            actual_snippet_ids.add(snip.knowledge_id)

            if snip.knowledge_id.startswith("PKB-"):
                try:
                    pkb_item = self._pkb.get(snip.knowledge_id, require_approved=False)
                except Exception:
                    _block(
                        "UNKNOWN_PKB_SNIPPET",
                        f"PKB snippet {snip.knowledge_id} not found in trusted ProjectKnowledgeRegistry.",
                    )
                    continue
                if not pkb_item.allow_external_use:
                    _block(
                        "INTERNAL_PKB_LEAK_BLOCKED",
                        f"PKB item {snip.knowledge_id} is marked internal-only (allow_external_use=False).",
                    )
            elif snip.knowledge_id.startswith("SKB-"):
                try:
                    skb_item = self._skb.get(snip.knowledge_id, allow_untrusted_inspection=True)
                except Exception:
                    _block(
                        "UNKNOWN_SKB_SNIPPET",
                        f"SKB snippet {snip.knowledge_id} not found in trusted SecurityKnowledgeRegistry.",
                    )
                    continue
                if not skb_item.allow_external_use:
                    _block(
                        "INTERNAL_SKB_LEAK_BLOCKED",
                        f"SKB item {snip.knowledge_id} is marked internal-only (allow_external_use=False).",
                    )
                try:
                    usage_policy.assert_item_allowed(skb_item, for_external_projection=True)
                except Exception:
                    _block(
                        "GOVERNANCE_INELIGIBLE_SKB_SNIPPET",
                        f"SKB item {snip.knowledge_id} ineligible under usage_policy.mode={usage_policy.mode!r} "
                        f"(governance_state={skb_item.governance_state.value!r}, "
                        f"human_signoff={skb_item.human_signoff_status.value!r}).",
                    )
            else:
                _block(
                    "UNRECOGNIZED_KNOWLEDGE_ID_PREFIX",
                    f"Knowledge snippet {snip.knowledge_id} does not belong to PKB-* or SKB-*.",
                )

        if actual_snippet_ids != expected_kb_ids:
            _block(
                "MANIFEST_KNOWLEDGE_PARITY_MISMATCH",
                "ContextManifest selected_pkb_ids/selected_skb_ids != ExternalAnalysisPayload knowledge_snippets.",
            )

        blocking_cnt = sum(1 for i in issues if i.severity == "blocking")
        warning_cnt = sum(1 for i in issues if i.severity == "warning")
        return PayloadValidationResult(
            valid=(blocking_cnt == 0),
            blocking_issue_count=blocking_cnt,
            warning_issue_count=warning_cnt,
            issues=tuple(issues),
        )

    def assert_valid(
        self,
        package: BuiltContextPackage,
        *,
        usage_policy: KnowledgeUsagePolicy,
        access: Optional[AccessContext] = None,
    ) -> PayloadValidationResult:
        """Validates `package` and raises `PayloadValidationError` on ANY blocking failure (Fail-Closed)."""
        res = self.validate(package, usage_policy=usage_policy, access=access)
        if not res.valid:
            codes = tuple(sorted({iss.code for iss in res.issues if iss.severity == "blocking"}))
            raise PayloadValidationError(
                f"FinalPayloadValidator rejected outbound package ({', '.join(codes)}).",
                reason_codes=codes,
            )
        return res
