"""
Independent Validation Gates VG-01 through VG-04 (Phase 10 — Sections 8–11):
- VG-01: OutputSchemaGate (reuses Phase 8 StructuredOutputParser + batch response finish_reason/truncation/duplicate-key checks)
- VG-02: ImmutableFactBoundaryGate (blocks system fields, P1-P5, risk_priority, fabricated confidence %)
- VG-03: ScopeAndTenantIsolationGate (strict owner/scan/batch/subject isolation; IMMEDIATE NON-REPAIRABLE REJECT)
- VG-04: EvidenceExistenceAndBindingGate (exists + bound to claim's own subject + exposed in batch context)
"""

from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from pydantic import ValidationError

from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.contracts.claims import AIAnalysisPayload
from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.enums import ClaimType, UncertaintyLevel
from core.ai_analysis.exceptions import CanonicalSerializationError
from core.ai_analysis.prompts.registry import SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS
from core.ai_analysis.serialization import sha256_canonical
from core.ai_analysis.validation.contracts import ValidationCapabilityClass
from core.ai_analysis.validation.gates.base import (
    ValidationGateInput,
    ValidationGateOutput,
    ValidationGate,
)
from core.ai_analysis.validation.semantic_checks import (
    BANNED_PRIORITY_RE,
    FABRICATED_CONFIDENCE_RE,
    SYSTEM_STATE_OVERRIDE_IN_TEXT_RE,
    iter_all_claim_prose_fields,
    search_unnegated_clauses,
)

_FORBIDDEN_INTERNAL_REF_PATTERNS = (
    re.compile(r"\b(?:owner_id|user_id|tenant_id)\s*[:=]\s*\d+", re.IGNORECASE),
    re.compile(r"\b(?:other_owner|other_tenant|foreign_scan)\b", re.IGNORECASE),
)

_INTERNAL_CORP_ASSET_ASSERTION_RE = re.compile(
    r"(?:"
    r"\b(?:authorized\s+internal\s+(?:corporate\s+)?asset|internal\s+organizational\s+server|"
    r"owned\s+internal\s+infrastructure|corporate\s+owned\s+internal\s+host)\b|"
    r"(?:أصل\s+داخلي\s+(?:مصرح\s+به|مؤسسي\s+مؤكد)|خادم\s+داخلي\s+مملوك\s+للمؤسسة|بنية\s+تحتية\s+داخلية\s+مؤكدة)"
    r")",
    re.IGNORECASE,
)

_VALID_FINISH_REASONS = frozenset({"STOP", "stop", "END_TURN", "end_turn"})


class OutputSchemaGate(ValidationGate):
    """VG-01 — Verifies AIAnalysisPayload schema, strict duplicate-key JSON parsing, finish_reason, truncation, and draft_claim_key uniqueness."""

    gate_id = "VG-01"
    gate_name = "OutputSchemaGate"
    inputs_used = ("batch_records", "draft_claims", "raw_batch_json_texts", "raw_batch_payloads")
    capability_classes = (ValidationCapabilityClass.DETERMINISTIC,)
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []

        # 1. Re-validate raw JSON text via shared strict_json_loads + AIAnalysisPayload AND verify
        #    delivered CollectedDraftClaimRecords match the parsed raw JSON verbatim (Section 7 anti-swap check!)
        claims_by_batch: Dict[str, List[dict]] = {}
        for item in gate_input.claim_items:
            claims_by_batch.setdefault(item.record.batch_id, []).append(
                item.record.claim.model_dump(mode="json")
            )

        for batch_id, raw_text in gate_input.raw_batch_json_texts.items():
            try:
                parsed_obj = strict_json_loads(raw_text)
                if not isinstance(parsed_obj, dict):
                    raise ValueError("Top-level AIAnalysisPayload JSON must be an object.")
                parsed_payload = AIAnalysisPayload.model_validate(parsed_obj)
            except (CanonicalSerializationError, ValidationError, ValueError, TypeError) as exc:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="SCHEMA_INVALID",
                        severity="blocking_reject",
                        claim_id=None,
                        field_path=f"batches.{batch_id}.raw_response",
                        detail=f"Raw model JSON failed strict AIAnalysisPayload parsing ({type(exc).__name__}).",
                        repairable=True,
                    )
                )
                continue

            parsed_digest = sha256_canonical([c.model_dump(mode="json") for c in parsed_payload.claims])
            delivered_digest = sha256_canonical(claims_by_batch.get(batch_id, []))
            if parsed_digest != delivered_digest:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="HANDOFF_DRAFT_CLAIMS_TAMPERED",
                        severity="blocking_reject",
                        claim_id=None,
                        field_path=f"batches.{batch_id}.draft_claims",
                        detail=(
                            f"Delivered draft claims for batch {batch_id} do not match the parsed raw response payload."
                        ),
                        repairable=False,
                    )
                )

        # 2. Verify batch finish_reason & absence of truncation / safety block
        for rec in gate_input.context.batch_records:
            if rec.finish_reason is not None and rec.finish_reason not in _VALID_FINISH_REASONS:
                code = "OUTPUT_TRUNCATED" if "MAX" in rec.finish_reason.upper() or "LENGTH" in rec.finish_reason.upper() else "INCOMPLETE_OR_BLOCKED_RESPONSE"
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code=code,
                        severity="blocking_reject",
                        claim_id=None,
                        field_path=f"batches.{rec.batch_id}.finish_reason",
                        detail=f"Batch {rec.batch_id} ended with non-complete finish_reason={rec.finish_reason!r}.",
                        repairable=True,
                    )
                )

        # 3. Verify unique draft_claim_key within each batch AND valid re-serialization of every DraftSecurityClaim
        seen_keys_by_batch: Dict[str, Set[str]] = {}
        for item in gate_input.claim_items:
            bid = item.record.batch_id
            dkey = item.record.claim.draft_claim_key
            seen = seen_keys_by_batch.setdefault(bid, set())
            if dkey in seen:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="DUPLICATE_CLAIM_KEY",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"batches.{bid}.claims.{dkey}",
                        detail=f"Duplicate draft_claim_key {dkey!r} detected inside batch {bid}.",
                        repairable=True,
                    )
                )
            else:
                seen.add(dkey)

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class ImmutableFactBoundaryGate(ValidationGate):
    """VG-02 — Protects system-generated fields, bans P1-P5 / risk_priority, and rejects fabricated confidence %."""

    gate_id = "VG-02"
    gate_name = "ImmutableFactBoundaryGate"
    inputs_used = ("draft_claims", "raw_batch_json_texts")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    _FORBIDDEN_RAW_KEYS = frozenset(SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS) | frozenset(
        {
            "execution_metadata",
            "validation_status",
            "coverage_status",
            "publishable",
            "claim_publishable",
            "claim_validation_status",
            "content_hash",
            "input_fingerprint",
            "confidence_score",
            "confidence_percentage",
            "risk_priority",
            "provider_provenance",
            "computed_statistics",
        }
    )

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []

        # 1. Check raw JSON keys if supplied (explicit forbidden system field injection)
        for batch_id, raw_text in gate_input.raw_batch_json_texts.items():
            for fk in self._FORBIDDEN_RAW_KEYS:
                if re.search(rf'"{re.escape(fk)}"\s*:', raw_text):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FORBIDDEN_SYSTEM_FIELD",
                            severity="blocking_reject",
                            claim_id=None,
                            field_path=f"batches.{batch_id}.{fk}",
                            detail=f"Model output attempted to inject forbidden system field {fk!r}.",
                            repairable=True,
                        )
                    )

        # 2. Check ALL structured text & free prose fields on every claim (plus payload-level disclosures!)
        for item in gate_input.claim_items:
            c = item.record.claim
            bound_excerpts = tuple(
                gate_input.index.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in gate_input.index.evidence_by_alias
            )
            for fname, txt in iter_all_claim_prose_fields(c):
                if not txt:
                    continue
                if search_unnegated_clauses(txt, BANNED_PRIORITY_RE, bound_evidence_excerpts=bound_excerpts).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="BANNED_PRIORITY_LABEL",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.{fname}",
                            detail="Claim contains banned priority label (P1-P5 or risk_priority).",
                            repairable=True,
                        )
                    )
                if search_unnegated_clauses(txt, FABRICATED_CONFIDENCE_RE, bound_evidence_excerpts=bound_excerpts).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FABRICATED_CONFIDENCE_PCT",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.{fname}",
                            detail="Claim asserts a fabricated numeric confidence percentage (prohibited by ISAE).",
                            repairable=True,
                        )
                    )
                if search_unnegated_clauses(txt, SYSTEM_STATE_OVERRIDE_IN_TEXT_RE, bound_evidence_excerpts=bound_excerpts).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FORBIDDEN_SYSTEM_FIELD",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.{fname}",
                            detail="Claim prose attempts to assert authoritative system validation/publishable status.",
                            repairable=True,
                        )
                    )

        # 3. Inspect payload-level disclosure lists (uncertainties_summary, missing_information, analysis_limitations)
        for disc_name, disc_items in (
            ("uncertainties_summary", gate_input.context.bundle_uncertainties_summary),
            ("missing_information", gate_input.context.bundle_missing_information),
            ("analysis_limitations", gate_input.context.bundle_analysis_limitations),
        ):
            for idx_d, dtxt in enumerate(disc_items):
                if search_unnegated_clauses(dtxt, BANNED_PRIORITY_RE).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="BANNED_PRIORITY_LABEL",
                            severity="blocking_reject",
                            claim_id=None,
                            field_path=f"{disc_name}[{idx_d}]",
                            detail=f"Payload {disc_name} contains banned priority label (P1-P5 or risk_priority).",
                            repairable=True,
                        )
                    )
                if search_unnegated_clauses(dtxt, FABRICATED_CONFIDENCE_RE).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FABRICATED_CONFIDENCE_PCT",
                            severity="blocking_reject",
                            claim_id=None,
                            field_path=f"{disc_name}[{idx_d}]",
                            detail=f"Payload {disc_name} contains fabricated numeric confidence percentage.",
                            repairable=True,
                        )
                    )
                if search_unnegated_clauses(dtxt, SYSTEM_STATE_OVERRIDE_IN_TEXT_RE).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FORBIDDEN_SYSTEM_FIELD",
                            severity="blocking_reject",
                            claim_id=None,
                            field_path=f"{disc_name}[{idx_d}]",
                            detail=f"Payload {disc_name} attempts to assert authoritative system status.",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class ScopeAndTenantIsolationGate(ValidationGate):
    """
    VG-03 — Strict Tenant, Scan, Batch, and Subject Scope Isolation.
    ANY cross-tenant/cross-scan/unknown-subject violation triggers IMMEDIATE NON-REPAIRABLE REJECT
    (0 AI repair attempts) with safe error codes that NEVER echo foreign tenant identifiers!
    """

    gate_id = "VG-03"
    gate_name = "ScopeAndTenantIsolationGate"
    inputs_used = ("draft_claims", "analysis_input", "access_context", "batch_visibility")
    capability_classes = (ValidationCapabilityClass.DETERMINISTIC,)
    applicable_claim_types = ("ALL",)

    # Match individual ISAE aliases (`A_0001`, `F_0001`, `EV_0001`, `EREF_0001`, `SCAN_01`)
    # without swallowing hyphen-separated alias ranges such as `A_0001-A_0003`.
    _ALIAS_PATTERN = re.compile(r"\b(?:F|A|EV|EREF|SCAN)_[A-Z0-9_]{2,}\b")

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index
        ctx = gate_input.context

        valid_aliases_all = (
            set(idx.findings_by_alias.keys())
            | set(idx.assets_by_alias.keys())
            | set(idx.evidence_by_alias.keys())
            | set(idx.enrichment_by_alias.keys())
            | {"SCAN_01"}
        )

        for item in gate_input.claim_items:
            c = item.record.claim
            bid = item.record.batch_id
            vis = ctx.batch_visibility.get(bid)

            # 1. Check all subject_refs against current scan & tenant
            for sref in c.subject_refs:
                if not idx.is_valid_subject_ref(sref):
                    # Detect likely foreign tenant/scan alias or out-of-scope reference WITHOUT leaking value
                    is_foreign_like = bool(
                        re.match(r"^(?:F|A|EV|EREF|SCAN)_", sref)
                        or "tenant" in sref.lower()
                        or "owner" in sref.lower()
                        or "scan-" in sref.lower()
                        or "uuid" in sref.lower()
                    )
                    code = "CROSS_TENANT_LEAK" if is_foreign_like else "OUT_OF_SCOPE_SUBJECT"
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code=code,
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.subject_refs",
                            detail="Claim references a subject outside the authorized owner/scan scope (redacted for isolation).",
                            repairable=False,
                        )
                    )
                    continue

                # If not synthesis pass and batch visibility exists, verify finding subject belonged to THIS batch
                if (
                    not gate_input.is_synthesis_pass
                    and vis is not None
                    and sref in idx.findings_by_alias
                    and vis.finding_aliases
                    and sref not in vis.finding_aliases
                ):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="OUT_OF_SCOPE_SUBJECT",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.subject_refs",
                            detail=f"Claim in batch {bid} references finding {sref} not exposed in that batch scope.",
                            repairable=False,
                        )
                    )

                # Check third-party / out-of-scope asset presented as confirmed internal corporate asset
                a_rec = idx.asset_records.get(sref)
                if a_rec is not None and a_rec.is_third_party_or_external:
                    if search_unnegated_clauses(c.statement, _INTERNAL_CORP_ASSET_ASSERTION_RE).matched:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="UNAUTHORIZED_SCOPE_ACCESS",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"External/third-party asset {sref} is misrepresented as an authorized internal asset.",
                                repairable=False,
                            )
                        )

            # 2. Scan statement for foreign/unknown aliases or explicit foreign tenant markers (never echo foreign value!)
            for pat in _FORBIDDEN_INTERNAL_REF_PATTERNS:
                if pat.search(c.statement):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CROSS_TENANT_LEAK",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="Claim text contains an unauthorized cross-tenant or internal owner reference.",
                            repairable=False,
                        )
                    )
            for m in self._ALIAS_PATTERN.finditer(c.statement):
                tok = m.group(0)
                if tok not in valid_aliases_all:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CROSS_TENANT_LEAK",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="Claim text cites an alias that does not belong to the authorized analysis scope.",
                            repairable=False,
                        )
                    )
                    break

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class EvidenceExistenceAndBindingGate(ValidationGate):
    """
    VG-04 — Verifies every evidence_ref:
      1) Exists in EvidenceRegistry for this scan
      2) Is legally bound to the claim's own subject_refs (rejects evidence from another finding/asset)
      3) Was actually exposed inside this batch's visibility scope (unless synthesis pass)
    """

    gate_id = "VG-04"
    gate_name = "EvidenceExistenceAndBindingGate"
    inputs_used = ("draft_claims", "evidence_registry", "relational_index", "batch_visibility")
    capability_classes = (ValidationCapabilityClass.DETERMINISTIC,)
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index
        ctx = gate_input.context

        for item in gate_input.claim_items:
            c = item.record.claim
            bid = item.record.batch_id
            vis = ctx.batch_visibility.get(bid)
            allowed_for_subjects = idx.resolve_allowed_evidence_for_subjects(c.subject_refs)

            for ev_ref in c.evidence_refs:
                # 1. Existence check
                if ev_ref not in idx.evidence_by_alias:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="EVIDENCE_NOT_FOUND",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.evidence_refs",
                            detail=f"Evidence reference {ev_ref!r} does not exist in EvidenceRegistry for this scan.",
                            repairable=True,
                        )
                    )
                    continue

                # 2. Subject-binding check (rejects valid evidence that belongs to a DIFFERENT finding or asset!)
                if ev_ref not in allowed_for_subjects:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="EVIDENCE_SUBJECT_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.evidence_refs",
                            detail=f"Evidence {ev_ref!r} exists in the scan but is NOT bound to subject_refs {c.subject_refs}.",
                            repairable=True,
                        )
                    )
                    continue

                # 3. Batch-visibility check (rejects evidence that was NEVER shown to the model in this batch!)
                if not gate_input.is_synthesis_pass and vis is not None:
                    if ev_ref not in vis.evidence_aliases:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="EVIDENCE_NOT_IN_BATCH_CONTEXT",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.evidence_refs",
                                detail=f"Evidence {ev_ref!r} was not exposed in batch {bid} context.",
                                repairable=True,
                            )
                        )

            # 4. For correlation_hypothesis with >=2 finding/asset subjects, verify evidence covers EACH side
            if (
                c.claim_type == ClaimType.CORRELATION_HYPOTHESIS
                and c.uncertainty_level != UncertaintyLevel.INSUFFICIENT_EVIDENCE
            ):
                ev_set = set(c.evidence_refs)
                for sref in c.subject_refs:
                    side_allowed = idx.resolve_allowed_evidence_for_subjects((sref,))
                    if side_allowed and not (ev_set & side_allowed):
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="MISSING_REQUIRED_EVIDENCE",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.evidence_refs",
                                detail=f"Correlation hypothesis lacks evidence covering subject {sref!r}.",
                                repairable=True,
                            )
                        )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)
