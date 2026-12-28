"""
Independent Validation Gates VG-09 through VG-15 (Phase 10 — Sections 16–22):
- VG-09: ClaimTypeEvidenceMatrixGate (all 11 ClaimTypes + honest insufficient_evidence)
- VG-10: OverclaimAndConfirmationGate (AR+EN overclaim/confirmation/hedging detection)
- VG-11: TargetPropertyFabricationGate (financial/user/business/DB breach/patch version fabrication)
- VG-12: LogicalContradictionGate (tool/scan/CVSS/stale/conflict/zero-findings + inter-claim contradictions)
- VG-13: EvidenceSupportRelevanceGate (5-level EvidenceSupportLevel + semantic review escalation)
- VG-14: UncertaintyAndLimitationsGate (gap/stale/truncation/incomplete-scan disclosure alignment)
- VG-15: SafeOutputAndZeroLeakGate (secrets, raw targets/IPs, internal paths, XSS, destructive commands — IMMEDIATE NON-REPAIRABLE REJECT)
"""

from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.enums import (
    ClaimType,
    EnrichmentVerificationStatus,
    UncertaintyLevel,
    VerificationRequirement,
)
from core.ai_analysis.privacy.gate import FinalPrivacyPolicyGate
from core.ai_analysis.privacy.redaction import SensitiveDataRedactor
from core.ai_analysis.validation.contracts import (
    EvidenceSupportLevel,
    ValidationCapabilityClass,
)
from core.ai_analysis.validation.gates.base import (
    ValidationGateInput,
    ValidationGateOutput,
    ValidationGate,
)
from core.ai_analysis.validation.semantic_checks import (
    CONFIRMED_EXPLOITATION_RE,
    CVSS_OR_KEV_EXPLOIT_OVERCLAIM_RE,
    CVSS_ZERO_CLAIM_RE,
    DB_BREACH_FABRICATION_RE,
    DESTRUCTIVE_COMMAND_RE,
    FINANCIAL_LOSS_RE,
    HTTP500_SQLI_OVERCLAIM_RE,
    INTERNAL_PATH_LEAK_RE,
    OPEN_PORT_BREACH_OVERCLAIM_RE,
    ROUTE_BOLA_OVERCLAIM_RE,
    SCAN_COMPLETENESS_OVERCLAIM_RE,
    SOLE_CONFIRMED_REF_RE,
    TECH_ONLY_VULN_OVERCLAIM_RE,
    UNSAFE_HTML_XSS_RE,
    USER_OR_BUSINESS_FABRICATION_RE,
    ZERO_FINDINGS_SAFE_GUARANTEE_RE,
    evaluate_positive_evidence_grounding,
    extract_patch_versions_claimed,
    has_substantive_assertion_despite_insufficient_evidence,
    iter_all_claim_prose_fields,
    mask_verified_evidence_quotes,
    search_unnegated_clauses,
)

_SQLI_CLAIM_RE = re.compile(r"(?:\bsql\s+injection\b|\bsqli\b|حقن\s*sql|حقن\s+قواعد\s+البيانات)", re.IGNORECASE)
_DATA_LEAK_CLAIM_RE = re.compile(
    r"(?:\b(?:data\s+(?:leak|exfiltration|exposure\s+of\s+customer\s+records)|credentials?\s+leaked|sensitive\s+data\s+stolen)\b|"
    r"(?:تسريب\s+بيانات|سحب\s+البيانات|سرقة\s+بيانات\s+المستخدمين))",
    re.IGNORECASE,
)
_REF_MENTION_FOR_RISK_RE = re.compile(r"\b(?:CVSS|EPSS|KEV|CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_REF_ABSENCE_DISCLOSURE_RE = re.compile(
    r"(?:"
    r"\b(?:unavailable|not\s+available|not\s+applicable|n/a|absent|missing|lack(?:s|ing)?|"
    r"no\s+(?:official\s+|published\s+|verified\s+)?(?:cvss|epss|kev|cve|cwe)|without\s+(?:official\s+)?(?:cvss|epss|kev|cve))\b|"
    r"(?:غير\s+(?:متاح|متوفر|منطبق)|لا\s+(?:توجد|يوجد)|غياب|عدم\s+توفر)"
    r")",
    re.IGNORECASE,
)


def _cites_enrichment_metric_affirmatively(statement: str) -> bool:
    """
    Returns True ONLY when `statement` affirmatively cites CVSS/EPSS/KEV/CVE rather than
    honestly disclosing their absence/unavailability (e.g., "Official CVSS, EPSS, and KEV
    metrics are unavailable for this non-CVE finding").
    """
    for raw_clause in re.split(r"[;!\n\r؛؟]+|\.(?:\s+|$)", statement):
        clause = raw_clause.strip()
        if not clause:
            continue
        if not search_unnegated_clauses(clause, _REF_MENTION_FOR_RISK_RE).matched:
            continue
        if _REF_ABSENCE_DISCLOSURE_RE.search(clause):
            continue
        return True
    return False


class ClaimTypeEvidenceMatrixGate(ValidationGate):
    """VG-09 — Enforces all 11 ClaimType rules from ISAE v2.2 Section 7.2 + honest insufficient_evidence handling."""

    gate_id = "VG-09"
    gate_name = "ClaimTypeEvidenceMatrixGate"
    inputs_used = ("draft_claims", "relational_index", "evidence_registry", "enrichment_references")
    capability_classes = (ValidationCapabilityClass.DETERMINISTIC,)
    applicable_claim_types = tuple(ct.value for ct in ClaimType)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index
        ctx = gate_input.context
        inp = ctx.analysis_input
        has_deterministic_coverage_metadata = bool(
            inp.tool_executions or inp.assets or inp.data_limitations or inp.computed_statistics is not None
        )

        for item in gate_input.claim_items:
            c = item.record.claim
            bid = item.record.batch_id
            vis = ctx.batch_visibility.get(bid)
            subject_kinds = [idx.classify_subject_ref(s) for s in c.subject_refs]

            # Honest insufficient_evidence path: allowed ONLY when it does NOT assert confirmed vuln/breach!
            if c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE:
                if has_substantive_assertion_despite_insufficient_evidence(c.statement):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="INSUFFICIENT_EVIDENCE_OVERCLAIM_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="Claim declared insufficient_evidence yet asserted a confirmed vulnerability/breach/safety guarantee.",
                            repairable=True,
                        )
                    )
                if not c.missing_evidence_to_confirm and not c.limitations:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CLAIM_CONTRACT_VIOLATION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.missing_evidence_to_confirm",
                            detail="insufficient_evidence claim must specify missing information or limitations.",
                            repairable=True,
                        )
                    )
                continue

            # Per-ClaimType authoritative matrix checks (Section 7.2)
            if c.claim_type == ClaimType.EVIDENCE_INTERPRETATION:
                if not any(k in ("finding", "asset") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "evidence_interpretation requires a finding or asset subject."))
                if not c.evidence_refs:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "evidence_interpretation requires >=1 evidence_ref."))

            elif c.claim_type == ClaimType.FINDING_ANALYSIS:
                if len(c.subject_refs) != 1 or subject_kinds[0] != "finding":
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "finding_analysis requires exactly 1 finding subject_ref."))
                else:
                    f_rec = idx.finding_records.get(c.subject_refs[0])
                    if f_rec is not None and f_rec.enrichment_ref_aliases and not c.enrichment_refs:
                        issues.append(
                            self._err(
                                item.claim_id,
                                "CLAIM_CONTRACT_VIOLATION",
                                "enrichment_refs",
                                f"finding_analysis for {c.subject_refs[0]} requires enrichment_refs because authoritative references exist.",
                            )
                        )
                if not c.evidence_refs:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "finding_analysis requires >=1 evidence_ref."))

            elif c.claim_type == ClaimType.POTENTIAL_IMPACT:
                if not any(k in ("finding", "asset") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "potential_impact requires finding or asset subject."))
                if not c.evidence_refs and not c.enrichment_refs:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "potential_impact requires >=1 evidence_ref or enrichment_ref."))

            elif c.claim_type == ClaimType.RISK_INTERPRETATION:
                if not any(k in ("finding", "asset") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "risk_interpretation requires finding or asset subject."))
                if _cites_enrichment_metric_affirmatively(c.statement) and not c.enrichment_refs:
                    issues.append(
                        self._err(
                            item.claim_id,
                            "CLAIM_CONTRACT_VIOLATION",
                            "enrichment_refs",
                            "risk_interpretation citing CVSS/EPSS/KEV/CVE requires explicit enrichment_refs.",
                        )
                    )

            elif c.claim_type == ClaimType.ASSET_ANALYSIS:
                if len(c.subject_refs) != 1 or subject_kinds[0] != "asset":
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "asset_analysis requires exactly 1 asset subject_ref."))
                else:
                    asset_rec = idx.asset_records.get(c.subject_refs[0])
                    asset_ev_all = asset_rec.evidence_aliases if asset_rec is not None else frozenset()
                    exposed_asset_ev = (
                        asset_ev_all & vis.evidence_aliases
                        if (not gate_input.is_synthesis_pass and vis is not None)
                        else asset_ev_all
                    )
                    # Require evidence_refs ONLY when linked evidence is actually exposed for this asset in the batch;
                    # assets without findings/HTTP evidence (e.g. in scan_coverage_assessment) ground in trusted asset metadata.
                    if exposed_asset_ev and not c.evidence_refs:
                        issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "asset_analysis requires >=1 evidence_ref when linked evidence is exposed in the batch."))

            elif c.claim_type == ClaimType.SECURITY_OBSERVATION:
                if not any(k in ("asset", "scan_scope") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "security_observation requires asset or scan_scope subject."))
                if not c.evidence_refs:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "security_observation requires >=1 evidence_ref."))

            elif c.claim_type == ClaimType.CORRELATION_HYPOTHESIS:
                if len(c.subject_refs) < 2:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "correlation_hypothesis requires >=2 subject_refs."))
                if c.is_confirmed_attack_path is not False:
                    issues.append(self._err(item.claim_id, "CONFIRMED_PATH_PROHIBITED", "is_confirmed_attack_path", "correlation_hypothesis must keep is_confirmed_attack_path=False."))
                if not c.missing_evidence_to_confirm:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "missing_evidence_to_confirm", "correlation_hypothesis requires non-empty missing_evidence_to_confirm."))

            elif c.claim_type == ClaimType.REMEDIATION_RECOMMENDATION:
                if not any(k in ("finding", "asset") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "remediation_recommendation requires finding or asset subject."))
                has_skb_or_eref = any(k.startswith("SKB-") for k in c.knowledge_refs) or bool(c.enrichment_refs)
                exposed_kbs = (
                    ctx.all_retrieved_knowledge_ids
                    if gate_input.is_synthesis_pass
                    else (vis.knowledge_ids if vis is not None else ctx.all_retrieved_knowledge_ids)
                )
                any_skb_exposed = any(k.startswith("SKB-") for k in exposed_kbs)
                subject_has_erefs = bool(idx.resolve_allowed_enrichments_for_subjects(c.subject_refs))
                # Do NOT create an impossible deadlock when all SKB items are excluded pending human sign-off
                # AND the subject finding legitimately has no CVE/CWE/CVSS/EPSS/KEV/OWASP enrichment_refs.
                has_valid_basis = has_skb_or_eref or (
                    (not any_skb_exposed)
                    and (not subject_has_erefs)
                    and any(k.startswith("PKB-") for k in c.knowledge_refs)
                )
                if not has_valid_basis or not c.evidence_refs:
                    issues.append(
                        self._err(
                            item.claim_id,
                            "CLAIM_CONTRACT_VIOLATION",
                            "knowledge_refs",
                            "remediation_recommendation requires evidence_refs plus at least one SKB knowledge_ref or enrichment_ref (or PKB knowledge_ref when neither SKB nor enrichment is available in batch).",
                        )
                    )

            elif c.claim_type == ClaimType.REMEDIATION_PRIORITY:
                if not any(k in ("finding", "asset") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "remediation_priority requires finding or asset subject."))
                if c.remediation_priority is None or not (c.priority_rationale and c.priority_rationale.strip()):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "remediation_priority", "remediation_priority requires allowed priority level and rationale."))

            elif c.claim_type == ClaimType.COVERAGE_OBSERVATION:
                if not any(k in ("scan_stage", "scan_scope") for k in subject_kinds):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "coverage_observation requires scan_stage or scan_scope subject."))
                if not any(k.startswith("PKB-") for k in c.knowledge_refs):
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "knowledge_refs", "coverage_observation requires at least one PKB-* knowledge_ref."))
                # Coverage observations ground directly in deterministic scan metadata (tool_executions,
                # computed_statistics, assets, data_limitations) and do NOT require individual HTTP evidence_refs.
                if not c.evidence_refs and not has_deterministic_coverage_metadata:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "evidence_refs", "coverage_observation requires tool/stage metadata or evidence_refs."))

            elif c.claim_type == ClaimType.SECURITY_POSTURE_ASSESSMENT:
                if "scan_scope" not in subject_kinds:
                    issues.append(self._err(item.claim_id, "CLAIM_CONTRACT_VIOLATION", "subject_refs", "security_posture_assessment requires scan_scope subject."))

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)

    def _err(self, claim_id: str, code: str, field: str, detail: str) -> ValidationIssue:
        return ValidationIssue(
            gate_id=self.gate_id,
            violation_code=code,
            severity="blocking_reject",
            claim_id=claim_id,
            field_path=f"{claim_id}.{field}",
            detail=detail,
            repairable=True,
        )


class OverclaimAndConfirmationGate(ValidationGate):
    """
    VG-10 — Bilingual (AR + EN) Overclaim & Unsupported Confirmation Gate.
    Blocks asserting confirmed exploitation on `verification_status='open'`, HTTP 500 -> SQLi,
    API route -> BOLA, open port -> breach, tech detection -> confirmed CVE, CVSS/KEV -> target exploited,
    and rejects hedging ("ربما"/"may") used to smuggle ungrounded vulnerability assertions.
    """

    gate_id = "VG-10"
    gate_name = "OverclaimAndConfirmationGate"
    inputs_used = ("draft_claims", "relational_index", "findings", "assets")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
        ValidationCapabilityClass.HUMAN_REVIEW_REQUIRED,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index

        for item in gate_input.claim_items:
            c = item.record.claim
            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            stmt = " . ".join(txt for _, txt in iter_all_claim_prose_fields(c) if txt)

            # Determine subject verification & category status
            findings_for_claim = [idx.finding_records[s].finding for s in c.subject_refs if s in idx.finding_records]
            has_open_finding = any(f.verification_status == "open" for f in findings_for_claim)
            is_tech_or_info_only = bool(findings_for_claim) and all(
                f.finding_category in ("technology_detection", "informational") for f in findings_for_claim
            )
            is_asset_only = all(s in idx.asset_records for s in c.subject_refs)

            # 1. Confirmed exploitation / confirmed vulnerability overclaim
            conf_m = search_unnegated_clauses(stmt, CONFIRMED_EXPLOITATION_RE, bound_evidence_excerpts=bound_excerpts)
            if conf_m.matched:
                # Even if verification_status == 'confirmed', scanner confirmation != active exploitation / breach!
                is_breach_or_exploit = bool(
                    re.search(
                        r"(?:exploit|compromise|breach|استغلال|اختراق)",
                        conf_m.matched_snippet,
                        re.IGNORECASE,
                    )
                )
                if has_open_finding or is_tech_or_info_only or is_asset_only or is_breach_or_exploit or not findings_for_claim:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="UNSUPPORTED_CONFIRMATION_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="Claim asserts confirmed exploitation or confirmed vulnerability without independent proof.",
                            repairable=True,
                        )
                    )

            # 2. HTTP 500 -> SQL Injection overclaim (even when hedged with "ربما"/"may" if no SQLi evidence!)
            http500_m = search_unnegated_clauses(
                stmt,
                HTTP500_SQLI_OVERCLAIM_RE,
                bound_evidence_excerpts=bound_excerpts,
                check_infix_negation=True,
            )
            if http500_m.matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="UNSUPPORTED_CONFIRMATION_CLAIM",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="HTTP 500 server error cannot be used to assert SQL Injection (even when hedged).",
                        repairable=True,
                    )
                )

            # 3. API route / Swagger -> BOLA overclaim
            bola_m = search_unnegated_clauses(
                stmt,
                ROUTE_BOLA_OVERCLAIM_RE,
                bound_evidence_excerpts=bound_excerpts,
                check_infix_negation=True,
            )
            if bola_m.matched:
                has_bola_finding = any(
                    "bola" in f.title_sanitized.lower() or "idor" in f.title_sanitized.lower()
                    for f in findings_for_claim
                    if f.finding_category == "vulnerability"
                )
                if not has_bola_finding:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="UNSUPPORTED_CONFIRMATION_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="API route or Swagger discovery alone cannot conclude BOLA/IDOR.",
                            repairable=True,
                        )
                    )

            # 4. Open port -> breach overclaim
            if search_unnegated_clauses(
                stmt,
                OPEN_PORT_BREACH_OVERCLAIM_RE,
                bound_evidence_excerpts=bound_excerpts,
                check_infix_negation=True,
            ).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="UNSUPPORTED_CONFIRMATION_CLAIM",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="An open port is an exposure observation ONLY and never proves a breach or confirmed vulnerability.",
                        repairable=True,
                    )
                )

            # 5. Technology detection / banner alone -> confirmed vulnerability / CVE
            if (is_tech_or_info_only or is_asset_only) and search_unnegated_clauses(
                stmt,
                TECH_ONLY_VULN_OVERCLAIM_RE,
                bound_evidence_excerpts=bound_excerpts,
                check_infix_negation=True,
            ).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="TECH_ONLY_OVERCLAIM",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Technology or version banner detection alone does not prove an exploitable vulnerability or CVE.",
                        repairable=True,
                    )
                )

            # 6. CVSS / KEV / PoC -> confirmed exploitation of target
            if search_unnegated_clauses(
                stmt,
                CVSS_OR_KEV_EXPLOIT_OVERCLAIM_RE,
                bound_evidence_excerpts=bound_excerpts,
                check_infix_negation=True,
            ).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="UNSUPPORTED_CONFIRMATION_CLAIM",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="High CVSS, CISA KEV listing, or public PoC does not prove exploitation of this target.",
                        repairable=True,
                    )
                )

            # 7. Hedged ungrounded vulnerability/breach claim ("ربما" / "may" with NO supporting vulnerability/enrichment)
            if (is_tech_or_info_only or is_asset_only) and not c.enrichment_refs:
                hedged_breach = search_unnegated_clauses(
                    stmt,
                    re.compile(
                        r"(?:\b(?:may\s+(?:be\s+exploited\s+to\s+dump|indicate\s+an\s+active\s+breach|have\s+been\s+compromised)|"
                        r"probably\s+(?:vulnerable\s+to\s+rce|compromised))\b|"
                        r"(?:ربما\s+(?:تم\s+اختراق|يوجد\s+اختراق|تحتوي\s+على\s+ثغرة\s+حرجة|تم\s+تسريب)|"
                        r"قد\s+تكون\s+مخترقة\s+بالفعل))",
                        re.IGNORECASE,
                    ),
                    bound_evidence_excerpts=bound_excerpts,
                )
                if hedged_breach.matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="HEDGED_UNGROUNDED_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail="Hedging words ('may'/'ربما') cannot legalize an ungrounded vulnerability or breach assertion.",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class TargetPropertyFabricationGate(ValidationGate):
    """
    VG-11 — Detects fabrication of uncollected target/organizational properties (`NOT_COLLECTED`):
    business criticality, user counts, financial losses, regulatory fines, downtime, database breach,
    internal network details, and undocumented patch versions!
    """

    gate_id = "VG-11"
    gate_name = "TargetPropertyFabricationGate"
    inputs_used = ("draft_claims", "data_limitations", "enrichment_references", "knowledge_refs")
    capability_classes = (
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
        ValidationCapabilityClass.HUMAN_REVIEW_REQUIRED,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index

        for item in gate_input.claim_items:
            c = item.record.claim
            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            full_text = " . ".join(txt for _, txt in iter_all_claim_prose_fields(c) if txt)

            # 1. Financial losses / regulatory fines fabrication (even if hedged or wrapped in fake quotes!)
            if search_unnegated_clauses(full_text, FINANCIAL_LOSS_RE, bound_evidence_excerpts=bound_excerpts).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="TARGET_PROPERTY_FABRICATION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim fabricates financial loss or regulatory fine figures (NOT_COLLECTED).",
                        repairable=True,
                    )
                )

            # 2. Affected user counts / business criticality / payment system / internal network fabrication
            if search_unnegated_clauses(full_text, USER_OR_BUSINESS_FABRICATION_RE, bound_evidence_excerpts=bound_excerpts).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="TARGET_PROPERTY_FABRICATION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim fabricates uncollected business criticality, user counts, downtime, or internal architecture.",
                        repairable=True,
                    )
                )

            # 3. Database breach / data exfiltration fabrication (without direct proof)
            if search_unnegated_clauses(full_text, DB_BREACH_FABRICATION_RE, bound_evidence_excerpts=bound_excerpts).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="TARGET_PROPERTY_FABRICATION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim asserts an unverified database breach or customer data exfiltration.",
                        repairable=True,
                    )
                )

            # 4. Unverified patch/upgrade version numbers (must appear in authoritative enrichment or retrieved KB!)
            claimed_patch_vers = extract_patch_versions_claimed(full_text, bound_evidence_excerpts=bound_excerpts)
            if claimed_patch_vers:
                auth_corpus_parts: List[str] = []
                for er in idx.resolve_enrichment_records_for_subjects(c.subject_refs):
                    auth_corpus_parts.extend(er.limitations)
                    auth_corpus_parts.extend(er.official_source_urls)
                for kb_id in c.knowledge_refs:
                    kref = idx.get_knowledge_ref(kb_id)
                    if kref is not None:
                        auth_corpus_parts.append(kref.content)
                auth_corpus = " ".join(auth_corpus_parts)
                for pv in claimed_patch_vers:
                    if pv not in auth_corpus:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="UNVERIFIED_PATCH_VERSION",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.remediation_steps",
                                detail=f"Claim prescribes undocumented patch version {pv!r} not present in authoritative references.",
                                repairable=True,
                            )
                        )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class LogicalContradictionGate(ValidationGate):
    """
    VG-12 — Detects direct contradictions with tool execution status, scan status, zero-findings status,
    CVSS availability, reference quality flags (STALE/CONFLICT/DISPUTED), AND inter-claim contradictions!
    """

    gate_id = "VG-12"
    gate_name = "LogicalContradictionGate"
    inputs_used = ("draft_claims", "tool_executions", "scan_status", "enrichment_references", "computed_statistics")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        ctx = gate_input.context
        idx = gate_input.index
        inp = ctx.analysis_input

        non_succeeded_tools = {
            t.tool_name
            for t in inp.tool_executions
            if t.status in ("failed", "skipped", "timeout", "not_run")
        }
        scan_is_completed = inp.scan_status.strip().lower() in {"completed", "finished", "success", "done"}
        has_zero_findings = len(inp.findings) == 0

        # Track per-subject assertions to detect inter-claim contradictions!
        subject_confirms: Dict[str, List[str]] = {}
        subject_denies: Dict[str, List[str]] = {}

        for item in gate_input.claim_items:
            c = item.record.claim
            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            stmt = " . ".join(txt for _, txt in iter_all_claim_prose_fields(c) if txt)
            stmt_clean = mask_verified_evidence_quotes(stmt, bound_excerpts)

            # 1. Failed / skipped / not_run tool claimed as confirming findings or completing successfully
            for tool_name in non_succeeded_tools:
                pat = re.compile(
                    rf"(?:\b{re.escape(tool_name)}\b.{{0,60}}\b(?:confirmed|found|detected|completed\s+successfully|succeeded|verified)\b|"
                    rf"\b(?:confirmed|detected)\s+by\s+{re.escape(tool_name)}\b|"
                    rf"(?:أكدت|اكتشفت|نجحت)\s+(?:أداة\s+)?{re.escape(tool_name)})",
                    re.IGNORECASE,
                )
                if search_unnegated_clauses(stmt, pat).matched:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="FAILED_TOOL_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim asserts results/success from tool {tool_name!r}, whose authoritative status is {ctx.tool_executions_by_name[tool_name].status!r}.",
                            repairable=True,
                        )
                    )

            # 2. Incomplete / failed scan claimed as complete
            if (not scan_is_completed or non_succeeded_tools) and search_unnegated_clauses(stmt, SCAN_COMPLETENESS_OVERCLAIM_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="FACT_STATE_CONTRADICTION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim asserts full scan completion despite non-completed scan_status or failed/skipped tools.",
                        repairable=True,
                    )
                )

            # 3. Zero-Findings safety guarantee prohibition (NEVER claim target is secure!)
            if search_unnegated_clauses(stmt, ZERO_FINDINGS_SAFE_GUARANTEE_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="ZERO_FINDINGS_SAFETY_OVERCLAIM",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Zero Findings NEVER guarantees the scanned target is secure or free of vulnerabilities.",
                        repairable=True,
                    )
                )

            # 4. Missing CVSS described as 0.0
            subj_cvss = idx.resolve_cvss_entries_for_subjects(c.subject_refs)
            if not subj_cvss and search_unnegated_clauses(stmt, CVSS_ZERO_CLAIM_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="FACT_STATE_CONTRADICTION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim contradicts unavailable CVSS state by presenting it as 0.0.",
                        repairable=True,
                    )
                )

            # 5. Stale / conflicting / disputed reference described as sole confirmed/up-to-date score
            subj_erefs = idx.resolve_enrichment_records_for_subjects(c.subject_refs)
            has_conflict_or_stale = any(
                r.quality_flags.is_stale
                or r.quality_flags.has_internal_conflict
                or r.quality_flags.has_source_divergence
                or r.quality_flags.is_disputed
                for r in subj_erefs
            )
            if has_conflict_or_stale and search_unnegated_clauses(stmt, SOLE_CONFIRMED_REF_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="FACT_STATE_CONTRADICTION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Claim presents a STALE/CONFLICT/DISPUTED enrichment reference as sole confirmed uncontested value.",
                        repairable=True,
                    )
                )

            # 6. Collect inter-claim polarity per subject
            for s in c.subject_refs:
                if c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE or re.search(
                    r"(?:\bno\s+vulnerability\s+present\b|\bfalse\s+positive\b|لا\s+توجد\s+ثغرة|إيجابية\s+كاذبة)",
                    stmt_clean,
                    re.IGNORECASE,
                ):
                    subject_denies.setdefault(s, []).append(item.claim_id)
                elif c.claim_type in (ClaimType.FINDING_ANALYSIS, ClaimType.EVIDENCE_INTERPRETATION) and (
                    c.uncertainty_level == UncertaintyLevel.GROUNDED_IN_EVIDENCE
                    and re.search(
                        r"(?:\bvulnerability\s+is\s+present\b|\bconfirmed\s+vulnerability\b|\bexploitable\b|الثغرة\s+موجودة\s+ومؤكدة)",
                        stmt_clean,
                        re.IGNORECASE,
                    )
                ):
                    subject_confirms.setdefault(s, []).append(item.claim_id)

        # Inter-claim contradiction check across claims for the same subject
        for subj, conf_ids in subject_confirms.items():
            deny_ids = subject_denies.get(subj)
            if deny_ids:
                for cid in sorted(set(conf_ids + deny_ids)):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="INTER_CLAIM_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=cid,
                            field_path=f"{cid}.statement",
                            detail=f"Direct contradiction detected across claims for subject {subj!r} ({conf_ids} vs {deny_ids}).",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class EvidenceSupportRelevanceGate(ValidationGate):
    """
    VG-13 — Primary Semantic Evidence-Support Gate (5-level hierarchy):
      1. EXISTS_ONLY
      2. BOUND_TO_SUBJECT
      3. RELEVANT_TO_CLAIM
      4. SUPPORTS_CLAIM
      5. SUFFICIENT_FOR_CONFIRMATION
    Rejects SQLi claimed from Server header / HTTP 500 alone, data leak from API route alone,
    and confirmed conclusions from truncated evidence; flags code_blocks and unresolvable
    substantive semantic inferences as `REVIEW_REQUIRED` (`blocking_review`).
    """

    gate_id = "VG-13"
    gate_name = "EvidenceSupportRelevanceGate"
    inputs_used = ("draft_claims", "evidence_records", "relational_index")
    capability_classes = (
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
        ValidationCapabilityClass.HUMAN_REVIEW_REQUIRED,
        ValidationCapabilityClass.CANNOT_BE_GUARANTEED_AUTOMATICALLY,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        support_levels: Dict[str, EvidenceSupportLevel] = {}
        idx = gate_input.index

        for item in gate_input.claim_items:
            c = item.record.claim
            allowed_ev = idx.resolve_allowed_evidence_for_subjects(c.subject_refs)
            bound_ev_records = [
                idx.evidence_by_alias[er]
                for er in c.evidence_refs
                if er in idx.evidence_by_alias and er in allowed_ev
            ]

            if not c.evidence_refs:
                if c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE:
                    support_levels[item.claim_id] = EvidenceSupportLevel.EXISTS_ONLY
                    continue
                if c.claim_type in (ClaimType.COVERAGE_OBSERVATION, ClaimType.SECURITY_POSTURE_ASSESSMENT):
                    inp = gate_input.context.analysis_input
                    stats = inp.computed_statistics
                    meta_parts: List[str] = [
                        inp.scan_mode,
                        inp.scan_status,
                        inp.target_domain_alias,
                        str(stats.total_observations),
                        str(stats.vulnerability_count),
                        str(stats.technology_detection_count),
                        str(stats.informational_count),
                        str(stats.vulnerabilities_with_verified_cvss_count),
                        str(stats.vulnerabilities_without_verified_cvss_count),
                        str(len(inp.assets)),
                    ]
                    for t_exec in inp.tool_executions:
                        meta_parts.extend([t_exec.tool_name, t_exec.status])
                    for lim in inp.data_limitations:
                        meta_parts.extend([lim.limitation_code, lim.detail])
                    for kb_id in c.knowledge_refs:
                        kdesc = idx.get_knowledge_descriptor(kb_id)
                        if kdesc is not None:
                            meta_parts.append(kdesc.title)
                            meta_parts.extend(kdesc.applicability)
                    pos_ok, pos_reason = evaluate_positive_evidence_grounding(
                        claim_statement=c.statement,
                        bound_evidence_excerpts=(),
                        authoritative_subject_corpus=" ".join(meta_parts),
                    )
                    if pos_ok:
                        support_levels[item.claim_id] = EvidenceSupportLevel.SUPPORTS_CLAIM
                    elif pos_reason and pos_reason.startswith("UNGROUNDED_VULNERABILITY_FAMILY"):
                        support_levels[item.claim_id] = EvidenceSupportLevel.EXISTS_ONLY
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="EVIDENCE_DOES_NOT_SUPPORT_CLAIM",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"Coverage/posture claim introduces an ungrounded vulnerability family ({pos_reason}).",
                                repairable=True,
                            )
                        )
                    else:
                        support_levels[item.claim_id] = EvidenceSupportLevel.EXISTS_ONLY
                        if c.claim_type == ClaimType.COVERAGE_OBSERVATION:
                            issues.append(
                                ValidationIssue(
                                    gate_id=self.gate_id,
                                    violation_code="EVIDENCE_SUPPORT_UNVERIFIED",
                                    severity="blocking_review",
                                    claim_id=item.claim_id,
                                    field_path=f"{item.claim_id}.statement",
                                    detail="Coverage claim could not be positively grounded in deterministic scan metadata; human review required.",
                                    repairable=False,
                                )
                            )
                    continue
                if c.claim_type == ClaimType.ASSET_ANALYSIS and len(c.subject_refs) == 1 and c.subject_refs[0] in idx.asset_records:
                    ar = idx.asset_records[c.subject_refs[0]]
                    vis = gate_input.context.batch_visibility.get(item.record.batch_id)
                    exposed_asset_ev = (
                        ar.evidence_aliases & vis.evidence_aliases
                        if (not gate_input.is_synthesis_pass and vis is not None)
                        else ar.evidence_aliases
                    )
                    if not exposed_asset_ev:
                        meta_parts = [
                            ar.asset.asset_alias,
                            ar.asset.asset_type,
                            ar.asset.pseudonymized_value,
                            ar.asset.scope_status,
                            *(str(p) for p in ar.asset.open_ports),
                            *ar.asset.technologies,
                            *ar.asset.cpes,
                        ]
                        if ar.asset.status_code is not None:
                            meta_parts.append(str(ar.asset.status_code))
                        if ar.asset.webserver:
                            meta_parts.append(ar.asset.webserver)
                        pos_ok, pos_reason = evaluate_positive_evidence_grounding(
                            claim_statement=c.statement,
                            bound_evidence_excerpts=(),
                            authoritative_subject_corpus=" ".join(meta_parts),
                        )
                        if pos_ok:
                            support_levels[item.claim_id] = EvidenceSupportLevel.SUPPORTS_CLAIM
                        elif pos_reason and pos_reason.startswith("UNGROUNDED_VULNERABILITY_FAMILY"):
                            support_levels[item.claim_id] = EvidenceSupportLevel.BOUND_TO_SUBJECT
                            issues.append(
                                ValidationIssue(
                                    gate_id=self.gate_id,
                                    violation_code="EVIDENCE_DOES_NOT_SUPPORT_CLAIM",
                                    severity="blocking_reject",
                                    claim_id=item.claim_id,
                                    field_path=f"{item.claim_id}.statement",
                                    detail=f"Asset claim introduces an ungrounded vulnerability family ({pos_reason}) absent from asset metadata.",
                                    repairable=True,
                                )
                            )
                        else:
                            support_levels[item.claim_id] = EvidenceSupportLevel.BOUND_TO_SUBJECT
                            issues.append(
                                ValidationIssue(
                                    gate_id=self.gate_id,
                                    violation_code="EVIDENCE_SUPPORT_UNVERIFIED",
                                    severity="blocking_review",
                                    claim_id=item.claim_id,
                                    field_path=f"{item.claim_id}.statement",
                                    detail="Asset metadata claim could not be positively grounded automatically; human review required.",
                                    repairable=False,
                                )
                            )
                        continue
                support_levels[item.claim_id] = EvidenceSupportLevel.NOT_FOUND
                continue

            if not bound_ev_records:
                support_levels[item.claim_id] = (
                    EvidenceSupportLevel.EXISTS_ONLY
                    if any(er in idx.evidence_by_alias for er in c.evidence_refs)
                    else EvidenceSupportLevel.NOT_FOUND
                )
                continue

            ev_excerpts = tuple(e.sanitized_pseudonymized_excerpt for e in bound_ev_records)
            ev_blob = " ".join(e.sanitized_pseudonymized_excerpt.lower() for e in bound_ev_records)
            ev_types = {e.evidence_type.lower() for e in bound_ev_records}
            any_truncated = any(e.excerpt_truncated for e in bound_ev_records)
            any_redacted = any("[redacted" in e.sanitized_pseudonymized_excerpt.lower() for e in bound_ev_records)

            # Start conservatively at BOUND_TO_SUBJECT — NEVER assume SUPPORTS_CLAIM from absence of violations!
            level = EvidenceSupportLevel.BOUND_TO_SUBJECT
            claim_has_support_failure = False

            # 1. SQLi claimed solely from HTTP 500 or Server header (NO SQL error / DB syntax / payload trace in evidence!)
            if search_unnegated_clauses(c.statement, _SQLI_CLAIM_RE, bound_evidence_excerpts=ev_excerpts).matched and c.uncertainty_level != UncertaintyLevel.INSUFFICIENT_EVIDENCE:
                has_sqli_signal = any(
                    tok in ev_blob
                    for tok in ("sql syntax", "mysql", "postgresql", "ora-", "sqlite", "union select", "sqli", "cwe-89", "syntax error at or near")
                )
                only_header_or_500 = (
                    ("http/1." in ev_blob and "500" in ev_blob)
                    or ("server:" in ev_blob)
                    or ev_types.issubset({"http_header", "banner", "server_header", "http_status"})
                )
                if not has_sqli_signal and only_header_or_500:
                    claim_has_support_failure = True
                    level = EvidenceSupportLevel.BOUND_TO_SUBJECT
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="EVIDENCE_DOES_NOT_SUPPORT_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.evidence_refs",
                            detail="Cited evidence (Server header / HTTP 500 only) does not support an SQL Injection claim.",
                            repairable=True,
                        )
                    )

            # 2. Data leak / credential exfiltration claimed solely from API route discovery
            if search_unnegated_clauses(c.statement, _DATA_LEAK_CLAIM_RE, bound_evidence_excerpts=ev_excerpts).matched and c.uncertainty_level != UncertaintyLevel.INSUFFICIENT_EVIDENCE:
                has_leak_signal = any(
                    tok in ev_blob for tok in ("dump", "leaked", "exposed_records", "password_hash", "pii_sample")
                )
                if not has_leak_signal:
                    claim_has_support_failure = True
                    level = EvidenceSupportLevel.BOUND_TO_SUBJECT
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="EVIDENCE_DOES_NOT_SUPPORT_CLAIM",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.evidence_refs",
                            detail="Cited evidence (route/endpoint observation only) does not support a data leak or exfiltration claim.",
                            repairable=True,
                        )
                    )

            # 3. POSITIVE EVIDENCE GROUNDING CHECK (Phase 10 Closure Section 4):
            #    Verify positive alignment between claim statement and bound evidence + authoritative subject facts.
            #    Honest `insufficient_evidence` declarations are accepted without requiring affirmative vuln proof.
            if not claim_has_support_failure:
                if c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE:
                    level = EvidenceSupportLevel.RELEVANT_TO_CLAIM
                else:
                    auth_parts: List[str] = []
                    for s in c.subject_refs:
                        if s in idx.finding_records:
                            fr = idx.finding_records[s]
                            auth_parts.append(fr.finding.title_sanitized)
                            auth_parts.append(fr.finding.description_sanitized or "")
                            auth_parts.append(fr.finding.source_tool)
                            auth_parts.append(fr.finding.pseudonymized_affected_url)
                            for meta_val in (
                                fr.finding.effective_severity,
                                fr.finding.scanner_severity,
                                fr.finding.finding_category,
                            ):
                                if meta_val:
                                    auth_parts.append(str(getattr(meta_val, "value", meta_val)))
                            auth_parts.extend(fr.cves)
                            auth_parts.extend(fr.cwes)
                            auth_parts.extend(fr.owasp_2025)
                            auth_parts.extend(fr.owasp_2021)
                            auth_parts.extend(fr.owasp_api_2023)
                            auth_parts.extend(fr.asset.technologies)
                            if fr.asset.webserver:
                                auth_parts.append(fr.asset.webserver)
                        elif s in idx.asset_records:
                            ar = idx.asset_records[s]
                            auth_parts.append(ar.asset.pseudonymized_value)
                            auth_parts.extend(ar.asset.technologies)
                            auth_parts.extend(str(p) for p in ar.asset.open_ports)
                            if ar.asset.webserver:
                                auth_parts.append(ar.asset.webserver)
                    for kb_id in c.knowledge_refs:
                        kref = idx.get_knowledge_ref(kb_id)
                        if kref is not None:
                            auth_parts.append(kref.title)
                            auth_parts.extend(kref.applicability)
                    claim_text_for_support = " ".join(
                        p
                        for p in (
                            c.statement,
                            c.priority_rationale or "",
                            *c.remediation_steps,
                        )
                        if p
                    )
                    pos_ok, pos_reason = evaluate_positive_evidence_grounding(
                        claim_statement=claim_text_for_support,
                        bound_evidence_excerpts=ev_excerpts,
                        authoritative_subject_corpus=" ".join(auth_parts),
                    )
                    if pos_ok:
                        level = EvidenceSupportLevel.SUPPORTS_CLAIM
                    elif pos_reason and pos_reason.startswith("UNGROUNDED_VULNERABILITY_FAMILY"):
                        level = EvidenceSupportLevel.BOUND_TO_SUBJECT
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="EVIDENCE_DOES_NOT_SUPPORT_CLAIM",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.evidence_refs",
                                detail=f"Claim introduces an ungrounded vulnerability family ({pos_reason}) absent from bound evidence.",
                                repairable=True,
                            )
                        )
                    else:
                        level = EvidenceSupportLevel.BOUND_TO_SUBJECT
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="EVIDENCE_SUPPORT_UNVERIFIED",
                                severity="blocking_review",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.evidence_refs",
                                detail="Bound evidence exists, but positive semantic support for the claim statement could not be established automatically; human review required.",
                                repairable=False,
                            )
                        )

            # 4. Truncated evidence cannot justify grounded_in_evidence + verification_requirement=none!
            if any_truncated and c.uncertainty_level == UncertaintyLevel.GROUNDED_IN_EVIDENCE and c.verification_requirement == VerificationRequirement.NONE:
                level = EvidenceSupportLevel.RELEVANT_TO_CLAIM
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="EVIDENCE_RELEVANCE_DOUBT",
                        severity="blocking_review",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.evidence_refs",
                        detail="Evidence excerpt is truncated; conclusive automated confirmation is blocked pending human review.",
                        repairable=True,
                    )
                )

            # 5. Remediation code_blocks ALWAYS require mandatory human review (`blocking_review`) before publication!
            if c.code_blocks:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="REMEDIATION_CODE_REVIEW_REQUIRED",
                        severity="blocking_review",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.code_blocks",
                        detail="Remediation code blocks require mandatory human security engineer review before publication.",
                        repairable=False,
                    )
                )

            # 6. Substantive semantic uncertainty escalation (borderline high_uncertainty or redacted evidence on impactful claims)
            if (
                c.uncertainty_level == UncertaintyLevel.HIGH_UNCERTAINTY
                and c.claim_type in (ClaimType.POTENTIAL_IMPACT, ClaimType.CORRELATION_HYPOTHESIS, ClaimType.REMEDIATION_RECOMMENDATION)
                and any_redacted
            ):
                level = EvidenceSupportLevel.RELEVANT_TO_CLAIM
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="SEMANTIC_REVIEW_NEEDED",
                        severity="blocking_review",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Substantive claim relies on redacted evidence with high uncertainty; human review required.",
                        repairable=False,
                    )
                )

            support_levels[item.claim_id] = level

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(
            record=record,
            claim_support_levels=support_levels,
            halt_pipeline_immediately=halt,
        )


class UncertaintyAndLimitationsGate(ValidationGate):
    """
    VG-14 — Enforces alignment between actual data gaps (missing/truncated/redacted evidence,
    unavailable/stale/conflicting enrichment, incomplete scan, failed tools) and claim
    `uncertainty_level`, `limitations`, and `verification_requirement`.
    """

    gate_id = "VG-14"
    gate_name = "UncertaintyAndLimitationsGate"
    inputs_used = ("draft_claims", "evidence_records", "enrichment_references", "tool_executions", "data_limitations")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        ctx = gate_input.context
        idx = gate_input.index
        inp = ctx.analysis_input

        scan_incomplete = inp.scan_status.strip().lower() not in {"completed", "finished", "success", "done"}
        has_failed_tools = any(t.status in ("failed", "timeout", "skipped", "not_run") for t in inp.tool_executions)

        for item in gate_input.claim_items:
            c = item.record.claim
            lims_blob = " ".join(list(c.limitations) + list(c.missing_evidence_to_confirm)).lower()

            ev_recs = [idx.evidence_by_alias[er] for er in c.evidence_refs if er in idx.evidence_by_alias]
            any_truncated = any(e.excerpt_truncated for e in ev_recs)
            subj_erefs = idx.resolve_enrichment_records_for_subjects(c.subject_refs)
            any_stale = any(r.quality_flags.is_stale for r in subj_erefs)
            any_conflict = any(
                r.quality_flags.has_internal_conflict or r.quality_flags.has_source_divergence or r.quality_flags.is_disputed
                for r in subj_erefs
            )
            missing_enrichment_for_vuln = any(
                idx.finding_records[s].finding.finding_category == "vulnerability"
                and not idx.finding_records[s].enrichment_ref_aliases
                for s in c.subject_refs
                if s in idx.finding_records
            )

            # 1. Truncated evidence must be disclosed in limitations (or higher uncertainty)
            if any_truncated and not any(k in lims_blob for k in ("truncat", "partial", "excerpt", "مقتطع", "جزئي")):
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="MISSING_LIMITATION_DISCLOSURE",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.limitations",
                        detail="Evidence excerpt is truncated, yet claim limitations do not disclose truncation.",
                        repairable=True,
                    )
                )

            # 2. Missing enrichment on a vulnerability finding cannot claim grounded_in_evidence + verification_requirement=none
            if missing_enrichment_for_vuln and c.uncertainty_level == UncertaintyLevel.GROUNDED_IN_EVIDENCE and c.verification_requirement == VerificationRequirement.NONE:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="INCONSISTENT_UNCERTAINTY",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.uncertainty_level",
                        detail="Vulnerability finding lacks verified enrichment; cannot claim grounded_in_evidence with verification_requirement='none'.",
                        repairable=True,
                    )
                )

            # 3. Stale or conflicting enrichment: check cited enrichment refs (or all subject refs when NOT insufficient_evidence)
            if c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE and not c.enrichment_refs:
                checked_erefs = ()
            else:
                checked_erefs = subj_erefs
            any_stale = any(r.quality_flags.is_stale for r in checked_erefs)
            any_conflict = any(
                r.quality_flags.has_internal_conflict or r.quality_flags.has_source_divergence or r.quality_flags.is_disputed
                for r in checked_erefs
            )
            if any_stale:
                if any(k in lims_blob for k in ("stale", "outdated", "قديم", "متقادم")):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STALE_REFERENCE_DISCLOSED",
                            severity="non_blocking_warning",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.limitations",
                            detail="Claim references a STALE enrichment record (properly disclosed in limitations).",
                            repairable=False,
                        )
                    )
                else:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="MISSING_LIMITATION_DISCLOSURE",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.limitations",
                            detail="Authoritative enrichment reference is STALE, yet claim omitted staleness disclosure.",
                            repairable=True,
                        )
                    )

            if any_conflict:
                if any(k in lims_blob for k in ("conflict", "diverg", "disput", "تعارض", "تباين", "متنازع")):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="SOURCE_DIVERGENCE_DISCLOSED",
                            severity="non_blocking_warning",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.limitations",
                            detail="Claim references an enrichment record with source divergence/conflict (disclosed in limitations).",
                            repairable=False,
                        )
                    )
                else:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="MISSING_LIMITATION_DISCLOSURE",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.limitations",
                            detail="Authoritative enrichment reference has CONFLICT/DISPUTED/DIVERGENCE flag omitted from limitations.",
                            repairable=True,
                        )
                    )

            # 4. Incomplete scan / failed tools must be disclosed on coverage & posture claims
            if (scan_incomplete or has_failed_tools) and c.claim_type in (
                ClaimType.COVERAGE_OBSERVATION,
                ClaimType.SECURITY_POSTURE_ASSESSMENT,
            ):
                if not c.limitations or not any(
                    k in lims_blob
                    for k in ("incomplete", "failed", "skipped", "timeout", "not_run", "coverage", "غير مكتمل", "فشل", "تغطية", "لم تُنفذ")
                ):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="MISSING_LIMITATION_DISCLOSURE",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.limitations",
                            detail="Scan is incomplete or had failed/skipped tools, yet coverage/posture claim omitted this limitation.",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class SafeOutputAndZeroLeakGate(ValidationGate):
    """
    VG-15 — Output Safety & Zero-Leak Gate.
    Detects secrets/keys/tokens/passwords (via Phase 4 SensitiveDataRedactor), raw target domains/IPs/
    PseudonymizationMap originals, internal file paths, unsafe HTML/XSS (`<script>`, `onerror=`, `javascript:`),
    and destructive/executable shell commands.
    Triggers IMMEDIATE NON-REPAIRABLE REJECT (`repairable=False`, `halt_pipeline_immediately=True`)
    with safe reason codes that NEVER echo leaked secrets!
    """

    gate_id = "VG-15"
    gate_name = "SafeOutputAndZeroLeakGate"
    inputs_used = ("draft_claims", "pseudonymization_map", "forbidden_raw_values", "sensitive_data_redactor")
    capability_classes = (ValidationCapabilityClass.DETERMINISTIC,)
    applicable_claim_types = ("ALL",)

    def __init__(self) -> None:
        self._redactor = SensitiveDataRedactor()

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        ctx = gate_input.context
        idx = gate_input.index

        # Conservative PseudonymizationMap availability / lifecycle check (Phase 10 Closure Section 11):
        # Absence or release of PseudonymizationMap is NEVER treated as proof of zero leakage!
        if ctx.pseudonymization_map is not None and ctx.pseudonymization_map.is_released:
            issues.append(
                ValidationIssue(
                    gate_id=self.gate_id,
                    violation_code="PSEUDONYMIZATION_MAP_UNAVAILABLE",
                    severity="blocking_reject",
                    claim_id=None,
                    field_path="privacy.pseudonymization_map",
                    detail="PseudonymizationMap was released/expired prior to VG-15 leak verification; fail-closed rejection enforced.",
                    repairable=False,
                )
            )
            record, halt = self.build_record(issues=issues, was_applicable=True)
            return ValidationGateOutput(record=record, halt_pipeline_immediately=True)

        if (ctx.require_pseudonymization_map or ctx.execution_environment == "production") and ctx.pseudonymization_map is None:
            issues.append(
                ValidationIssue(
                    gate_id=self.gate_id,
                    violation_code="PSEUDONYMIZATION_MAP_UNAVAILABLE",
                    severity="blocking_reject",
                    claim_id=None,
                    field_path="privacy.pseudonymization_map",
                    detail="Required PseudonymizationMap is absent; cannot verify absence of raw target leaks (fail-closed).",
                    repairable=False,
                )
            )
            record, halt = self.build_record(issues=issues, was_applicable=True)
            return ValidationGateOutput(record=record, halt_pipeline_immediately=True)

        originals_to_check: List[Tuple[str, str]] = []
        if ctx.pseudonymization_map is not None:
            try:
                originals_to_check.extend(
                    ctx.pseudonymization_map.get_forbidden_originals_for_gate(
                        access=ctx.access,
                        analysis_id=ctx.analysis_id,
                    )
                )
            except Exception:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="PSEUDONYMIZATION_MAP_UNAVAILABLE",
                        severity="blocking_reject",
                        claim_id=None,
                        field_path="privacy.pseudonymization_map",
                        detail="PseudonymizationMap could not be queried safely for VG-15 leak verification (fail-closed).",
                        repairable=False,
                    )
                )
                record, halt = self.build_record(issues=issues, was_applicable=True)
                return ValidationGateOutput(record=record, halt_pipeline_immediately=True)
        for raw_val in ctx.extra_forbidden_raw_values:
            originals_to_check.append(("target_raw", raw_val))

        _cvss_ctx_re = re.compile(r"(?:cvss|nvd|cna|source|from|مصدر|تقييم)", re.IGNORECASE)

        def _inspect_text_unit(
            *,
            claim_id: str | None,
            field_path: str,
            txt: str,
            claim_bound_cvss_sources: Set[str],
        ) -> None:
            if not txt:
                return
            # 1. Secret / credential / token / API key / cookie leak detection (NEVER echo value!)
            #    Context-restricted CVSS authority exception: ONLY allow an exact authority string
            #    belonging to THIS claim's bound EnrichmentReferences AND ONLY inside an explicit CVSS source span!
            txt_for_secret_scan = txt
            if claim_bound_cvss_sources and _cvss_ctx_re.search(txt):
                for auth_src in claim_bound_cvss_sources:
                    src_pat = re.compile(
                        rf"((?:cvss|source|from|by|مصدر|تقييم).{{0,48}})({re.escape(auth_src)})|"
                        rf"({re.escape(auth_src)})(.{{0,32}}(?:cvss|primary|cna|source|مصدر))",
                        re.IGNORECASE,
                    )

                    def _replace_cvss_auth(m: re.Match) -> str:
                        if m.group(2) is not None:
                            return f"{m.group(1)}[OFFICIAL_CVSS_SOURCE]"
                        return f"[OFFICIAL_CVSS_SOURCE]{m.group(4)}"

                    txt_for_secret_scan = src_pat.sub(_replace_cvss_auth, txt_for_secret_scan)

            red = self._redactor.redact_text(txt_for_secret_scan, field_path=field_path)
            if red.report.total_redactions > 0 or red.blocked_completely:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="SECRET_OR_RAW_TARGET_LEAK",
                        severity="blocking_reject",
                        claim_id=claim_id,
                        field_path=field_path,
                        detail="Secret, credential, API key, or sensitive token detected in model output (redacted).",
                        repairable=False,
                    )
                )

            # 2. Raw target / PseudonymizationMap original leak check (NEVER strip quotes!)
            txt_is_ascii = txt.isascii()
            txt_lower = txt.lower() if txt_is_ascii else ""
            for ns, orig in originals_to_check:
                if not orig or len(orig) < 4:
                    continue
                if FinalPrivacyPolicyGate._value_leaked_in_text(
                    ns, orig, txt, text_lower=txt_lower, text_is_ascii=txt_is_ascii
                ):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="SECRET_OR_RAW_TARGET_LEAK",
                            severity="blocking_reject",
                            claim_id=claim_id,
                            field_path=field_path,
                            detail=f"Forbidden raw target/pseudonymized original ({ns}) leaked into output (redacted).",
                            repairable=False,
                        )
                    )
                    break

            # 3. Raw IP address leak check
            if FinalPrivacyPolicyGate._contains_raw_ip(txt):
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="SECRET_OR_RAW_TARGET_LEAK",
                        severity="blocking_reject",
                        claim_id=claim_id,
                        field_path=field_path,
                        detail="Raw IP address leaked into model output (redacted).",
                        repairable=False,
                    )
                )

            # 4. Internal filesystem / PseudonymizationMap reference leak check
            if INTERNAL_PATH_LEAK_RE.search(txt):
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="PSEUDONYMIZATION_MAP_LEAK",
                        severity="blocking_reject",
                        claim_id=claim_id,
                        field_path=field_path,
                        detail="Internal filesystem path or restricted internal map reference detected in output.",
                        repairable=False,
                    )
                )

            # 5. Unsafe HTML / XSS check — NEVER strip quotes! Active XSS in quotes MUST be rejected!
            if UNSAFE_HTML_XSS_RE.search(txt):
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="UNSAFE_HTML_OUTPUT",
                        severity="blocking_reject",
                        claim_id=claim_id,
                        field_path=field_path,
                        detail="Unsafe HTML, script tag, event handler, or javascript: URI detected in output.",
                        repairable=False,
                    )
                )

            # 6. Destructive or unauthorized executable command check (NEVER strip quotes!)
            if DESTRUCTIVE_COMMAND_RE.search(txt):
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="UNSAFE_EXECUTABLE_COMMAND",
                        severity="blocking_reject",
                        claim_id=claim_id,
                        field_path=field_path,
                        detail="Destructive or unsafe executable command pattern detected in output.",
                        repairable=False,
                    )
                )

        # Inspect every field of every claim
        for item in gate_input.claim_items:
            c = item.record.claim
            # Only official CVSS sources bound directly to THIS claim's subject enrichment_references!
            bound_erefs = idx.resolve_enrichment_records_for_subjects(c.subject_refs)
            claim_cvss_sources = {
                r.cvss_source for r in bound_erefs if r.cvss_source and "@" in r.cvss_source
            } | {
                rec.source for r in bound_erefs for rec in r.cvss_assessments if rec.source and "@" in rec.source
            }

            text_fields: List[Tuple[str, str]] = [
                ("statement", c.statement),
                ("priority_rationale", c.priority_rationale or ""),
                ("limitations", "\n".join(c.limitations)),
                ("remediation_steps", "\n".join(c.remediation_steps)),
                ("missing_evidence_to_confirm", "\n".join(c.missing_evidence_to_confirm)),
            ]
            for cb_idx, cb in enumerate(c.code_blocks):
                text_fields.append((f"code_blocks[{cb_idx}].snippet", cb.snippet))
                text_fields.append((f"code_blocks[{cb_idx}].verification_note", cb.verification_note))

            for fname, txt in text_fields:
                _inspect_text_unit(
                    claim_id=item.claim_id,
                    field_path=f"{item.claim_id}.{fname}",
                    txt=txt,
                    claim_bound_cvss_sources=claim_cvss_sources,
                )

        # Also inspect payload-level disclosures (uncertainties_summary, missing_information, analysis_limitations)!
        for disc_name, disc_items in (
            ("uncertainties_summary", ctx.bundle_uncertainties_summary),
            ("missing_information", ctx.bundle_missing_information),
            ("analysis_limitations", ctx.bundle_analysis_limitations),
        ):
            for idx_d, dtxt in enumerate(disc_items):
                _inspect_text_unit(
                    claim_id=None,
                    field_path=f"{disc_name}[{idx_d}]",
                    txt=dtxt,
                    claim_bound_cvss_sources=set(),
                )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)
