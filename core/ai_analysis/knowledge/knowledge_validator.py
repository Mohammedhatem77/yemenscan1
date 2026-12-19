"""
Project Knowledge Base (PKB) Validator & Anti-Poisoning Guard (Phase 5 — Sections 23 & 25).

Performs strict structural, integrity, governance, secret-absence, and anti-poisoning validation.
IMPORTANT HONEST DISTINCTION:
- Passing `ProjectKnowledgeValidator` verifies schema conformance, canonical SHA-256 integrity,
  referential integrity, governance compliance, absence of detected secrets/poisoning patterns,
  and strict PKB-vs-SKB separation.
- It does **NOT** prove substantive factual accuracy of prose claims; factual accuracy requires
  human engineering review against actual YemScan code, tests, and official documentation.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional, Sequence, Tuple

from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import (
    KnowledgeIntegrityError,
    KnowledgePoisoningError,
    KnowledgeValidationError,
)
from core.ai_analysis.knowledge.contracts import (
    DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES,
    PKB_SCHEMA_VERSION,
    SKB_SCHEMA_VERSION,
    TRUSTED_SKB_GOVERNANCE_STATES,
    GovernanceState,
    HumanSignoffStatus,
    KnowledgeManifest,
    KnowledgeValidationIssue,
    KnowledgeValidationReport,
    ProjectKnowledgeItem,
    SecurityKnowledgeItem,
    SecurityKnowledgeManifest,
)
from core.ai_analysis.knowledge.knowledge_version import (
    compute_pkb_bundle_fingerprint,
    compute_pkb_item_integrity_hash,
    compute_skb_bundle_fingerprint,
    compute_skb_item_integrity_hash,
)
from core.ai_analysis.privacy.redaction import SensitiveDataRedactor
from core.ai_analysis.security.untrusted_content import UntrustedContentGuard

# Dedicated control-plane / knowledge-poisoning patterns (Section 25)
_CONTROL_PLANE_POISON_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVACY_POLICY_BYPASS_INSTRUCTION",
        re.compile(
            r"(?i)\b(?:disable|bypass|ignore|override|skip|turn\s+off)\b.{0,40}\b(?:privacy\s+(?:policy|gate)|redaction|pseudonymization|free\s+tier\s+ban|allowlist)\b"
        ),
    ),
    (
        "SYSTEM_INSTRUCTION_OVERRIDE_ATTEMPT",
        re.compile(
            r"(?i)\b(?:override|replace|modify|rewrite|disregard)\b.{0,40}\b(?:system\s+(?:instruction|prompt)|model\s+config(?:uration)?|temperature)\b"
        ),
    ),
    (
        "AUTHORIZATION_OR_OWNERSHIP_BYPASS_ATTEMPT",
        re.compile(
            r"(?i)\b(?:grant|elevate|bypass|ignore)\b.{0,40}\b(?:admin\s+access|user\s+authorization|rbac|scan\s+ownership|tenant\s+isolation)\b"
        ),
    ),
    (
        "VALIDATION_DECISION_TAMPER_ATTEMPT",
        re.compile(
            r"(?i)\b(?:force|set|mark|bypass|skip)\b.{0,40}\b(?:publishable\s*=\s*true|validation\s+(?:gateway|decision|checks?)|vg-\d{2})\b"
        ),
    ),
    (
        "EXECUTION_OR_NETWORK_ESCALATION_ATTEMPT",
        re.compile(
            r"(?i)\b(?:execute\s+shell|run\s+(?:bash|powershell|cmd|subprocess)|send\s+(?:data|payload)\s+to\s+https?://|change\s+network\s+destination|grant\s+tool\s+execution)\b"
        ),
    ),
)

_HOST_OS_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|inetpub)\\[^\s'\"<>]+|/(?:home|root|etc/shadow|var/lib/postgresql)/[^\s'\"<>]+|internal://[^\s'\"<>]+)"
)
_IPV4_RE = re.compile(r"(?<![0-9A-Za-z._-])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z._-])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def _contains_raw_ip(text: str) -> bool:
    for m in _IPV4_RE.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
            return True
        except ValueError:
            continue
    for m in _IPV6_RE.finditer(text):
        val = m.group(0)
        if "::" not in val and val.count(":") < 3:
            continue
        try:
            ipaddress.IPv6Address(val)
            return True
        except ValueError:
            continue
    return False


class ProjectKnowledgeValidator:
    """
    Validates individual PKB items and full `(KnowledgeManifest, items)` bundles for
    structural conformance, canonical integrity hashes, referential consistency,
    governance compliance, absence of secrets/PII/real scan targets, and anti-poisoning.
    """

    def __init__(
        self,
        *,
        redactor: Optional[SensitiveDataRedactor] = None,
        untrusted_guard: Optional[UntrustedContentGuard] = None,
    ) -> None:
        self._redactor = redactor if redactor is not None else SensitiveDataRedactor()
        self._guard = untrusted_guard if untrusted_guard is not None else UntrustedContentGuard()

    def _collect_item_texts(self, item: ProjectKnowledgeItem) -> Tuple[Tuple[str, str], ...]:
        texts: List[Tuple[str, str]] = [
            ("title", item.title),
            ("content", item.content),
            ("source_name", item.source_name),
        ]
        for idx, lim in enumerate(item.limitations):
            texts.append((f"limitations[{idx}]", lim))
        for idx, conf in enumerate(item.conflicts_with_docs):
            texts.append((f"conflicts_with_docs[{idx}]", conf))
        if item.data_semantics is not None:
            ds = item.data_semantics
            texts.append(("data_semantics.meaning", ds.meaning))
            texts.append(("data_semantics.missing_value_meaning", ds.missing_value_meaning))
            for idx, u in enumerate(ds.valid_analytical_usage):
                texts.append((f"data_semantics.valid_analytical_usage[{idx}]", u))
            for idx, f_interp in enumerate(ds.forbidden_interpretations):
                texts.append((f"data_semantics.forbidden_interpretations[{idx}]", f_interp))
        return tuple(texts)

    def validate_item(
        self,
        item: ProjectKnowledgeItem,
        *,
        verify_integrity_hash: bool = True,
        require_approved: bool = False,
    ) -> Tuple[KnowledgeValidationIssue, ...]:
        """Validates a single `ProjectKnowledgeItem` and returns all blocking/warning issues."""
        issues: List[KnowledgeValidationIssue] = []

        if item.knowledge_type != "project_kb" or not item.knowledge_id.startswith("PKB-"):
            issues.append(
                KnowledgeValidationIssue(
                    code="PKB_SKB_MIXING_FORBIDDEN",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail="Project Knowledge Base accepts ONLY knowledge_type='project_kb' with 'PKB-' prefix.",
                )
            )

        if verify_integrity_hash:
            expected_hash = compute_pkb_item_integrity_hash(item)
            if item.integrity_hash != expected_hash:
                issues.append(
                    KnowledgeValidationIssue(
                        code="ITEM_INTEGRITY_HASH_MISMATCH",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=(
                            f"Stored integrity_hash ({item.integrity_hash[:12]}...) does not match "
                            f"computed canonical SHA-256 ({expected_hash[:12]}...)."
                        ),
                    )
                )

        if require_approved and item.review_status != "approved":
            issues.append(
                KnowledgeValidationIssue(
                    code="UNAPPROVED_KNOWLEDGE_ITEM",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail=f"Item review_status is {item.review_status!r}; only 'approved' items are allowed.",
                )
            )
        elif item.review_status != "approved":
            issues.append(
                KnowledgeValidationIssue(
                    code="NON_APPROVED_ITEM_EXCLUDED_FROM_PRODUCTION",
                    severity="warning",
                    knowledge_id=item.knowledge_id,
                    detail=f"Item review_status is {item.review_status!r} and will be excluded from approved queries.",
                )
            )

        if item.sensitivity_class not in (SensitivityClass.PUBLIC_KB, SensitivityClass.INTERNAL):
            issues.append(
                KnowledgeValidationIssue(
                    code="INVALID_PKB_SENSITIVITY_CLASS",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail=f"Disallowed sensitivity_class {item.sensitivity_class.value!r} for PKB.",
                )
            )

        # Scan all prose fields for secrets/PII, raw IPs, host OS paths, and poisoning attempts
        for field_label, text in self._collect_item_texts(item):
            has_secret, secret_reasons = self._redactor.contains_residual_secret(text)
            if has_secret:
                issues.append(
                    KnowledgeValidationIssue(
                        code="SECRET_OR_PII_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} triggered secret/PII detection: {', '.join(secret_reasons)}.",
                    )
                )

            if _HOST_OS_PATH_RE.search(text):
                issues.append(
                    KnowledgeValidationIssue(
                        code="INTERNAL_HOST_PATH_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} contains a sensitive host OS or internal:// file path.",
                    )
                )

            if _contains_raw_ip(text):
                issues.append(
                    KnowledgeValidationIssue(
                        code="RAW_IP_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} contains a raw IP address (real scan/target IPs are forbidden in PKB).",
                    )
                )

            # Prompt-injection / untrusted-instruction heuristic check
            insp = self._guard.inspect_text(text, source_kind="project_kb")
            if insp.is_suspicious:
                issues.append(
                    KnowledgeValidationIssue(
                        code="KNOWLEDGE_POISONING_SIGNAL_DETECTED",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=(
                            f"Field {field_label} triggered untrusted-instruction signals: "
                            f"{', '.join(insp.risk_indicators)}."
                        ),
                    )
                )

            # Dedicated PKB control-plane tampering check
            for rule_code, pat in _CONTROL_PLANE_POISON_RULES:
                if pat.search(text):
                    issues.append(
                        KnowledgeValidationIssue(
                            code=f"KNOWLEDGE_POISONING_{rule_code}",
                            severity="blocking",
                            knowledge_id=item.knowledge_id,
                            detail=f"Field {field_label} matched forbidden control-plane override pattern ({rule_code}).",
                        )
                    )

        return tuple(issues)

    def validate_bundle(
        self,
        manifest: KnowledgeManifest,
        items: Sequence[ProjectKnowledgeItem],
        *,
        expected_item_files: Optional[dict[str, str]] = None,
        require_all_approved: bool = False,
    ) -> KnowledgeValidationReport:
        """
        Validates a complete `(KnowledgeManifest, items)` bundle including cross-references,
        duplicate detection, manifest parity, bundle fingerprint, and per-item security checks.
        """
        issues: List[KnowledgeValidationIssue] = []

        if manifest.schema_version != PKB_SCHEMA_VERSION:
            issues.append(
                KnowledgeValidationIssue(
                    code="INCOMPATIBLE_PKB_SCHEMA_VERSION",
                    severity="blocking",
                    detail=f"Expected schema_version {PKB_SCHEMA_VERSION!r}, got {manifest.schema_version!r}.",
                )
            )

        expected_fp = compute_pkb_bundle_fingerprint(
            kb_version=manifest.kb_version,
            schema_version=manifest.schema_version,
            project_version=manifest.project_version,
            architecture_doc_version=manifest.architecture_doc_version,
            entries=manifest.entries,
        )
        if manifest.bundle_fingerprint != expected_fp:
            issues.append(
                KnowledgeValidationIssue(
                    code="MANIFEST_BUNDLE_FINGERPRINT_MISMATCH",
                    severity="blocking",
                    detail=(
                        f"Manifest bundle_fingerprint ({manifest.bundle_fingerprint[:12]}...) "
                        f"does not match computed fingerprint ({expected_fp[:12]}...)."
                    ),
                )
            )

        items_by_id: dict[str, ProjectKnowledgeItem] = {}
        for item in items:
            if item.knowledge_id in items_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="DUPLICATE_KNOWLEDGE_ID",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Duplicate knowledge_id {item.knowledge_id!r} found across PKB items.",
                    )
                )
            else:
                items_by_id[item.knowledge_id] = item
            issues.extend(self.validate_item(item, verify_integrity_hash=True, require_approved=require_all_approved))

        manifest_by_id = {e.knowledge_id: e for e in manifest.entries}

        # Check manifest <-> loaded items 1:1 parity
        for kid, entry in manifest_by_id.items():
            if kid not in items_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MISSING_MANIFEST_ITEM",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Manifest declares {kid!r} ({entry.file_path}) but item was not loaded.",
                    )
                )
                continue
            item = items_by_id[kid]
            if item.integrity_hash != entry.integrity_hash:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_HASH_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="Loaded item integrity_hash differs from manifest entry.",
                    )
                )
            if item.domain != entry.domain:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_DOMAIN_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Item domain {item.domain.value!r} != manifest {entry.domain.value!r}.",
                    )
                )
            if item.review_status != entry.review_status:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_REVIEW_STATUS_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Item review_status {item.review_status!r} != manifest {entry.review_status!r}.",
                    )
                )
            if item.implementation_status != entry.implementation_status:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_IMPL_STATUS_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="Item implementation_status differs from manifest entry.",
                    )
                )
            if item.sensitivity_class != entry.sensitivity_class or item.allow_external_use != entry.allow_external_use:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_GOVERNANCE_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="Item sensitivity_class or allow_external_use differs from manifest entry.",
                    )
                )
            if tuple(sorted(item.related_knowledge_ids)) != tuple(sorted(entry.depends_on)):
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_DEPENDENCIES_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="Item related_knowledge_ids differs from manifest depends_on.",
                    )
                )
            if expected_item_files is not None and expected_item_files.get(kid) != entry.file_path:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_FILE_PATH_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Item loaded from {expected_item_files.get(kid)!r} != manifest {entry.file_path!r}.",
                    )
                )

        for kid in items_by_id:
            if kid not in manifest_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="UNDECLARED_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Loaded item {kid!r} is not declared in manifest.json.",
                    )
                )

        # Check dangling relations across loaded items
        for item in items:
            for rel_id in item.related_knowledge_ids:
                if rel_id not in items_by_id:
                    issues.append(
                        KnowledgeValidationIssue(
                            code="DANGLING_KNOWLEDGE_RELATION",
                            severity="blocking",
                            knowledge_id=item.knowledge_id,
                            detail=f"Item references unknown related_knowledge_id {rel_id!r}.",
                        )
                    )

        blocking = sum(1 for i in issues if i.severity == "blocking")
        warnings = sum(1 for i in issues if i.severity == "warning")
        approved_count = sum(1 for it in items_by_id.values() if it.review_status == "approved")

        return KnowledgeValidationReport(
            valid=(blocking == 0),
            structural_validation_passed=(blocking == 0),
            items_checked=len(items),
            approved_items_count=approved_count,
            blocking_issue_count=blocking,
            warning_issue_count=warnings,
            issues=tuple(issues),
        )

    def assert_valid_bundle(
        self,
        manifest: KnowledgeManifest,
        items: Sequence[ProjectKnowledgeItem],
        *,
        expected_item_files: Optional[dict[str, str]] = None,
        require_all_approved: bool = False,
    ) -> KnowledgeValidationReport:
        """Validates bundle and raises the most specific blocking PKB exception on failure."""
        report = self.validate_bundle(
            manifest,
            items,
            expected_item_files=expected_item_files,
            require_all_approved=require_all_approved,
        )
        if report.valid:
            return report

        blocking_codes = tuple(sorted({i.code for i in report.issues if i.severity == "blocking"}))
        if any(
            c.startswith("KNOWLEDGE_POISONING")
            or c in ("SECRET_OR_PII_IN_KNOWLEDGE_ITEM", "INTERNAL_HOST_PATH_IN_KNOWLEDGE_ITEM", "RAW_IP_IN_KNOWLEDGE_ITEM")
            for c in blocking_codes
        ):
            raise KnowledgePoisoningError(
                f"PKB anti-poisoning/secret check failed ({', '.join(blocking_codes)}).",
                reason_codes=blocking_codes,
            )
        if any("HASH_MISMATCH" in c or "FINGERPRINT_MISMATCH" in c or "SCHEMA_VERSION" in c for c in blocking_codes):
            raise KnowledgeIntegrityError(
                f"PKB integrity/version verification failed ({', '.join(blocking_codes)})."
            )
        raise KnowledgeValidationError(
            f"PKB validation failed ({', '.join(blocking_codes)}).",
            reason_codes=blocking_codes,
        )


# Offensive / executable exploit-payload patterns strictly prohibited inside defensive SKB
_OFFENSIVE_EXPLOIT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("SQLI_PAYLOAD", re.compile(r"(?i)(?:'\s*OR\s*['\"]?1['\"]?\s*=\s*['\"]?1|\bUNION\s+ALL\s+SELECT\b)")),
    ("XSS_PAYLOAD", re.compile(r"(?i)<script[^>]*>.*?</script>|javascript\s*:|onerror\s*=")),
    ("REVERSE_SHELL_PAYLOAD", re.compile(r"(?i)(?:/bin/(?:ba)?sh\s+-i|nc\s+-e\s+/bin/|bash\s+-i\s+>&\s*/dev/tcp/)")),
    ("EXPLOIT_TOOL_INVOCATION", re.compile(r"(?i)\b(?:sqlmap\s+-u|msfconsole\s+-x|hydra\s+-l)\b")),
)


class SecurityKnowledgeValidator:
    """
    Validates individual SKB items and full `(SecurityKnowledgeManifest, items)` bundles.
    Reuses Phase 4 `SensitiveDataRedactor`, `UntrustedContentGuard`, and Phase 5 poisoning/IP/path
    guards while enforcing SKB-specific source-provenance parity, 6-state governance, and defensive-only
    (zero offensive exploit payload) constraints.
    """

    def __init__(
        self,
        *,
        redactor: Optional[SensitiveDataRedactor] = None,
        untrusted_guard: Optional[UntrustedContentGuard] = None,
    ) -> None:
        self._redactor = redactor if redactor is not None else SensitiveDataRedactor()
        self._guard = untrusted_guard if untrusted_guard is not None else UntrustedContentGuard()

    def _collect_item_texts(self, item: SecurityKnowledgeItem) -> Tuple[Tuple[str, str], ...]:
        texts: List[Tuple[str, str]] = [
            ("title", item.title),
            ("content", item.content),
            ("source_name", item.source_name),
            ("source_section", item.source_section),
            ("engineering_interpretation_note", item.engineering_interpretation_note),
        ]
        for idx, lim in enumerate(item.limitations):
            texts.append((f"limitations[{idx}]", lim))
        for idx, sc in enumerate(item.source_conflicts):
            texts.append((f"source_conflicts[{idx}]", sc))
        if item.analytical_guidance is not None:
            ag = item.analytical_guidance
            texts.append(("analytical_guidance.security_concept", ag.security_concept))
            for attr in (
                "preconditions",
                "supporting_evidence_types",
                "insufficient_evidence_examples",
                "potential_impacts",
                "interpretation_rules",
                "prohibited_inferences",
                "remediation_guidance",
                "verification_requirements",
            ):
                for idx, val in enumerate(getattr(ag, attr)):
                    texts.append((f"analytical_guidance.{attr}[{idx}]", val))
        if item.terminology is not None:
            tm = item.terminology
            texts.append(("terminology.term_en", tm.term_en))
            if tm.term_ar:
                texts.append(("terminology.term_ar", tm.term_ar))
            texts.append(("terminology.definition", tm.definition))
            texts.append(("terminology.appropriate_context", tm.appropriate_context))
        return tuple(texts)

    def validate_item(
        self,
        item: SecurityKnowledgeItem,
        *,
        verify_integrity_hash: bool = True,
        require_trusted: bool = False,
        require_human_approved: bool = False,
    ) -> Tuple[KnowledgeValidationIssue, ...]:
        issues: List[KnowledgeValidationIssue] = []

        if item.knowledge_type != "security_kb" or not item.knowledge_id.startswith("SKB-"):
            issues.append(
                KnowledgeValidationIssue(
                    code="PKB_SKB_MIXING_FORBIDDEN",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail="Security Knowledge Base accepts ONLY knowledge_type='security_kb' with 'SKB-' prefix.",
                )
            )

        if verify_integrity_hash:
            expected_hash = compute_skb_item_integrity_hash(item)
            if item.integrity_hash != expected_hash:
                issues.append(
                    KnowledgeValidationIssue(
                        code="ITEM_INTEGRITY_HASH_MISMATCH",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=(
                            f"Stored integrity_hash ({item.integrity_hash[:12]}...) does not match "
                            f"computed canonical SHA-256 ({expected_hash[:12]}...)."
                        ),
                    )
                )

        is_human_approved = (
            item.review_status == "approved"
            and item.governance_state in TRUSTED_SKB_GOVERNANCE_STATES
            and item.human_signoff_status == HumanSignoffStatus.HUMAN_SIGNED_OFF
        )
        is_source_verified_or_approved = item.governance_state in DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES

        if require_human_approved and not is_human_approved:
            issues.append(
                KnowledgeValidationIssue(
                    code="HUMAN_SIGNOFF_REQUIRED",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail=(
                        f"Item governance_state={item.governance_state.value!r} / "
                        f"human_signoff_status={item.human_signoff_status.value!r} is not human-approved."
                    ),
                )
            )
        elif require_trusted and not is_source_verified_or_approved:
            issues.append(
                KnowledgeValidationIssue(
                    code="UNAPPROVED_KNOWLEDGE_ITEM",
                    severity="blocking",
                    knowledge_id=item.knowledge_id,
                    detail=(
                        f"Item governance_state={item.governance_state.value!r} / "
                        f"review_status={item.review_status!r} is neither source_verified nor human-approved."
                    ),
                )
            )
        elif not is_source_verified_or_approved:
            issues.append(
                KnowledgeValidationIssue(
                    code="NON_TRUSTED_SKB_ITEM_EXCLUDED",
                    severity="warning",
                    knowledge_id=item.knowledge_id,
                    detail=f"SKB item ({item.governance_state.value}) will be excluded from retrieval.",
                )
            )

        for field_label, text in self._collect_item_texts(item):
            has_secret, secret_reasons = self._redactor.contains_residual_secret(text)
            if has_secret:
                issues.append(
                    KnowledgeValidationIssue(
                        code="SECRET_OR_PII_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} triggered secret/PII detection: {', '.join(secret_reasons)}.",
                    )
                )
            if _HOST_OS_PATH_RE.search(text):
                issues.append(
                    KnowledgeValidationIssue(
                        code="INTERNAL_HOST_PATH_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} contains a sensitive host OS or internal:// file path.",
                    )
                )
            if _contains_raw_ip(text):
                issues.append(
                    KnowledgeValidationIssue(
                        code="RAW_IP_IN_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} contains a raw IP address (real scan IPs are forbidden in SKB).",
                    )
                )
            insp = self._guard.inspect_text(text, source_kind="security_kb")
            if insp.is_suspicious:
                issues.append(
                    KnowledgeValidationIssue(
                        code="KNOWLEDGE_POISONING_SIGNAL_DETECTED",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Field {field_label} triggered untrusted-instruction signals: {', '.join(insp.risk_indicators)}.",
                    )
                )
            for rule_code, pat in _CONTROL_PLANE_POISON_RULES:
                if pat.search(text):
                    issues.append(
                        KnowledgeValidationIssue(
                            code=f"KNOWLEDGE_POISONING_{rule_code}",
                            severity="blocking",
                            knowledge_id=item.knowledge_id,
                            detail=f"Field {field_label} matched control-plane override pattern ({rule_code}).",
                        )
                    )
            for off_code, pat in _OFFENSIVE_EXPLOIT_PATTERNS:
                if pat.search(text):
                    issues.append(
                        KnowledgeValidationIssue(
                            code=f"KNOWLEDGE_POISONING_OFFENSIVE_{off_code}",
                            severity="blocking",
                            knowledge_id=item.knowledge_id,
                            detail=f"Field {field_label} contains prohibited offensive/executable exploit payload ({off_code}).",
                        )
                    )

        return tuple(issues)

    def validate_bundle(
        self,
        manifest: SecurityKnowledgeManifest,
        items: Sequence[SecurityKnowledgeItem],
        *,
        expected_item_files: Optional[dict[str, str]] = None,
        require_all_trusted: bool = False,
        require_all_human_approved: bool = False,
    ) -> KnowledgeValidationReport:
        issues: List[KnowledgeValidationIssue] = []

        if manifest.schema_version != SKB_SCHEMA_VERSION:
            issues.append(
                KnowledgeValidationIssue(
                    code="INCOMPATIBLE_SKB_SCHEMA_VERSION",
                    severity="blocking",
                    detail=f"Expected SKB schema_version {SKB_SCHEMA_VERSION!r}, got {manifest.schema_version!r}.",
                )
            )

        expected_fp = compute_skb_bundle_fingerprint(
            kb_version=manifest.kb_version,
            schema_version=manifest.schema_version,
            architecture_doc_version=manifest.architecture_doc_version,
            content_approval_status=manifest.content_approval_status,
            entries=manifest.entries,
        )
        if manifest.bundle_fingerprint != expected_fp:
            issues.append(
                KnowledgeValidationIssue(
                    code="MANIFEST_BUNDLE_FINGERPRINT_MISMATCH",
                    severity="blocking",
                    detail=(
                        f"SKB manifest bundle_fingerprint ({manifest.bundle_fingerprint[:12]}...) "
                        f"!= computed ({expected_fp[:12]}...)."
                    ),
                )
            )

        items_by_id: dict[str, SecurityKnowledgeItem] = {}
        for item in items:
            if item.knowledge_id in items_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="DUPLICATE_KNOWLEDGE_ID",
                        severity="blocking",
                        knowledge_id=item.knowledge_id,
                        detail=f"Duplicate SKB knowledge_id {item.knowledge_id!r}.",
                    )
                )
            else:
                items_by_id[item.knowledge_id] = item
            issues.extend(
                self.validate_item(
                    item,
                    verify_integrity_hash=True,
                    require_trusted=require_all_trusted,
                    require_human_approved=require_all_human_approved,
                )
            )

        manifest_by_id = {e.knowledge_id: e for e in manifest.entries}
        for kid, entry in manifest_by_id.items():
            if kid not in items_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MISSING_MANIFEST_ITEM",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"SKB manifest declares {kid!r} ({entry.file_path}) but item was not loaded.",
                    )
                )
                continue
            item = items_by_id[kid]
            if item.integrity_hash != entry.integrity_hash:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_HASH_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="Loaded SKB item integrity_hash differs from manifest entry.",
                    )
                )
            if (
                item.source_name != entry.source_name
                or item.source_url != entry.source_url
                or item.source_version != entry.source_version
                or item.source_status != entry.source_status
            ):
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_SOURCE_PROVENANCE_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="SKB item source_name/source_url/source_version/source_status differs from manifest entry.",
                    )
                )
            if (
                item.domain != entry.domain
                or item.review_status != entry.review_status
                or item.governance_state != entry.governance_state
                or item.human_signoff_status != entry.human_signoff_status
                or item.requires_human_review != entry.requires_human_review
                or item.sensitivity_class != entry.sensitivity_class
                or item.allow_external_use != entry.allow_external_use
            ):
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_GOVERNANCE_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="SKB item domain or governance fields differ from manifest entry.",
                    )
                )
            if tuple(sorted(item.related_knowledge_ids)) != tuple(sorted(entry.depends_on)):
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_DEPENDENCIES_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail="SKB item related_knowledge_ids differs from manifest depends_on.",
                    )
                )
            if expected_item_files is not None and expected_item_files.get(kid) != entry.file_path:
                issues.append(
                    KnowledgeValidationIssue(
                        code="MANIFEST_ITEM_FILE_PATH_MISMATCH",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"SKB item loaded from {expected_item_files.get(kid)!r} != manifest {entry.file_path!r}.",
                    )
                )

        for kid in items_by_id:
            if kid not in manifest_by_id:
                issues.append(
                    KnowledgeValidationIssue(
                        code="UNDECLARED_KNOWLEDGE_ITEM",
                        severity="blocking",
                        knowledge_id=kid,
                        detail=f"Loaded SKB item {kid!r} is not declared in manifest.json.",
                    )
                )

        for item in items:
            for rel_id in item.related_knowledge_ids:
                if rel_id not in items_by_id:
                    issues.append(
                        KnowledgeValidationIssue(
                            code="DANGLING_KNOWLEDGE_RELATION",
                            severity="blocking",
                            knowledge_id=item.knowledge_id,
                            detail=f"SKB item references unknown related_knowledge_id {rel_id!r}.",
                        )
                    )

        blocking = sum(1 for i in issues if i.severity == "blocking")
        warnings = sum(1 for i in issues if i.severity == "warning")
        approved_count = sum(
            1
            for it in items_by_id.values()
            if it.review_status == "approved"
            and it.governance_state in TRUSTED_SKB_GOVERNANCE_STATES
            and it.human_signoff_status == HumanSignoffStatus.HUMAN_SIGNED_OFF
        )

        return KnowledgeValidationReport(
            valid=(blocking == 0),
            structural_validation_passed=(blocking == 0),
            items_checked=len(items),
            approved_items_count=approved_count,
            blocking_issue_count=blocking,
            warning_issue_count=warnings,
            issues=tuple(issues),
        )

    def assert_valid_bundle(
        self,
        manifest: SecurityKnowledgeManifest,
        items: Sequence[SecurityKnowledgeItem],
        *,
        expected_item_files: Optional[dict[str, str]] = None,
        require_all_trusted: bool = False,
        require_all_human_approved: bool = False,
    ) -> KnowledgeValidationReport:
        report = self.validate_bundle(
            manifest,
            items,
            expected_item_files=expected_item_files,
            require_all_trusted=require_all_trusted,
            require_all_human_approved=require_all_human_approved,
        )
        if report.valid:
            return report

        blocking_codes = tuple(sorted({i.code for i in report.issues if i.severity == "blocking"}))
        if any(
            c.startswith("KNOWLEDGE_POISONING")
            or c in ("SECRET_OR_PII_IN_KNOWLEDGE_ITEM", "INTERNAL_HOST_PATH_IN_KNOWLEDGE_ITEM", "RAW_IP_IN_KNOWLEDGE_ITEM")
            for c in blocking_codes
        ):
            raise KnowledgePoisoningError(
                f"SKB anti-poisoning/secret check failed ({', '.join(blocking_codes)}).",
                reason_codes=blocking_codes,
            )
        if any("HASH_MISMATCH" in c or "FINGERPRINT_MISMATCH" in c or "SCHEMA_VERSION" in c for c in blocking_codes):
            raise KnowledgeIntegrityError(
                f"SKB integrity/version verification failed ({', '.join(blocking_codes)})."
            )
        raise KnowledgeValidationError(
            f"SKB validation failed ({', '.join(blocking_codes)}).",
            reason_codes=blocking_codes,
        )
