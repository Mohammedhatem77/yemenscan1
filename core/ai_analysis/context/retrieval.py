"""
Deterministic Dual-KB Knowledge Retrieval, Selection & Ranking Engine (Phase 7 — Sections 8, 9, 10).

Design guarantees:
- 100% deterministic: ZERO embeddings, ZERO vector databases, ZERO Gemini/LLM calls, ZERO randomness.
- Dual-KB: queries PKB (`ProjectKnowledgeRegistry`) and SKB (`SecurityKnowledgeRegistry`) independently.
- Eligibility BEFORE Ranking: enforces `KnowledgeUsagePolicy` BEFORE scoring/ranking so unapproved,
  human-review-pending, or INTERNAL items NEVER enter production context regardless of relevance score.
- Honest Fail-Closed handling of missing mandatory SKB knowledge in `production_trusted` mode.
- Version conflict tracking: preserves enrichment CVSS/OWASP/CWE editions without silent overriding.
- Produces an auditable internal-only `RetrievalManifest` with deterministic `retrieval_fingerprint`.
"""

from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from core.ai_analysis.contracts.inputs import AnalysisInput, InternalFindingRecord
from core.ai_analysis.contracts.provenance import EnrichmentReference, ExternalKnowledgeSnippet
from core.ai_analysis.enums import EnrichmentVerificationStatus, SensitivityClass
from core.ai_analysis.exceptions import KnowledgeGovernanceError, RetrievalError
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeItem,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeItem,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.context.contracts import (
    RELEVANCE_TIER_PRIORITY,
    KnowledgeExclusionRecord,
    KnowledgeSelectionRecord,
    RelevanceTier,
    RetrievalConflictRecord,
    RetrievalManifest,
    RetrievalPolicyConfig,
    RetrievalQuery,
)
from core.ai_analysis.serialization import CANONICAL_SERIALIZATION_VERSION, sha256_canonical

# Structured deterministic mappings (zero LLM guessing)
_TOOL_TO_PKB_IDS: Mapping[str, Tuple[str, ...]] = {
    "subfinder": ("PKB-TOOL-SUBFINDER-01", "PKB-SCAN-ASSETS-01"),
    "naabu": ("PKB-TOOL-NAABU-01", "PKB-SCAN-ASSETS-01"),
    "httpx": ("PKB-TOOL-HTTPX-01", "PKB-SCAN-ASSETS-01"),
    "kiterunner": ("PKB-TOOL-KITERUNNER-01", "PKB-SCAN-ASSETS-01"),
    "nuclei": ("PKB-TOOL-NUCLEI-01", "PKB-PROC-NORMALIZATION-01"),
    "wapiti": ("PKB-TOOL-WAPITI-01", "PKB-PROC-NORMALIZATION-01"),
    "origin_recon": ("PKB-TOOL-ORIGIN-01",),
}

_TASK_MANDATORY_PKB: Mapping[AnalysisTaskType, Tuple[str, ...]] = {
    AnalysisTaskType.FINDING_ANALYSIS: ("PKB-ANALYSIS-TRUST-01", "PKB-PROC-NORMALIZATION-01"),
    AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS: ("PKB-ANALYSIS-TRUST-01", "PKB-SCAN-ASSETS-01"),
    AnalysisTaskType.EVIDENCE_INTERPRETATION: ("PKB-ANALYSIS-TRUST-01", "PKB-EVID-INTERPRETATION-01"),
    AnalysisTaskType.VULNERABILITY_PRECONDITIONS: ("PKB-ANALYSIS-TRUST-01", "PKB-ENRICH-POLICY-01"),
    AnalysisTaskType.POTENTIAL_IMPACT_ANALYSIS: ("PKB-ANALYSIS-TRUST-01",),
    AnalysisTaskType.REMEDIATION_GUIDANCE: ("PKB-ANALYSIS-TRUST-01",),
    AnalysisTaskType.RISK_AND_PRIORITY_INTERPRETATION: ("PKB-ANALYSIS-TRUST-01", "PKB-PROC-SEVERITY-01"),
    AnalysisTaskType.CROSS_FINDING_CORRELATION: ("PKB-ANALYSIS-TRUST-01",),
    AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT: ("PKB-ANALYSIS-TRUST-01", "PKB-SEM-COVERAGE-01"),
    AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS: ("PKB-ANALYSIS-TRUST-01", "PKB-SEM-COVERAGE-01"),
}

_TASK_MANDATORY_SKB: Mapping[AnalysisTaskType, Tuple[str, ...]] = {
    AnalysisTaskType.FINDING_ANALYSIS: ("SKB-VULN-TAXONOMY-01", "SKB-PRECOND-EVAL-01"),
    AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS: ("SKB-NET-PORTS-01", "SKB-SURFACE-EXT-01"),
    AnalysisTaskType.EVIDENCE_INTERPRETATION: ("SKB-EVID-HTTP-01", "SKB-EVID-TRUNCATED-01"),
    AnalysisTaskType.VULNERABILITY_PRECONDITIONS: ("SKB-PRECOND-MATRIX-01", "SKB-PRECOND-EVAL-01"),
    AnalysisTaskType.POTENTIAL_IMPACT_ANALYSIS: ("SKB-IMPACT-TAXONOMY-01", "SKB-IMPACT-EVIDENCE-01"),
    AnalysisTaskType.REMEDIATION_GUIDANCE: ("SKB-REMED-CONFIG-01", "SKB-REMED-APP-01"),
    AnalysisTaskType.RISK_AND_PRIORITY_INTERPRETATION: ("SKB-RISK-MODEL-01", "SKB-RISK-LIMITS-01"),
    AnalysisTaskType.CROSS_FINDING_CORRELATION: ("SKB-SURFACE-CONTEXT-01", "SKB-UNCERT-EXPRESS-01"),
    AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT: ("SKB-LIMIT-SCANNER-01", "SKB-LIMIT-COVERAGE-01"),
    AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS: ("SKB-LIMIT-COVERAGE-01", "SKB-UNCERT-EXPRESS-01"),
}

_CWE_TO_SKB_IDS: Mapping[str, Tuple[str, ...]] = {
    "CWE-89": ("SKB-WEB-INJECTION-01", "SKB-REMED-APP-01"),
    "CWE-74": ("SKB-WEB-INJECTION-01", "SKB-REMED-APP-01"),
    "CWE-78": ("SKB-WEB-INJECTION-01", "SKB-REMED-APP-01"),
    "CWE-79": ("SKB-WEB-XSS-SSTI-01", "SKB-HTTP-HEADERS-01", "SKB-REMED-APP-01"),
    "CWE-1336": ("SKB-WEB-XSS-SSTI-01",),
    "CWE-352": ("SKB-WEB-CSRF-SSRF-01",),
    "CWE-918": ("SKB-WEB-CSRF-SSRF-01", "SKB-API-MISCONFIG-01"),
    "CWE-22": ("SKB-WEB-ACCESS-FILE-01",),
    "CWE-98": ("SKB-WEB-ACCESS-FILE-01",),
    "CWE-434": ("SKB-WEB-ACCESS-FILE-01",),
    "CWE-284": ("SKB-WEB-ACCESS-FILE-01", "SKB-IAM-AUTHZ-01"),
    "CWE-285": ("SKB-API-AUTHZ-01", "SKB-IAM-AUTHZ-01"),
    "CWE-639": ("SKB-API-AUTHZ-01", "SKB-IAM-AUTHZ-01"),
    "CWE-915": ("SKB-API-AUTHZ-01",),
    "CWE-287": ("SKB-WEB-AUTH-CRYPTO-01", "SKB-IAM-AUTH-01"),
    "CWE-384": ("SKB-WEB-AUTH-CRYPTO-01", "SKB-IAM-AUTH-01"),
    "CWE-319": ("SKB-WEB-AUTH-CRYPTO-01", "SKB-HTTP-TLS-01"),
    "CWE-327": ("SKB-WEB-AUTH-CRYPTO-01", "SKB-HTTP-TLS-01"),
    "CWE-200": ("SKB-WEB-INFO-COMP-01", "SKB-MISCFG-EXPOSED-01"),
    "CWE-209": ("SKB-WEB-INFO-COMP-01", "SKB-EVID-HTTP-01"),
    "CWE-502": ("SKB-WEB-INFO-COMP-01",),
    "CWE-548": ("SKB-MISCFG-EXPOSED-01",),
}

_VULN_FAMILY_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("sql", ("SKB-WEB-INJECTION-01", "SKB-EVID-HTTP-01")),
    ("xss", ("SKB-WEB-XSS-SSTI-01", "SKB-HTTP-HEADERS-01")),
    ("csrf", ("SKB-WEB-CSRF-SSRF-01",)),
    ("ssrf", ("SKB-WEB-CSRF-SSRF-01", "SKB-API-MISCONFIG-01")),
    ("header", ("SKB-HTTP-HEADERS-01", "SKB-MISCFG-HEADERS-01")),
    ("hsts", ("SKB-HTTP-HEADERS-01", "SKB-HTTP-TLS-01")),
    ("csp", ("SKB-HTTP-HEADERS-01", "SKB-WEB-XSS-SSTI-01")),
    ("cors", ("SKB-MISCFG-HEADERS-01", "SKB-API-MISCONFIG-01")),
    ("tls", ("SKB-HTTP-TLS-01", "SKB-REMED-HTTP-TLS-01")),
    ("ssl", ("SKB-HTTP-TLS-01", "SKB-REMED-HTTP-TLS-01")),
    ("jwt", ("SKB-IAM-AUTH-01", "SKB-API-AUTH-RES-01")),
    ("cookie", ("SKB-HTTP-HEADERS-01", "SKB-WEB-AUTH-CRYPTO-01")),
    ("bola", ("SKB-API-AUTHZ-01", "SKB-IAM-AUTHZ-01")),
    ("swagger", ("SKB-API-AUTHZ-01", "SKB-API-MISCONFIG-01")),
    ("openapi", ("SKB-API-AUTHZ-01", "SKB-API-MISCONFIG-01")),
)


def build_retrieval_query(
    analysis_input: AnalysisInput,
    *,
    task_type: AnalysisTaskType,
    batch_finding_ids: Optional[Sequence[str]] = None,
) -> RetrievalQuery:
    """
    Derives a strictly sanitized structural `RetrievalQuery` from an authorized `AnalysisInput`
    (or batch subset). Never copies real domains, real IPs, raw evidence strings, or secrets.
    """
    if batch_finding_ids is not None:
        fid_set = set(batch_finding_ids)
        findings: Tuple[InternalFindingRecord, ...] = tuple(f for f in analysis_input.findings if f.finding_id in fid_set)
        asset_ids = {f.asset_id for f in findings}
        assets = tuple(a for a in analysis_input.assets if a.asset_id in asset_ids)
        ev_aliases = {ea for f in findings for ea in f.evidence_aliases}
        ev_records = tuple(e for e in analysis_input.evidence_records if e.evidence_alias in ev_aliases)
        eref_aliases = {er for f in findings for er in f.enrichment_ref_aliases}
        enrichments: Tuple[EnrichmentReference, ...] = tuple(
            r for r in analysis_input.enrichment_references if r.enrichment_ref_alias in eref_aliases
        )
    else:
        findings = analysis_input.findings
        assets = analysis_input.assets
        ev_records = analysis_input.evidence_records
        enrichments = analysis_input.enrichment_references

    tools = sorted({t.tool_name.strip().lower() for t in analysis_input.tool_executions} | {f.source_tool.strip().lower() for f in findings})
    finding_cats = sorted({f.finding_category for f in findings})
    asset_types = sorted({a.asset_type for a in assets})
    ev_types = sorted({e.evidence_type for e in ev_records})

    cwes: Set[str] = set()
    cvss_versions: Set[str] = set()
    owasp_editions: Set[str] = set()
    owasp_cats: Set[str] = set()
    has_cve = False
    has_cvss = False
    has_epss = False
    has_kev = False

    for ref in enrichments:
        if ref.cwe_status == EnrichmentVerificationStatus.VERIFIED and ref.cwe_ids:
            for cwe in ref.cwe_ids:
                cwes.add(cwe.upper())
        if ref.cve_status == EnrichmentVerificationStatus.VERIFIED and ref.cve_id:
            has_cve = True
        if ref.cvss_status == EnrichmentVerificationStatus.VERIFIED and ref.cvss_score is not None:
            has_cvss = True
            if ref.cvss_version:
                cvss_versions.add(ref.cvss_version)
        for assess in ref.cvss_assessments:
            if assess.version:
                cvss_versions.add(assess.version)
        if ref.epss_status == EnrichmentVerificationStatus.VERIFIED and ref.epss_score is not None:
            has_epss = True
        if ref.kev_status == EnrichmentVerificationStatus.VERIFIED and ref.is_cisa_kev is not None:
            has_kev = True
        if ref.owasp_status == EnrichmentVerificationStatus.VERIFIED:
            if ref.owasp_2025_categories:
                owasp_editions.add("2025")
                owasp_cats.update(ref.owasp_2025_categories)
            if ref.owasp_2021_categories:
                owasp_editions.add("2021")
                owasp_cats.update(ref.owasp_2021_categories)
            if ref.owasp_api_2023_categories:
                owasp_editions.add("API2023")
                owasp_cats.update(ref.owasp_api_2023_categories)

    # Classify vulnerability family tags strictly via allowlisted structural keywords from normalized finding title/template
    families: Set[str] = set()
    for f in findings:
        sig = f"{f.title_sanitized} {f.template_id or ''}".lower()
        for kw, _ in _VULN_FAMILY_KEYWORDS:
            if kw in sig:
                families.add(kw)

    has_missing_enrichment = any(
        f.finding_category == "vulnerability" and len(f.enrichment_ref_aliases) == 0 for f in findings
    ) or any(
        r.cvss_status in (EnrichmentVerificationStatus.UNAVAILABLE, EnrichmentVerificationStatus.NOT_APPLICABLE)
        for r in enrichments
    )
    has_missing_or_truncated_ev = any(len(f.evidence_aliases) == 0 for f in findings) or any(
        e.excerpt_truncated or not e.sanitized_pseudonymized_excerpt for e in ev_records
    )

    failed_tools = any(
        t.status in ("failed", "timeout", "skipped", "not_run") for t in analysis_input.tool_executions
    )
    incomplete_scan = failed_tools or analysis_input.scan_status.strip().lower() not in (
        "completed",
        "finished",
        "success",
        "done",
    )

    return RetrievalQuery(
        task_type=task_type,
        scan_mode=analysis_input.scan_mode,
        scan_status=analysis_input.scan_status,
        tools_present=tuple(tools),
        finding_categories=tuple(finding_cats),
        vulnerability_families=tuple(sorted(families)),
        verified_cwe_ids=tuple(sorted(cwes)),
        has_verified_cve=has_cve,
        has_verified_cvss=has_cvss,
        cvss_versions_present=tuple(sorted(cvss_versions)),
        owasp_editions_present=tuple(sorted(owasp_editions)),
        owasp_categories_present=tuple(sorted(owasp_cats)),
        has_epss=has_epss,
        has_kev=has_kev,
        evidence_types_present=tuple(ev_types),
        asset_types_present=tuple(asset_types),
        has_open_ports=any(len(a.open_ports) > 0 for a in assets),
        has_technologies=any(len(a.technologies) > 0 for a in assets) or ("technology_detection" in finding_cats),
        has_api_endpoints=any(a.is_api or a.asset_type == "api_endpoint" for a in assets) or ("kiterunner" in tools),
        has_missing_enrichment=has_missing_enrichment,
        has_missing_or_truncated_evidence=has_missing_or_truncated_ev,
        zero_findings=(len(findings) == 0),
        incomplete_or_failed_scan=incomplete_scan,
        waf_present=analysis_input.waf_present,
    )


class RetrievalResult:
    """Immutable container pairing the auditable `RetrievalManifest` with allowlisted `ExternalKnowledgeSnippet`s."""

    def __init__(
        self,
        *,
        manifest: RetrievalManifest,
        external_snippets: Tuple[ExternalKnowledgeSnippet, ...],
        pkb_items: Tuple[ProjectKnowledgeItem, ...],
        skb_items: Tuple[SecurityKnowledgeItem, ...],
    ) -> None:
        self.manifest = manifest
        self.external_snippets = external_snippets
        self.pkb_items = pkb_items
        self.skb_items = skb_items


class DeterministicKnowledgeRetriever:
    """
    Deterministic dual-KB retrieval, governance filtering, and explainable ranking engine.
    ZERO embeddings, ZERO vector search, ZERO LLM calls.
    """

    def __init__(
        self,
        *,
        pkb_registry: ProjectKnowledgeRegistry,
        skb_registry: SecurityKnowledgeRegistry,
        policy_config: Optional[RetrievalPolicyConfig] = None,
    ) -> None:
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._cfg = policy_config if policy_config is not None else RetrievalPolicyConfig()

    def retrieve(
        self,
        query: RetrievalQuery,
        *,
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
    ) -> RetrievalResult:
        """
        Executes deterministic retrieval:
        1. Collect structured candidate IDs with explicit relevance tiers and deterministic scores.
        2. Enforce `KnowledgeUsagePolicy` and external eligibility BEFORE ranking/selection.
        3. Record explicit exclusion reasons, missing mandatory items, and multi-version conflicts.
        4. Fail closed if mandatory knowledge is missing and `fail_on_missing_mandatory=True`.
        """
        active_policy = usage_policy if usage_policy is not None else KnowledgeUsagePolicy.production_default()

        pkb_scores: Dict[str, Tuple[RelevanceTier, int, List[str]]] = {}
        skb_scores: Dict[str, Tuple[RelevanceTier, int, List[str]]] = {}

        def _add_pkb(kid: str, tier: RelevanceTier, score: int, reason: str) -> None:
            if kid not in pkb_scores:
                pkb_scores[kid] = (tier, score, [reason])
            else:
                old_tier, old_score, reasons = pkb_scores[kid]
                best_tier = tier if RELEVANCE_TIER_PRIORITY[tier] < RELEVANCE_TIER_PRIORITY[old_tier] else old_tier
                if reason not in reasons:
                    reasons.append(reason)
                pkb_scores[kid] = (best_tier, min(1000, old_score + score), reasons)

        def _add_skb(kid: str, tier: RelevanceTier, score: int, reason: str) -> None:
            if kid not in skb_scores:
                skb_scores[kid] = (tier, score, [reason])
            else:
                old_tier, old_score, reasons = skb_scores[kid]
                best_tier = tier if RELEVANCE_TIER_PRIORITY[tier] < RELEVANCE_TIER_PRIORITY[old_tier] else old_tier
                if reason not in reasons:
                    reasons.append(reason)
                skb_scores[kid] = (best_tier, min(1000, old_score + score), reasons)

        # --- 1. Mandatory baseline knowledge per task ---
        mandatory_pkb = _TASK_MANDATORY_PKB.get(query.task_type, ("PKB-ANALYSIS-TRUST-01",))
        mandatory_skb = _TASK_MANDATORY_SKB.get(query.task_type, ("SKB-UNCERT-EXPRESS-01",))

        for kid in mandatory_pkb:
            _add_pkb(kid, RelevanceTier.MANDATORY, 300, f"Mandatory PKB guardrail for task={query.task_type.value}")
        for kid in mandatory_skb:
            _add_skb(kid, RelevanceTier.MANDATORY, 300, f"Mandatory SKB guardrail for task={query.task_type.value}")

        # --- 2. Scan mode, tools, enrichment, zero-findings, incomplete-scan PKB rules ---
        if query.scan_mode == "sequential":
            _add_pkb("PKB-SCAN-SEQUENTIAL-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Scan mode is sequential")
        else:
            _add_pkb("PKB-SCAN-INDEPENDENT-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Scan mode is independent")

        for tool in query.tools_present:
            for kid in _TOOL_TO_PKB_IDS.get(tool, ()):
                _add_pkb(kid, RelevanceTier.DIRECTLY_RELEVANT, 140, f"Tool '{tool}' present in scan context")

        if query.has_verified_cve or query.has_verified_cvss or query.has_missing_enrichment:
            _add_pkb("PKB-ENRICH-POLICY-01", RelevanceTier.DIRECTLY_RELEVANT, 130, "Enrichment provenance/boundaries relevant")
            _add_pkb("PKB-ENRICH-CVE-CVSS-01", RelevanceTier.SUPPORTING, 100, "CVE/CVSS enrichment semantics relevant")
            _add_pkb("PKB-SEM-ENRICH-STATUS-01", RelevanceTier.SUPPORTING, 90, "Enrichment verification statuses relevant")
        if query.verified_cwe_ids or query.owasp_categories_present:
            _add_pkb("PKB-ENRICH-CWE-OWASP-01", RelevanceTier.SUPPORTING, 100, "CWE/OWASP enrichment mapping relevant")
        if query.has_epss or query.has_kev:
            _add_pkb("PKB-ENRICH-EPSS-KEV-01", RelevanceTier.SUPPORTING, 100, "EPSS/KEV enrichment semantics relevant")
        if query.zero_findings or query.incomplete_or_failed_scan:
            _add_pkb("PKB-SEM-COVERAGE-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Zero-findings or incomplete scan coverage semantics")
            _add_pkb("PKB-SEM-AVAILABILITY-01", RelevanceTier.SUPPORTING, 90, "Data availability states relevant")
        if query.has_missing_or_truncated_evidence:
            _add_pkb("PKB-EVID-INTERPRETATION-01", RelevanceTier.DIRECTLY_RELEVANT, 130, "Evidence interpretation limits relevant")

        # --- 3. Structured SKB domain rules ---
        for cwe in query.verified_cwe_ids:
            for kid in _CWE_TO_SKB_IDS.get(cwe, ()):
                _add_skb(kid, RelevanceTier.DIRECTLY_RELEVANT, 180, f"Matched verified {cwe}")

        for kw, kids in _VULN_FAMILY_KEYWORDS:
            if kw in query.vulnerability_families:
                for kid in kids:
                    _add_skb(kid, RelevanceTier.DIRECTLY_RELEVANT, 150, f"Matched structural vulnerability family '{kw}'")

        if query.has_open_ports:
            _add_skb("SKB-NET-PORTS-01", RelevanceTier.DIRECTLY_RELEVANT, 160, "Open ports observed on assets")
        if query.has_technologies:
            _add_skb("SKB-EVID-FINGERPRINT-01", RelevanceTier.DIRECTLY_RELEVANT, 160, "Technology detections/fingerprints present")
        if query.has_api_endpoints:
            _add_skb("SKB-API-AUTHZ-01", RelevanceTier.DIRECTLY_RELEVANT, 160, "API endpoints observed")
            _add_skb("SKB-API-MISCONFIG-01", RelevanceTier.SUPPORTING, 100, "API exposure context")
        if "nuclei" in query.tools_present or "wapiti" in query.tools_present:
            _add_skb("SKB-EVID-DAST-01", RelevanceTier.DIRECTLY_RELEVANT, 140, "Template/DAST findings present")
        if query.has_verified_cve:
            _add_skb("SKB-STD-CVE-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Verified CVE references present")
        if query.verified_cwe_ids:
            _add_skb("SKB-STD-CWE-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Verified CWE references present")
        if query.has_verified_cvss or query.has_missing_enrichment:
            _add_skb("SKB-STD-CVSS-01", RelevanceTier.DIRECTLY_RELEVANT, 160, "CVSS presence or absence interpretation required")
            _add_skb("SKB-VULN-RELATIONS-01", RelevanceTier.SUPPORTING, 120, "CWE/CVE/missing-CVSS semantics required")
        if query.has_epss:
            _add_skb("SKB-STD-EPSS-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Verified EPSS references present")
        if query.has_kev:
            _add_skb("SKB-STD-KEV-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Verified CISA KEV references present")
        if query.owasp_categories_present or query.owasp_editions_present:
            _add_skb("SKB-STD-OWASP-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Verified OWASP classifications present")
        if query.has_missing_or_truncated_evidence:
            _add_skb("SKB-EVID-TRUNCATED-01", RelevanceTier.DIRECTLY_RELEVANT, 150, "Missing or truncated evidence present")
            _add_skb("SKB-UNCERT-EXPRESS-01", RelevanceTier.SUPPORTING, 110, "Uncertainty communication required")
        if query.zero_findings or query.incomplete_or_failed_scan:
            _add_skb("SKB-LIMIT-COVERAGE-01", RelevanceTier.DIRECTLY_RELEVANT, 170, "Zero findings or incomplete scan coverage")
            _add_skb("SKB-LIMIT-SCANNER-01", RelevanceTier.SUPPORTING, 120, "Automated black-box scanner blind spots")
        if query.waf_present:
            _add_skb("SKB-UNCERT-FP-FN-01", RelevanceTier.SUPPORTING, 120, "WAF present (false-negative/interference context)")
            _add_skb("SKB-SURFACE-CONTEXT-01", RelevanceTier.OPTIONAL, 80, "CDN/WAF boundary context")
        if "subdomain" in query.asset_types_present:
            _add_skb("SKB-SURFACE-EXT-01", RelevanceTier.DIRECTLY_RELEVANT, 140, "Subdomain external attack surface observed")

        # --- 4. Optional related knowledge expansion (bounded depth) ---
        if self._cfg.include_related_depth > 0:
            base_pkb_ids = sorted(pkb_scores.keys())
            for kid in base_pkb_ids:
                if kid in self._pkb.all_ids(approved_only=False):
                    try:
                        for rel in self._pkb.get_related(kid, max_depth=self._cfg.include_related_depth, require_approved=True):
                            if rel.knowledge_id not in pkb_scores:
                                _add_pkb(rel.knowledge_id, RelevanceTier.OPTIONAL, 40, f"Related to {kid}")
                    except Exception:
                        pass
            base_skb_ids = sorted(skb_scores.keys())
            for kid in base_skb_ids:
                if kid in self._skb.all_ids(include_all_loaded=True):
                    try:
                        for rel in self._skb.get_related(
                            kid,
                            max_depth=self._cfg.include_related_depth,
                            policy=active_policy,
                            allow_untrusted_inspection=False,
                        ):
                            if rel.knowledge_id not in skb_scores:
                                _add_skb(rel.knowledge_id, RelevanceTier.OPTIONAL, 40, f"Related to {kid}")
                    except KnowledgeGovernanceError:
                        pass

        # --- 5. Enforce Governance & External Eligibility BEFORE Ranking ---
        excluded: List[KnowledgeExclusionRecord] = []
        eligible_pkb: List[Tuple[ProjectKnowledgeItem, RelevanceTier, int, Tuple[str, ...]]] = []
        eligible_skb: List[Tuple[SecurityKnowledgeItem, RelevanceTier, int, Tuple[str, ...]]] = []
        missing_mandatory: List[str] = []

        all_candidate_ids = tuple(sorted(set(pkb_scores.keys()) | set(skb_scores.keys())))

        for kid in sorted(pkb_scores.keys()):
            tier, score, reasons = pkb_scores[kid]
            if kid not in self._pkb.all_ids(approved_only=False):
                excluded.append(
                    KnowledgeExclusionRecord(
                        knowledge_id=kid,
                        knowledge_type="project_kb",
                        exclusion_code="PKB_ITEM_NOT_FOUND",
                        reason="Candidate PKB ID does not exist in loaded registry.",
                    )
                )
                if tier == RelevanceTier.MANDATORY:
                    missing_mandatory.append(kid)
                continue
            item = self._pkb.get(kid, require_approved=False)
            if item.review_status != "approved":
                excluded.append(
                    KnowledgeExclusionRecord(
                        knowledge_id=kid,
                        knowledge_type="project_kb",
                        exclusion_code="PKB_NOT_APPROVED",
                        reason=f"PKB item review_status={item.review_status!r} is ineligible.",
                    )
                )
                if tier == RelevanceTier.MANDATORY:
                    missing_mandatory.append(kid)
                continue
            if self._cfg.require_external_eligible_only and (
                item.sensitivity_class != SensitivityClass.PUBLIC_KB or not item.allow_external_use
            ):
                excluded.append(
                    KnowledgeExclusionRecord(
                        knowledge_id=kid,
                        knowledge_type="project_kb",
                        exclusion_code="PKB_INTERNAL_ONLY",
                        reason="PKB item is INTERNAL or allow_external_use=False; excluded from external context.",
                    )
                )
                if tier == RelevanceTier.MANDATORY:
                    missing_mandatory.append(kid)
                continue
            eligible_pkb.append((item, tier, score, tuple(reasons)))

        for kid in sorted(skb_scores.keys()):
            tier, score, reasons = skb_scores[kid]
            if kid not in self._skb.all_ids(include_all_loaded=True):
                excluded.append(
                    KnowledgeExclusionRecord(
                        knowledge_id=kid,
                        knowledge_type="security_kb",
                        exclusion_code="SKB_ITEM_NOT_FOUND",
                        reason="Candidate SKB ID does not exist in loaded registry.",
                    )
                )
                if tier == RelevanceTier.MANDATORY:
                    missing_mandatory.append(kid)
                continue
            item = self._skb.get(kid, allow_untrusted_inspection=True)
            try:
                active_policy.assert_item_allowed(item, for_external_projection=self._cfg.require_external_eligible_only)
            except KnowledgeGovernanceError as exc:
                excluded.append(
                    KnowledgeExclusionRecord(
                        knowledge_id=kid,
                        knowledge_type="security_kb",
                        exclusion_code="SKB_GOVERNANCE_EXCLUDED",
                        reason=str(exc)[:280],
                    )
                )
                if tier == RelevanceTier.MANDATORY:
                    missing_mandatory.append(kid)
                continue
            eligible_skb.append((item, tier, score, tuple(reasons)))

        # --- 6. Deterministic Ranking & Capacity Capping (after eligibility!) ---
        eligible_pkb.sort(key=lambda tup: (RELEVANCE_TIER_PRIORITY[tup[1]], -tup[2], tup[0].knowledge_id))
        eligible_skb.sort(key=lambda tup: (RELEVANCE_TIER_PRIORITY[tup[1]], -tup[2], tup[0].knowledge_id))

        selected_pkb_tuples = eligible_pkb[: self._cfg.max_pkb_items]
        for item, tier, _, _ in eligible_pkb[self._cfg.max_pkb_items :]:
            excluded.append(
                KnowledgeExclusionRecord(
                    knowledge_id=item.knowledge_id,
                    knowledge_type="project_kb",
                    exclusion_code="RETRIEVAL_CAP_EXCEEDED",
                    reason=f"Exceeded max_pkb_items={self._cfg.max_pkb_items} (tier={tier.value}).",
                )
            )

        selected_skb_tuples = eligible_skb[: self._cfg.max_skb_items]
        for item, tier, _, _ in eligible_skb[self._cfg.max_skb_items :]:
            excluded.append(
                KnowledgeExclusionRecord(
                    knowledge_id=item.knowledge_id,
                    knowledge_type="security_kb",
                    exclusion_code="RETRIEVAL_CAP_EXCEEDED",
                    reason=f"Exceeded max_skb_items={self._cfg.max_skb_items} (tier={tier.value}).",
                )
            )

        # --- 7. Detect Multi-Version Standard Conflicts Explicitly ---
        conflicts: List[RetrievalConflictRecord] = []
        if len(query.cvss_versions_present) > 1:
            conflicts.append(
                RetrievalConflictRecord(
                    standard_family="CVSS",
                    conflict_code="CVSS_MULTI_VERSION_COEXISTENCE",
                    project_baseline_version="CVSS v3.1 (operational enrichment baseline)",
                    upstream_or_alternate_version="CVSS v4.0 (upstream standard)",
                    resolution_rule="Preserve exact enrichment cvss_version per reference; never compare or merge v3.1 and v4.0 scores.",
                )
            )
        if len(query.owasp_editions_present) > 1:
            conflicts.append(
                RetrievalConflictRecord(
                    standard_family="OWASP",
                    conflict_code="OWASP_MULTI_EDITION_COEXISTENCE",
                    project_baseline_version=", ".join(query.owasp_editions_present),
                    upstream_or_alternate_version="OWASP Top 10:2025 / API Top 10:2023",
                    resolution_rule="Cite exact OWASP edition label emitted by enrichment; never renumber 2021 codes into 2025 silently.",
                )
            )
        if query.verified_cwe_ids:
            conflicts.append(
                RetrievalConflictRecord(
                    standard_family="CWE",
                    conflict_code="CWE_BASELINE_VS_UPSTREAM_NOTE",
                    project_baseline_version="MITRE CWE v4.21 (YemScan Enrichment Engine)",
                    upstream_or_alternate_version="MITRE CWE v5.0 (Oct 28, 2026)",
                    resolution_rule="Retain CWE v4.21 enrichment identifiers verbatim without altering enrichment outputs.",
                )
            )

        # --- 8. Build Selection Records & Allowlisted External Snippets ---
        selection_records: List[KnowledgeSelectionRecord] = []
        snippets: List[ExternalKnowledgeSnippet] = []
        selected_pkb_items: List[ProjectKnowledgeItem] = []
        selected_skb_items: List[SecurityKnowledgeItem] = []

        for item, tier, score, reasons in selected_pkb_tuples:
            selected_pkb_items.append(item)
            selection_records.append(
                KnowledgeSelectionRecord(
                    knowledge_id=item.knowledge_id,
                    knowledge_type="project_kb",
                    domain=item.domain.value,
                    relevance_tier=tier,
                    deterministic_retrieval_score=score,
                    selection_reasons=reasons,
                    matched_applicability=item.applicability,
                    review_status=item.review_status,
                    integrity_hash=item.integrity_hash,
                )
            )
            if self._cfg.require_external_eligible_only:
                snippets.append(item.to_external_knowledge_snippet())

        for item, tier, score, reasons in selected_skb_tuples:
            selected_skb_items.append(item)
            selection_records.append(
                KnowledgeSelectionRecord(
                    knowledge_id=item.knowledge_id,
                    knowledge_type="security_kb",
                    domain=item.domain.value,
                    relevance_tier=tier,
                    deterministic_retrieval_score=score,
                    selection_reasons=reasons,
                    matched_applicability=item.applicability,
                    review_status=item.review_status,
                    governance_state=item.governance_state,
                    human_signoff_status=item.human_signoff_status,
                    integrity_hash=item.integrity_hash,
                )
            )
            if self._cfg.require_external_eligible_only:
                snippets.append(item.to_external_knowledge_snippet(policy=active_policy))

        excluded.sort(key=lambda e: (e.knowledge_id, e.exclusion_code))
        missing_sorted = tuple(sorted(set(missing_mandatory)))
        limitations: List[str] = []
        if missing_sorted:
            limitations.append(
                f"Mandatory knowledge unavailable under usage_mode={active_policy.mode!r}: {', '.join(missing_sorted)}."
            )
        if active_policy.mode == "isolated_dev_test":
            limitations.append(
                "Knowledge retrieved under isolated_dev_test policy; NOT approved for production external analysis."
            )

        retrieval_fp = sha256_canonical(
            {
                "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
                "task_type": query.task_type.value,
                "usage_mode": active_policy.mode,
                "pkb_version": self._pkb.kb_version,
                "skb_version": self._skb.kb_version,
                "retrieval_policy_version": self._cfg.retrieval_policy_version,
                "pkb_bundle_fingerprint": self._pkb.manifest.bundle_fingerprint,
                "skb_bundle_fingerprint": self._skb.bundle_fingerprint,
                "selected": [
                    (r.knowledge_id, r.relevance_tier.value, r.deterministic_retrieval_score, r.integrity_hash)
                    for r in selection_records
                ],
                "missing_mandatory": list(missing_sorted),
            }
        )

        manifest = RetrievalManifest(
            task_type=query.task_type,
            usage_mode=active_policy.mode,
            pkb_version=self._pkb.kb_version,
            skb_version=self._skb.kb_version,
            retrieval_policy_version=self._cfg.retrieval_policy_version,
            pkb_bundle_fingerprint=self._pkb.manifest.bundle_fingerprint,
            skb_bundle_fingerprint=self._skb.bundle_fingerprint,
            candidate_ids=all_candidate_ids,
            selected_items=tuple(selection_records),
            excluded_items=tuple(excluded),
            missing_mandatory_knowledge_ids=missing_sorted,
            conflicts=tuple(conflicts),
            limitations=tuple(limitations),
            retrieval_fingerprint=retrieval_fp,
        )

        if missing_sorted and self._cfg.fail_on_missing_mandatory:
            raise RetrievalError(
                f"Fail-closed: mandatory knowledge unavailable under mode={active_policy.mode!r} "
                f"({len(missing_sorted)} missing: {', '.join(missing_sorted)}).",
                reason_codes=("MISSING_MANDATORY_KNOWLEDGE",),
            )

        return RetrievalResult(
            manifest=manifest,
            external_snippets=tuple(snippets),
            pkb_items=tuple(selected_pkb_items),
            skb_items=tuple(selected_skb_items),
        )
