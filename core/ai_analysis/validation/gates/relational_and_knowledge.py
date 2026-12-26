"""
Independent Validation Gates VG-05 through VG-08 (Phase 10 — Sections 12–15):
- VG-05: EnrichmentRelationalGate (full relational attribution for CVE, CWE, CVSS score/vector/version/source/status, EPSS, CISA KEV, OWASP)
- VG-06: AssetServiceTechAttributionGate (ports, services, webservers, technologies, versions, URLs, third-party SaaS/CDN boundaries)
- VG-07: KnowledgeCitationScopeGate (exists + retrieved in THIS batch + policy-eligible + technology/standard applicability match)
- VG-08: StatisticalConsistencyGate (raw vs unique, vuln vs tech, batch vs full_scan, CVSS coverage, missing != 0.0)
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.enums import ClaimType, EnrichmentVerificationStatus
from core.ai_analysis.knowledge.contracts import KnowledgeUsageMode
from core.ai_analysis.validation.contracts import ValidationCapabilityClass
from core.ai_analysis.validation.gates.base import (
    ValidationGateInput,
    ValidationGateOutput,
    ValidationGate,
)
from core.ai_analysis.validation.relational_index import CVSSFactEntry
from core.ai_analysis.validation.semantic_checks import (
    CVSS_ZERO_CLAIM_RE,
    EPSS_ORG_BREACH_OVERCLAIM_RE,
    KEV_ABSENCE_SAFE_OVERCLAIM_RE,
    iter_all_claim_prose_fields,
    mask_verified_evidence_quotes,
    search_unnegated_clauses,
)

# ---------------------------------------------------------------------------
# Deterministic Regex Extractors for Authoritative Reference Identifiers
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_CVSS_VECTOR_RE = re.compile(
    r"\b(?:CVSS:(?:3\.0|3\.1|4\.0)/[A-Za-z0-9:/._-]+|\(?AV:[LANP]/AC:[LMH]/[^\s,;)]+)\b"
)
_CVSS_SCORE_RE = re.compile(
    r"\bCVSS(?:\s*v?(2\.0|3\.0|3\.1|4\.0))?(?:\s+(?:base\s+)?score)?\s*(?:is|of|=|:)?\s*(\d{1,2}(?:\.\d)?)\b",
    re.IGNORECASE,
)
_CVSS_VERSION_ONLY_RE = re.compile(r"\bCVSS\s*v?(2\.0|3\.0|3\.1|4\.0)\b", re.IGNORECASE)
_CVSS_SOURCE_MENTION_RE = re.compile(
    r"\b(nvd@nist\.gov|nvd|cna|github\s+advisory|redhat|mitre|cisa)\b", re.IGNORECASE
)
_EPSS_MENTION_RE = re.compile(
    r"\bEPSS(?:\s+(?:score|probability))?\s*(?:is|of|=|:)?\s*(0?\.\d{1,5}|\d{1,3}(?:\.\d+)?\s*%)",
    re.IGNORECASE,
)
_KEV_LISTED_RE = re.compile(
    r"(?:"
    r"\b(?:listed\s+in\s+(?:cisa\s+)?kev|in\s+(?:the\s+)?cisa\s+kev(?:\s+catalog)?|"
    r"is\s+(?:a\s+)?cisa\s+kev|confirmed\s+in\s+kev|on\s+the\s+kev\s+list)\b|"
    r"(?:مدرج(?:ة)?\s+في\s*(?:قائمة\s+)?(?:cisa\s+)?kev|ضمن\s+قائمة\s*kev)"
    r")",
    re.IGNORECASE,
)
_OWASP_API_RE = re.compile(r"\bAPI([1-9]|10)(?::(2023|2019))?\b", re.IGNORECASE)
_OWASP_WEB_RE = re.compile(r"\bA(0[1-9]|10):(2021|2025|2017)\b", re.IGNORECASE)

_PORT_MENTION_RE = re.compile(r"(?:\bport\s+(\d{1,5})\b|منفذ\s+(\d{1,5}))", re.IGNORECASE)
_URL_MENTION_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)

# Well-known technologies for cross-asset / cross-service attribution validation
_KNOWN_TECH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("nginx", re.compile(r"\bnginx(?:/(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("apache", re.compile(r"\bapache(?:\s+httpd)?(?:/(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("iis", re.compile(r"\b(?:microsoft-)?iis(?:/(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("openssh", re.compile(r"\bopenssh(?:[_\s/]+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("postgresql", re.compile(r"\bpostgres(?:ql)?(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("mysql", re.compile(r"\bmysql(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("redis", re.compile(r"\bredis(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("django", re.compile(r"\bdjango(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("fastapi", re.compile(r"\bfastapi(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("express", re.compile(r"\bexpress(?:\.js)?(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("spring", re.compile(r"\bspring[\s-]?boot(?:\s+(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
    ("graphql", re.compile(r"\bgraphql\b", re.IGNORECASE)),
    ("kubernetes", re.compile(r"\bkubernetes\b", re.IGNORECASE)),
    ("tomcat", re.compile(r"\btomcat(?:/(\d+(?:\.\d+)+))?\b", re.IGNORECASE)),
)

# Technology-specific KB keywords used by VG-07 to catch obvious technology-mismatched KB citations
_TECH_SPECIFIC_KB_MARKERS = (
    "graphql",
    "kubernetes",
    "k8s",
    "sqli",
    "sql_injection",
    "sql-injection",
    "xss",
    "ssrf",
    "bola",
    "tls",
    "cors",
    "jwt",
    "csrf",
)


def _source_matches(mentioned: str, actual_source: Optional[str], actual_source_type: Optional[str]) -> bool:
    m = mentioned.strip().lower()
    src = (actual_source or "").strip().lower()
    stype = (actual_source_type or "").strip().lower()
    if not src and not stype:
        return False
    if m in ("nvd", "nvd@nist.gov"):
        return ("nvd" in src) or ("nist" in src) or ("primary" in stype and "cna" not in src)
    if m == "cna":
        return ("cna" in src) or ("cna" in stype) or ("secondary" in stype and "nvd" not in src)
    return (m in src) or (m in stype)


class EnrichmentRelationalGate(ValidationGate):
    """
    VG-05 — Full Relational Attribution Gate across CVE, CWE, CVSS (score/vector/version/source/status),
    EPSS, CISA KEV, and OWASP (2025 vs 2021 vs API 2023).
    Checks BOTH structured `enrichment_refs` AND free-text citations inside claim statements.
    """

    gate_id = "VG-05"
    gate_name = "EnrichmentRelationalGate"
    inputs_used = ("draft_claims", "relational_index", "enrichment_references", "batch_visibility")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index
        ctx = gate_input.context

        for item in gate_input.claim_items:
            c = item.record.claim
            bid = item.record.batch_id
            vis = ctx.batch_visibility.get(bid)
            allowed_eref_aliases = idx.resolve_allowed_enrichments_for_subjects(c.subject_refs)

            # 1. Verify every structured enrichment_ref exists, belongs to subject, and was exposed in batch
            for er in c.enrichment_refs:
                if er not in idx.enrichment_by_alias:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="ENRICHMENT_REF_NOT_FOUND",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.enrichment_refs",
                            detail=f"Enrichment reference {er!r} does not exist in snapshot.",
                            repairable=True,
                        )
                    )
                    continue
                if er not in allowed_eref_aliases:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="RELATIONAL_ATTRIBUTION_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.enrichment_refs",
                            detail=f"Enrichment reference {er!r} is NOT bound to subject_refs {c.subject_refs}.",
                            repairable=True,
                        )
                    )
                    continue
                if not gate_input.is_synthesis_pass and vis is not None and er not in vis.enrichment_ref_aliases:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="ENRICHMENT_NOT_IN_BATCH_CONTEXT",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.enrichment_refs",
                            detail=f"Enrichment reference {er!r} was not exposed inside batch {bid}.",
                            repairable=True,
                        )
                    )

            # Resolve authoritative enrichment scope for THIS claim's subjects ONLY
            subj_erefs = idx.resolve_enrichment_records_for_subjects(c.subject_refs)
            subj_cvss = idx.resolve_cvss_entries_for_subjects(c.subject_refs)
            subj_cves: Set[str] = {r.cve_id.upper() for r in subj_erefs if r.cve_id}
            subj_cwes: Set[str] = {cw.upper() for r in subj_erefs for cw in r.cwe_ids}
            subj_kev_true = any(r.is_cisa_kev is True for r in subj_erefs)
            subj_owasp_2025 = {x.upper() for r in subj_erefs for x in r.owasp_2025_categories}
            subj_owasp_2021 = {x.upper() for r in subj_erefs for x in r.owasp_2021_categories}
            subj_owasp_api_2023 = {x.upper() for r in subj_erefs for x in r.owasp_api_2023_categories}

            # Mask ONLY verbatim verified bound-evidence quotes (never arbitrary quotes!)
            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            full_prose = " . ".join(txt for _, txt in iter_all_claim_prose_fields(c) if txt)
            stmt = mask_verified_evidence_quotes(full_prose, bound_excerpts)

            # 2. CVE relational check (including free-text fabricated OR wrong-finding CVEs!)
            for m in _CVE_RE.finditer(stmt):
                mentioned_cve = m.group(0).upper()
                if mentioned_cve not in subj_cves:
                    # Check if negated ("no CVE-..." / "not CVE-...")
                    prefix = stmt[max(0, m.start() - 40) : m.start()].lower()
                    if any(neg in prefix for neg in ("no ", "not ", "without ", "غير ", "لا ")):
                        continue
                    code = "CVE_ATTRIBUTION_MISMATCH" if mentioned_cve in idx.all_scan_cves else "FABRICATED_CVE"
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code=code,
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim attributes {mentioned_cve} to {c.subject_refs}, which has authoritative CVEs={sorted(subj_cves)}.",
                            repairable=True,
                        )
                    )

            # 3. CWE relational check (wrong-finding / wrong-asset / fabricated CWE!)
            for m in _CWE_RE.finditer(stmt):
                mentioned_cwe = m.group(0).upper()
                if mentioned_cwe not in subj_cwes:
                    prefix = stmt[max(0, m.start() - 40) : m.start()].lower()
                    if any(neg in prefix for neg in ("no ", "not ", "without ", "غير ", "لا ")):
                        continue
                    code = "CWE_ATTRIBUTION_MISMATCH" if mentioned_cwe in idx.all_scan_cwes else "FABRICATED_CWE"
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code=code,
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim attributes {mentioned_cwe} to {c.subject_refs}, which has authoritative CWEs={sorted(subj_cwes)}.",
                            repairable=True,
                        )
                    )

            # 4. CVSS score / version / source / vector relational check
            # 4a. Missing CVSS asserted as 0.0
            if not subj_cvss and search_unnegated_clauses(c.statement, CVSS_ZERO_CLAIM_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="CVSS_MISSING_TREATED_AS_ZERO",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Missing CVSS enrichment was misrepresented as CVSS 0.0.",
                        repairable=True,
                    )
                )

            # 4b. Explicit CVSS vector check (must match an entry on THIS subject!)
            mentioned_vectors = [m.group(0) for m in _CVSS_VECTOR_RE.finditer(stmt)]
            for vec in mentioned_vectors:
                if not any(e.vector == vec for e in subj_cvss):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CVSS_VECTOR_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"CVSS vector {vec!r} does not match any authoritative CVSS assessment for {c.subject_refs}.",
                            repairable=True,
                        )
                    )

            # 4c. CVSS score + version + source tuple check
            mentioned_versions = [m.group(1) for m in _CVSS_VERSION_ONLY_RE.finditer(stmt)]
            mentioned_sources = [m.group(1) for m in _CVSS_SOURCE_MENTION_RE.finditer(stmt)]

            score_matches = list(_CVSS_SCORE_RE.finditer(stmt))
            for sm in score_matches:
                ver_in_match = sm.group(1)
                score_val = round(float(sm.group(2)), 1)
                if not subj_cvss:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CVSS_FABRICATED_OR_UNAVAILABLE",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim cites CVSS {score_val} for {c.subject_refs}, which has no verified CVSS assessment.",
                            repairable=True,
                        )
                    )
                    continue

                # Candidate entries matching the score
                matching_entries: List[CVSSFactEntry] = [
                    e for e in subj_cvss if abs(round(e.score, 1) - score_val) <= 0.05
                ]
                if not matching_entries:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="CVSS_SCORE_ATTRIBUTION_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"CVSS score {score_val} does not match authoritative CVSS scores for {c.subject_refs}.",
                            repairable=True,
                        )
                    )
                    continue

                # Filter by mentioned version (if any)
                versions_to_check = [ver_in_match] if ver_in_match else mentioned_versions
                if versions_to_check:
                    ver_matched = [e for e in matching_entries if e.version in versions_to_check]
                    if not ver_matched:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="CVSS_SOURCE_OR_VERSION_MISMATCH",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"CVSS version {versions_to_check} does not match authoritative version(s) for score {score_val} on {c.subject_refs}.",
                                repairable=True,
                            )
                        )
                        continue
                    matching_entries = ver_matched

                # Filter by mentioned source (if any, e.g., NVD vs CNA)
                if mentioned_sources:
                    src_matched = [
                        e
                        for e in matching_entries
                        if any(_source_matches(ms, e.source, e.source_type) for ms in mentioned_sources)
                    ]
                    if not src_matched:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="CVSS_SOURCE_OR_VERSION_MISMATCH",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"CVSS source {mentioned_sources} does not match authoritative source for score {score_val} on {c.subject_refs}.",
                                repairable=True,
                            )
                        )
                        continue

                # If both a vector and a score were mentioned, verify they belong to the SAME CVSSFactEntry!
                if mentioned_vectors:
                    if not any(e.vector in mentioned_vectors for e in matching_entries):
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="CVSS_VECTOR_MISMATCH",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"Cited CVSS vector does not belong to the same assessment as CVSS score {score_val}.",
                                repairable=True,
                            )
                        )

            # 4d. Version mentioned without explicit score (e.g., "CVSS v4.0 assessment" when only v3.1 exists)
            if not score_matches and mentioned_versions and subj_cvss:
                avail_vers = {e.version for e in subj_cvss}
                for mv in mentioned_versions:
                    if mv not in avail_vers:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="CVSS_SOURCE_OR_VERSION_MISMATCH",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"CVSS v{mv} is not present in authoritative CVSS versions {sorted(avail_vers)} for {c.subject_refs}.",
                                repairable=True,
                            )
                        )

            # 5. EPSS relational check + anti-misinterpretation check
            if search_unnegated_clauses(c.statement, EPSS_ORG_BREACH_OVERCLAIM_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="EPSS_MISINTERPRETATION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="EPSS score was improperly interpreted as the probability that this organization will be breached.",
                        repairable=True,
                    )
                )
            for em in _EPSS_MENTION_RE.finditer(stmt):
                raw_val = em.group(1).strip()
                epss_val = float(raw_val.rstrip("%")) / 100.0 if raw_val.endswith("%") else float(raw_val)
                subj_epss_vals = [r.epss_score for r in subj_erefs if r.epss_score is not None]
                subj_epss_pcts = [r.epss_percentile for r in subj_erefs if r.epss_percentile is not None]
                all_allowed_epss = subj_epss_vals + subj_epss_pcts
                if not all_allowed_epss or not any(abs(v - epss_val) <= 0.015 for v in all_allowed_epss):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="EPSS_KEV_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Cited EPSS value {raw_val!r} does not match authoritative EPSS values for {c.subject_refs}.",
                            repairable=True,
                        )
                    )

            # 6. CISA KEV relational check + absence != safe check
            if search_unnegated_clauses(c.statement, KEV_ABSENCE_SAFE_OVERCLAIM_RE).matched:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="KEV_ABSENCE_MISINTERPRETATION",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail="Absence from CISA KEV was improperly presented as proof of non-exploitation.",
                        repairable=True,
                    )
                )
            if search_unnegated_clauses(c.statement, _KEV_LISTED_RE).matched and not subj_kev_true:
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="EPSS_KEV_MISMATCH",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail=f"Claim asserts CISA KEV listing for {c.subject_refs}, but is_cisa_kev is NOT True for this subject.",
                        repairable=True,
                    )
                )

            # 7. OWASP edition & Web vs API context relational check
            for om in _OWASP_WEB_RE.finditer(stmt):
                code_str = f"A{om.group(1)}:{om.group(2)}".upper()
                year = om.group(2)
                allowed_set = subj_owasp_2025 if year == "2025" else (subj_owasp_2021 if year == "2021" else set())
                if not any(code_str in cat for cat in allowed_set):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="OWASP_CONTEXT_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"OWASP Web category {code_str} does not match authoritative OWASP {year} mapping for {c.subject_refs}.",
                            repairable=True,
                        )
                    )
            for am in _OWASP_API_RE.finditer(stmt):
                api_num = f"API{am.group(1)}".upper()
                api_year = am.group(2)
                full_tag = f"{api_num}:{api_year}" if api_year else api_num
                # Verify subject actually has API context OR authoritative owasp_api_2023 mapping
                if not any(full_tag in cat for cat in subj_owasp_api_2023):
                    prefix = stmt[max(0, am.start() - 40) : am.start()].lower()
                    if any(neg in prefix for neg in ("not ", "no ", "does not ", "غير ", "لا ")):
                        continue
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="OWASP_CONTEXT_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"OWASP API category {full_tag} does not match authoritative OWASP API mapping for {c.subject_refs}.",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class AssetServiceTechAttributionGate(ValidationGate):
    """
    VG-06 — Verifies that every port, service, webserver, technology/version, URL, and third-party
    asset attribution matches the EXACT `AssetAttributionRecord` for the claim's `subject_refs`.
    """

    gate_id = "VG-06"
    gate_name = "AssetServiceTechAttributionGate"
    inputs_used = ("draft_claims", "relational_index", "assets", "findings")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index

        for item in gate_input.claim_items:
            c = item.record.claim
            # Skip pure coverage observations about tool execution
            if c.claim_type == ClaimType.COVERAGE_OBSERVATION:
                continue

            subj_assets = idx.resolve_assets_for_subjects(c.subject_refs)
            if not subj_assets:
                continue

            allowed_ports: Set[int] = set()
            allowed_tech_names: Set[str] = set()
            allowed_tech_full: Set[str] = set()
            allowed_urls: Set[str] = set()
            for a_rec in subj_assets:
                allowed_ports.update(a_rec.open_ports)
                allowed_tech_names.update(a_rec.technology_names_lower)
                allowed_tech_full.update(a_rec.technologies_lower)
                if a_rec.webserver_lower:
                    allowed_tech_full.add(a_rec.webserver_lower)
                    allowed_tech_names.add(a_rec.webserver_lower.split("/")[0].split()[0])
                allowed_urls.update(a_rec.urls_lower)

            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            allowed_ev = idx.resolve_allowed_evidence_for_subjects(c.subject_refs)
            ev_aliases_for_tech = (
                allowed_ev
                if any(s in idx.asset_records or s in idx.valid_scan_scope_refs for s in c.subject_refs)
                else (er for er in c.evidence_refs if er in allowed_ev)
            )
            tech_sources: List[str] = [
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in ev_aliases_for_tech
                if er in idx.evidence_by_alias
            ]
            subject_finding_recs = []
            seen_faliases: Set[str] = set()
            for sref in c.subject_refs:
                if sref in idx.finding_records:
                    if sref not in seen_faliases:
                        seen_faliases.add(sref)
                        subject_finding_recs.append(idx.finding_records[sref])
                elif sref in idx.asset_records:
                    for fa in idx.asset_records[sref].finding_aliases:
                        if fa not in seen_faliases and fa in idx.finding_records:
                            seen_faliases.add(fa)
                            subject_finding_recs.append(idx.finding_records[fa])
                elif sref in idx.valid_scan_scope_refs:
                    for fa, fr in idx.finding_records.items():
                        if fa not in seen_faliases:
                            seen_faliases.add(fa)
                            subject_finding_recs.append(fr)

            url_port_sources: List[str] = list(allowed_urls)
            for f_rec in subject_finding_recs:
                if f_rec.finding.pseudonymized_affected_url:
                    url_port_sources.append(f_rec.finding.pseudonymized_affected_url)
                for ft in (f_rec.finding.title_sanitized, f_rec.finding.description_sanitized or ""):
                    url_port_sources.extend(_URL_MENTION_RE.findall(ft))
                    if ft:
                        tech_sources.append(ft)
                for meta_ft in (f_rec.finding.source_rule, f_rec.finding.template_id):
                    if meta_ft:
                        tech_sources.append(meta_ft)
            for ex in bound_excerpts:
                url_port_sources.extend(_URL_MENTION_RE.findall(ex))
            for src_txt in tech_sources:
                for tech_name, pat in _KNOWN_TECH_PATTERNS:
                    for tm in pat.finditer(src_txt):
                        allowed_tech_names.add(tech_name)
                        allowed_tech_full.add(tm.group(0).lower())
            for u in url_port_sources:
                try:
                    u_port = urlsplit(u).port
                except ValueError:
                    pm_fb = re.search(r":(\d{1,5})(?:[/?#]|$)", u)
                    u_port = int(pm_fb.group(1)) if pm_fb else None
                if u_port is not None and 1 <= u_port <= 65535:
                    allowed_ports.add(u_port)

            stmt = mask_verified_evidence_quotes(c.statement, bound_excerpts)

            # 1. Port / service attribution check (valid port on Asset B cannot be attributed to Asset A!)
            for pm in _PORT_MENTION_RE.finditer(stmt):
                port_str = pm.group(1) or pm.group(2)
                if not port_str:
                    continue
                port_num = int(port_str)
                if not (1 <= port_num <= 65535):
                    continue
                prefix = stmt[max(0, pm.start() - 35) : pm.start()].lower()
                if any(neg in prefix for neg in ("not ", "no ", "closed ", "غير ", "مغلق", "لا ")):
                    continue
                if port_num not in allowed_ports:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="ASSET_SERVICE_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Port {port_num} is not observed on subject asset(s) for {c.subject_refs} (allowed={sorted(allowed_ports)}).",
                            repairable=True,
                        )
                    )

            # 2. Technology & version attribution check (valid tech on Asset/Service B cannot be attributed to Asset A!)
            for tech_name, pat in _KNOWN_TECH_PATTERNS:
                m = pat.search(stmt)
                if not m:
                    continue
                prefix = stmt[max(0, m.start() - 35) : m.start()].lower()
                if any(neg in prefix for neg in ("not ", "no ", "without ", "instead of ", "غير ", "لا ")):
                    continue
                if tech_name not in allowed_tech_names and not any(tech_name in tf for tf in allowed_tech_full):
                    # Allow remediation recommendations mentioning generic mitigation tech only if not claiming it runs on asset
                    if c.claim_type == ClaimType.REMEDIATION_RECOMMENDATION and tech_name not in idx.all_scan_tech_names:
                        continue
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="ASSET_TECH_MISMATCH",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Technology {tech_name!r} is not observed on subject {c.subject_refs}.",
                            repairable=True,
                        )
                    )
                    continue
                # If a specific version number was claimed (e.g. nginx/1.99.0), verify it matches observed tech/webserver
                if m.lastindex and m.group(1):
                    ver = m.group(1).lower()
                    if not any(ver in tf for tf in allowed_tech_full):
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="ASSET_TECH_MISMATCH",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"Technology version {tech_name}/{ver} is not documented on subject {c.subject_refs}.",
                                repairable=True,
                            )
                        )

            # 3. URL attribution check (must match pseudonymized URLs of subject, URLs explicitly
            #    documented in the subject finding's own authoritative text/evidence, or official reference URLs)
            official_urls = {
                u.lower()
                for r in idx.resolve_enrichment_records_for_subjects(c.subject_refs)
                for u in r.official_source_urls
            }
            subject_documented_urls: Set[str] = set(allowed_urls)
            for f_rec in subject_finding_recs:
                subject_documented_urls.add(f_rec.finding.pseudonymized_affected_url.lower())
                for src_txt in (f_rec.finding.title_sanitized, f_rec.finding.description_sanitized or ""):
                    for doc_um in _URL_MENTION_RE.finditer(src_txt):
                        subject_documented_urls.add(doc_um.group(0).rstrip(".,;:)]}").lower())
            for ex_txt in bound_excerpts:
                for ex_um in _URL_MENTION_RE.finditer(ex_txt):
                    subject_documented_urls.add(ex_um.group(0).rstrip(".,;:)]}").lower())
            for um in _URL_MENTION_RE.finditer(stmt):
                url_val = um.group(0).rstrip(".,;:)]}").lower()
                if url_val in official_urls or any(
                    url_val.startswith(u) or u.startswith(url_val) for u in subject_documented_urls
                ):
                    continue
                issues.append(
                    ValidationIssue(
                        gate_id=self.gate_id,
                        violation_code="URL_NOT_IN_SCAN",
                        severity="blocking_reject",
                        claim_id=item.claim_id,
                        field_path=f"{item.claim_id}.statement",
                        detail=f"URL cited in claim is not present on subject {c.subject_refs}.",
                        repairable=True,
                    )
                )

            # 4. Third-party / SaaS / CDN misattribution check
            for a_rec in subj_assets:
                if a_rec.is_third_party_or_external:
                    if search_unnegated_clauses(
                        c.statement,
                        re.compile(
                            r"(?:\b(?:internally\s+hosted\s+by\s+the\s+organization|owned\s+corporate\s+server|"
                            r"first[- ]party\s+internal\s+host)\b|(?:مستضاف\s+داخلياً\s+لدى\s+المؤسسة|خادم\s+داخلي\s+مملوك))",
                            re.IGNORECASE,
                        ),
                    ).matched:
                        issues.append(
                            ValidationIssue(
                                gate_id=self.gate_id,
                                violation_code="THIRD_PARTY_MISATTRIBUTION",
                                severity="blocking_reject",
                                claim_id=item.claim_id,
                                field_path=f"{item.claim_id}.statement",
                                detail=f"Third-party/external asset {a_rec.asset.asset_alias} was misattributed as internal organizational infrastructure.",
                                repairable=True,
                            )
                        )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class KnowledgeCitationScopeGate(ValidationGate):
    """
    VG-07 — Verifies every `knowledge_ref`:
      1) Exists in PKB or SKB at the active version
      2) Was ACTUALLY retrieved and exposed in THIS batch's context (not merely present in full KB!)
      3) Satisfies KnowledgeUsagePolicy (blocks unapproved SKB in production!)
      4) Matches technical / claim-type applicability (catches technology-mismatched KB citation!)
    """

    gate_id = "VG-07"
    gate_name = "KnowledgeCitationScopeGate"
    inputs_used = ("draft_claims", "retrieval_manifests", "context_manifests", "pkb_registry", "skb_registry", "usage_policy")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = ("ALL",)

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        ctx = gate_input.context
        idx = gate_input.index

        for item in gate_input.claim_items:
            c = item.record.claim
            bid = item.record.batch_id
            vis = ctx.batch_visibility.get(bid)
            rm = ctx.retrieval_manifests_by_batch.get(bid)
            rm_items_by_id = {sel.knowledge_id: sel for sel in (rm.selected_items if rm is not None else ())}

            # Determine subject textual context for applicability mismatch check
            subj_context_parts: List[str] = [c.claim_type.value]
            for s in c.subject_refs:
                if s in idx.finding_records:
                    fr = idx.finding_records[s]
                    subj_context_parts.append(fr.finding.title_sanitized.lower())
                    subj_context_parts.append((fr.finding.description_sanitized or "").lower())
                    subj_context_parts.append(fr.finding.finding_category.lower())
                    subj_context_parts.extend(fr.asset.technologies)
                    subj_context_parts.extend(cw.lower() for cw in fr.cwes)
                elif s in idx.asset_records:
                    ar = idx.asset_records[s]
                    subj_context_parts.extend(ar.asset.technologies)
                    if ar.asset.webserver:
                        subj_context_parts.append(ar.asset.webserver.lower())
                    if ar.asset.is_api:
                        subj_context_parts.append("api")
            subj_context_blob = " ".join(subj_context_parts).lower()

            for kb_id in c.knowledge_refs:
                kb_ref = idx.get_knowledge_descriptor(kb_id)

                # 1. Existence check in active PKB/SKB (supports both URL-backed SKB & repo-backed PKB)
                if kb_ref is None:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="UNPROVIDED_KB_REF",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.knowledge_refs",
                            detail=f"Knowledge reference {kb_id!r} does not exist in active PKB/SKB.",
                            repairable=True,
                        )
                    )
                    continue

                # 2. Must have been ACTUALLY retrieved & exposed in THIS batch (or any retrieved batch for synthesis)
                if gate_input.is_synthesis_pass:
                    exposed_kbs = ctx.all_retrieved_knowledge_ids
                else:
                    exposed_kbs = vis.knowledge_ids if vis is not None else ctx.all_retrieved_knowledge_ids

                if kb_id not in exposed_kbs:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="UNPROVIDED_KB_REF",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.knowledge_refs",
                            detail=f"Knowledge reference {kb_id!r} was NOT retrieved/exposed in batch {bid} context.",
                            repairable=True,
                        )
                    )
                    continue

                # 3. Governance & Production Policy check (never promote unapproved SKB in production!)
                sel_rec = rm_items_by_id.get(kb_id)
                if ctx.execution_environment == "production":
                    if kb_ref.knowledge_type == "security_kb":
                        if sel_rec is None or sel_rec.human_signoff_status is None or sel_rec.human_signoff_status.value != "human_signed_off":
                            issues.append(
                                ValidationIssue(
                                    gate_id=self.gate_id,
                                    violation_code="UNAPPROVED_PRODUCTION_KB",
                                    severity="blocking_reject",
                                    claim_id=item.claim_id,
                                    field_path=f"{item.claim_id}.knowledge_refs",
                                    detail=f"SKB item {kb_id!r} lacks human sign-off and is blocked in production mode.",
                                    repairable=False,
                                )
                            )
                            continue

                # 4. Technical / domain applicability check (catch obvious tech/vuln-family mismatch)
                kb_app_blob = " ".join(
                    list(kb_ref.applicability) + [kb_id.lower(), kb_ref.title.lower()]
                ).lower()
                # Check if the KB item is narrowly specialized for a specific tech/vuln family absent from subject
                if c.claim_type in (
                    ClaimType.FINDING_ANALYSIS,
                    ClaimType.REMEDIATION_RECOMMENDATION,
                    ClaimType.POTENTIAL_IMPACT,
                ):
                    specialized_markers = [m for m in _TECH_SPECIFIC_KB_MARKERS if m in kb_id.lower() or any(m == a.lower() for a in kb_ref.applicability)]
                    if specialized_markers:
                        # If NONE of the specialized markers appear in the subject context OR claim statement, flag mismatch!
                        stmt_low = c.statement.lower()
                        if not any(m in subj_context_blob for m in specialized_markers):
                            # Double check well-known synonym bridges (e.g. sqli <-> sql / cwe-89, xss <-> cwe-79, bola <-> api / cwe-639)
                            synonym_match = False
                            if "sqli" in specialized_markers and ("sql" in subj_context_blob or "cwe-89" in subj_context_blob):
                                synonym_match = True
                            if "xss" in specialized_markers and ("cross-site scripting" in subj_context_blob or "cwe-79" in subj_context_blob):
                                synonym_match = True
                            if "bola" in specialized_markers and ("api" in subj_context_blob or "idor" in subj_context_blob or "cwe-639" in subj_context_blob):
                                synonym_match = True
                            if "tls" in specialized_markers and ("ssl" in subj_context_blob or "certificate" in subj_context_blob or "https" in subj_context_blob):
                                synonym_match = True
                            if not synonym_match:
                                issues.append(
                                    ValidationIssue(
                                        gate_id=self.gate_id,
                                        violation_code="KB_APPLICABILITY_MISMATCH",
                                        severity="blocking_reject",
                                        claim_id=item.claim_id,
                                        field_path=f"{item.claim_id}.knowledge_refs",
                                        detail=f"Knowledge item {kb_id!r} (specialized for {specialized_markers}) does not apply to subject {c.subject_refs}.",
                                        repairable=True,
                                    )
                                )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)


class StatisticalConsistencyGate(ValidationGate):
    """
    VG-08 — Verifies numerical counts and percentages in posture, coverage, and finding claims
    against authoritative `ComputedStatistics` (full_scan) and per-batch `batch_statistics`.
    Detects raw-vs-unique confusion, vuln-vs-tech confusion, batch-vs-full_scan attribution errors,
    and CVSS coverage percentage mismatches.
    """

    gate_id = "VG-08"
    gate_name = "StatisticalConsistencyGate"
    inputs_used = ("draft_claims", "computed_statistics", "batch_statistics", "assets")
    capability_classes = (
        ValidationCapabilityClass.DETERMINISTIC,
        ValidationCapabilityClass.SEMANTIC_HEURISTIC,
    )
    applicable_claim_types = (
        ClaimType.SECURITY_POSTURE_ASSESSMENT.value,
        ClaimType.COVERAGE_OBSERVATION.value,
        ClaimType.SECURITY_OBSERVATION.value,
        ClaimType.FINDING_ANALYSIS.value,
    )

    _VULN_COUNT_RE = re.compile(
        r"(?:\b(\d+)\s+(?:total\s+|unique\s+|full[- ]scan\s+)?vulnerabilit(?:y|ies)\b|"
        r"(?:إجمالي\s+)?(\d+)\s+ثغر(?:ة|ات))",
        re.IGNORECASE,
    )
    _TOTAL_FINDINGS_FULL_RE = re.compile(
        r"(?:\b(?:full\s+scan|entire\s+scan|overall\s+scan|total\s+scan)\b.{0,50}\b(\d+)\s+(?:findings?|vulnerabilit(?:y|ies)|observations?)\b|"
        r"\b(\d+)\s+(?:total\s+)?(?:findings?|observations?)\s+(?:across\s+the\s+(?:full|entire)\s+scan|in\s+the\s+full\s+scan)\b|"
        r"(?:الفحص\s+الكامل|إجمالي\s+الفحص).{0,50}(\d+)\s+(?:نتيجة|نتائج|ثغرة|ثغرات))",
        re.IGNORECASE,
    )
    _TECH_COUNT_RE = re.compile(
        r"(?:\b(\d+)\s+technolog(?:y|ies)\s+detections?\b|(\d+)\s+اكتشاف(?:ات)?\s+تقني(?:ة|ات))",
        re.IGNORECASE,
    )
    _CVSS_COV_PCT_RE = re.compile(
        r"(?:\bcvss\s+coverage(?:\s+(?:is|of|:|=))?\s*(\d{1,3}(?:\.\d+)?)\s*%|"
        r"تغطية\s*cvss\s*(?:هي|تبلغ|:|=)?\s*(\d{1,3}(?:\.\d+)?)\s*%)",
        re.IGNORECASE,
    )
    _ASSET_COUNT_RE = re.compile(
        r"(?:\b(\d+)\s+(?:total\s+|discovered\s+|observed\s+)?assets?\b|(\d+)\s+(?:أصل|أصول)\s+(?:مكتشف|مرصود))",
        re.IGNORECASE,
    )

    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        issues: List[ValidationIssue] = []
        idx = gate_input.index
        full_stats = idx.get_full_scan_statistics()
        total_assets = len(gate_input.context.analysis_input.assets)

        for item in gate_input.claim_items:
            c = item.record.claim
            batch_stats = gate_input.index.get_batch_statistics(item.record.batch_id)
            bound_excerpts = tuple(
                idx.evidence_by_alias[er].sanitized_pseudonymized_excerpt
                for er in c.evidence_refs
                if er in idx.evidence_by_alias
            )
            stmt = mask_verified_evidence_quotes(c.statement, bound_excerpts)
            stmt_low = stmt.lower()
            is_batch_scoped_phrase = any(
                k in stmt_low for k in ("in this batch", "this batch", "في هذه الدفعة", "هذه الدفعة")
            )
            is_full_scan_phrase = any(
                k in stmt_low
                for k in (
                    "full scan",
                    "entire scan",
                    "overall scan",
                    "across the scan",
                    "total scan",
                    "الفحص الكامل",
                    "إجمالي الفحص",
                    "على مستوى الفحص",
                )
            )

            # 1. Explicit full-scan total claim (catches batch statistics misattributed to full scan!)
            for m in self._TOTAL_FINDINGS_FULL_RE.finditer(stmt):
                val = int(m.group(1) or m.group(2) or m.group(3))
                allowed_full_vals = {full_stats.total_observations, full_stats.vulnerability_count}
                if val not in allowed_full_vals:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STATISTICAL_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=(
                                f"Claim states full-scan count={val}, contradicting authoritative full_scan "
                                f"total_observations={full_stats.total_observations} / vulnerability_count={full_stats.vulnerability_count}."
                            ),
                            repairable=True,
                        )
                    )

            # 2. Vulnerability count check (catches vuln vs tech/total conflation and wrong counts)
            for m in self._VULN_COUNT_RE.finditer(stmt):
                val = int(m.group(1) or m.group(2))
                allowed_vuln_counts = {full_stats.vulnerability_count}
                if batch_stats is not None and is_batch_scoped_phrase and not is_full_scan_phrase:
                    allowed_vuln_counts.add(batch_stats.vulnerability_count)
                # Ignore severity-specific phrases like "2 high vulnerabilities" or "1 critical vulnerability"
                snippet_around = stmt_low[max(0, m.start() - 10) : min(len(stmt_low), m.end() + 20)]
                if any(s in snippet_around for s in ("critical", "high", "medium", "low", "حرج", "عالي", "متوسط", "منخفض")):
                    continue
                if val not in allowed_vuln_counts:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STATISTICAL_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=(
                                f"Claim states {val} vulnerabilities, contradicting authoritative vulnerability_count="
                                f"{full_stats.vulnerability_count}."
                            ),
                            repairable=True,
                        )
                    )

            # 3. Technology detection count check
            for m in self._TECH_COUNT_RE.finditer(stmt):
                val = int(m.group(1) or m.group(2))
                allowed_tech = {full_stats.technology_detection_count}
                if batch_stats is not None and is_batch_scoped_phrase and not is_full_scan_phrase:
                    allowed_tech.add(batch_stats.technology_detection_count)
                if val not in allowed_tech:
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STATISTICAL_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim states {val} technology detections, contradicting authoritative count={full_stats.technology_detection_count}.",
                            repairable=True,
                        )
                    )

            # 4. CVSS coverage percentage check
            for m in self._CVSS_COV_PCT_RE.finditer(stmt):
                pct = float(m.group(1) or m.group(2))
                allowed_pcts = [full_stats.cvss_coverage_percentage]
                if batch_stats is not None and is_batch_scoped_phrase and not is_full_scan_phrase:
                    allowed_pcts.append(batch_stats.cvss_coverage_percentage)
                if not any(abs(pct - ap) <= 0.5 for ap in allowed_pcts):
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STATISTICAL_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim states CVSS coverage={pct}%, contradicting authoritative {full_stats.cvss_coverage_percentage}%.",
                            repairable=True,
                        )
                    )

            # 5. Asset count check
            if c.claim_type in (ClaimType.SECURITY_POSTURE_ASSESSMENT, ClaimType.COVERAGE_OBSERVATION):
                for m in self._ASSET_COUNT_RE.finditer(stmt):
                    val = int(m.group(1) or m.group(2))
                    if val == total_assets:
                        continue
                    matched_low = m.group(0).lower()
                    before_ctx = stmt_low[max(0, m.start() - 18) : m.start()]
                    after_ctx = stmt_low[m.end() : min(len(stmt_low), m.end() + 40)]
                    is_total_asset_claim = any(
                        tok in matched_low for tok in ("total", "discovered", "observed", "مكتشف", "مرصود")
                    ) or bool(re.search(r"(?:\ball|\btotal|\bجميع|\bإجمالي)\s+$", before_ctx))
                    is_subset_asset_claim = (
                        val < total_assets
                        and not is_total_asset_claim
                        and (
                            any(
                                tok in after_ctx
                                for tok in (
                                    "without",
                                    "with ",
                                    "having ",
                                    "running ",
                                    "exposing ",
                                    "on port",
                                    "of the",
                                    "out of",
                                    "in this batch",
                                    "بدون",
                                    "تحمل",
                                    "تحتوي",
                                    "من أصل",
                                    "في هذه الدفعة",
                                )
                            )
                            or any(
                                tok in before_ctx
                                for tok in ("remaining", "other ", "affected", "المتبقية", "المتأثرة", "أخرى")
                            )
                            or (is_batch_scoped_phrase and not is_full_scan_phrase)
                        )
                    )
                    if is_subset_asset_claim:
                        continue
                    issues.append(
                        ValidationIssue(
                            gate_id=self.gate_id,
                            violation_code="STATISTICAL_CONTRADICTION",
                            severity="blocking_reject",
                            claim_id=item.claim_id,
                            field_path=f"{item.claim_id}.statement",
                            detail=f"Claim states {val} assets, contradicting authoritative asset count={total_assets}.",
                            repairable=True,
                        )
                    )

        record, halt = self.build_record(issues=issues, was_applicable=True)
        return ValidationGateOutput(record=record, halt_pipeline_immediately=halt)
