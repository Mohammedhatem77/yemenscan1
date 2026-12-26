"""
Unified Report Data Builder for YemScan ISAE (Phase 12 — Sections 4, 5, 6, 7, 9).

Guarantees:
- Builds BOTH Executive and Technical `ReportDocument` objects from a SINGLE authoritative
  data representation so statistics, findings, and references are 100% consistent across both!
- Strictly enforces `ReportEligibilityVerifier` before building any `ai_assisted_validated` report.
- Strictly enforces `explicit_non_ai_request=True` for `deterministic_rule_engine` reports
  (reusing Phase 9 `DeterministicSummaryService`, NEVER used as an automatic AI fallback!).
- NEVER recalculates or alters CVSS/CVE/CWE/EPSS/KEV/OWASP facts; NEVER coerces missing CVSS to 0.0.
- NEVER adds new security conclusions during report assembly.
- Defensively redacts all evidence excerpts via Phase 4 `SensitiveDataRedactor` so raw secrets
  NEVER enter generated reports.
- NEVER silently drops findings from `ReportDocument.findings` (Executive Top-N selection is
  explicitly governed by `executive_top_findings_limit` with a published policy note).
"""

from __future__ import annotations

import ast
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.contracts.claims import SecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import AnalysisInput, InternalAssetRecord, InternalFindingRecord
from core.ai_analysis.contracts.lifecycle import AnalysisOutput
from core.ai_analysis.contracts.provenance import EnrichmentReference
from core.ai_analysis.engine.deterministic_summary import DeterministicSummaryService
from core.ai_analysis.enums import ClaimType, CoverageStatus, EvidenceRepresentationType
from core.ai_analysis.exceptions import ContractViolationError, CrossTenantViolationError
from core.ai_analysis.knowledge import ProjectKnowledgeRegistry, SecurityKnowledgeRegistry
from core.ai_analysis.privacy.redaction import SensitiveDataRedactor
from core.ai_analysis.reporting.charts import build_charts_bundle
from core.ai_analysis.reporting.contracts import (
    DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    REPORT_TEMPLATE_VERSION,
    REPORTING_ENGINE_VERSION,
    ReportAssetEntry,
    ReportAudience,
    ReportClaimEntry,
    ReportDocument,
    ReportEnrichmentEntry,
    ReportEvidenceEntry,
    ReportExecutionEnv,
    ReportFindingEntry,
    ReportKnowledgeCitationEntry,
    ReportLanguage,
    ReportParsedEvidenceItem,
    ReportProvenanceBlock,
)
from core.ai_analysis.reporting.eligibility import ReportEligibilityVerifier
from core.ai_analysis.reporting.i18n import (
    classify_and_localize_limitation,
    label_severity,
    localize_claim_presentation,
    localize_text,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.contracts import ValidationBindingProof

_SEVERITY_SORT_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "info": 4,
    "none": 5,
    "unknown": 6,
}

_CATEGORY_SORT_RANK: Dict[str, int] = {
    "vulnerability": 0,
    "technology_detection": 1,
    "informational": 2,
}


def _to_report_enrichment(ref: EnrichmentReference) -> ReportEnrichmentEntry:
    cwe_primary = ", ".join(ref.cwe_ids) if ref.cwe_ids else None
    return ReportEnrichmentEntry(
        enrichment_ref_alias=ref.enrichment_ref_alias,
        cve_id=ref.cve_id,
        cve_status=ref.cve_status.value,
        cwe_id=cwe_primary,
        cwe_name=ref.cwe_name,
        cwe_status=ref.cwe_status.value,
        cvss_score=ref.cvss_score,
        cvss_version=ref.cvss_version,
        cvss_severity=ref.cvss_severity,
        cvss_vector=ref.cvss_vector,
        cvss_source=ref.cvss_source,
        cvss_status=ref.cvss_status.value,
        epss_score=ref.epss_score,
        epss_percentile=ref.epss_percentile,
        epss_status=ref.epss_status.value,
        is_cisa_kev=ref.is_cisa_kev,
        kev_status=ref.kev_status.value,
        owasp_2025_categories=tuple(ref.owasp_2025_categories),
        owasp_2021_categories=tuple(ref.owasp_2021_categories),
        owasp_api_2023_categories=tuple(ref.owasp_api_2023_categories),
        owasp_status=ref.owasp_status.value,
        enrichment_status=ref.enrichment_status.value,
        enrichment_source=ref.enrichment_source,
        enrichment_version=ref.enrichment_version,
        is_stale=bool(ref.quality_flags.is_stale),
        is_disputed=bool(ref.quality_flags.is_disputed),
        has_source_divergence=bool(ref.quality_flags.has_source_divergence),
        official_source_urls=tuple(ref.official_source_urls),
    )


def _dict_to_parsed_evidence(d: dict, *, partial: bool = False) -> Optional[ReportParsedEvidenceItem]:
    if not isinstance(d, dict):
        return None
    method = str(d.get("method")).strip()[:24] if d.get("method") else None
    path = str(d.get("path")).strip()[:512] if d.get("path") is not None and str(d.get("path")).strip() else None
    param = str(d.get("parameter")).strip()[:256] if d.get("parameter") else None
    module = str(d.get("module")).strip()[:120] if d.get("module") else None
    raw_wstg = d.get("wstg")
    wstg_tags: Tuple[str, ...] = ()
    if isinstance(raw_wstg, (list, tuple)):
        wstg_tags = tuple(str(x).strip() for x in raw_wstg if str(x).strip())[:10]
    elif isinstance(raw_wstg, str) and raw_wstg.strip():
        wstg_tags = (raw_wstg.strip(),)
    subkey = str(d.get("subkey")).strip()[:320] if d.get("subkey") else None
    sev = str(d.get("severity")).strip()[:32] if d.get("severity") else None
    sc_raw = d.get("response_status_code", d.get("status_code"))
    status_code: Optional[int] = None
    if isinstance(sc_raw, int) and not isinstance(sc_raw, bool):
        status_code = sc_raw
    elif isinstance(sc_raw, str) and sc_raw.isdigit():
        status_code = int(sc_raw)
    info = str(d.get("info")).strip()[:1000] if d.get("info") else None
    curl_cmd = str(d.get("curl_command")).strip()[:1000] if d.get("curl_command") else None
    http_req = str(d.get("http_request") or "").strip()
    http_summary: Optional[str] = None
    if http_req:
        first_lines = [ln.strip() for ln in http_req.splitlines() if ln.strip()][:2]
        http_summary = " | ".join(first_lines)[:512]
    if not any((method, path, module, wstg_tags, subkey, info, curl_cmd, status_code)):
        return None
    return ReportParsedEvidenceItem(
        method=method,
        path=path,
        parameter=param,
        module=module,
        wstg_tags=wstg_tags,
        subkey=subkey,
        severity=sev,
        status_code=status_code,
        info=info,
        curl_command=curl_cmd,
        http_request_summary=http_summary,
        partial_item=partial,
    )


def _extract_complete_dict_slices(raw_text: str) -> Tuple[List[str], Optional[str]]:
    """Scans balanced `{...}` dict literals inside a possibly truncated Python/JSON list string."""
    complete: List[str] = []
    depth = 0
    in_str: Optional[str] = None
    escaped = False
    start_idx: Optional[int] = None
    for idx, ch in enumerate(raw_text):
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ("'", '"'):
            in_str = ch
            continue
        if ch == "{":
            if depth == 0:
                start_idx = idx
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start_idx is not None:
                complete.append(raw_text[start_idx : idx + 1])
                start_idx = None
    tail = raw_text[start_idx:] if (depth > 0 and start_idx is not None) else None
    return complete, tail


def _parse_partial_dict_fields(tail_text: str) -> Optional[ReportParsedEvidenceItem]:
    """Extracts ONLY fully closed key/value fields from a collection-truncated trailing dict (zero fabrication)."""
    extracted: Dict[str, object] = {}
    for key in ("method", "path", "parameter", "module", "subkey", "severity", "info", "curl_command"):
        m = re.search(rf"['\"]{key}['\"]\s*:\s*'((?:[^'\\]|\\.)*)'", tail_text)
        if not m:
            m = re.search(rf'["\']{key}["\']\s*:\s*"((?:[^"\\]|\\.)*)"', tail_text)
        if m:
            extracted[key] = m.group(1)
    m_wstg = re.search(r"['\"]wstg['\"]\s*:\s*\[([^\]]*)\]", tail_text)
    if m_wstg:
        extracted["wstg"] = re.findall(r"['\"]([^'\"]+)['\"]", m_wstg.group(1))
    m_sc = re.search(r"['\"](?:response_status_code|status_code)['\"]\s*:\s*(\d{3})\b", tail_text)
    if m_sc:
        extracted["response_status_code"] = int(m_sc.group(1))
    return _dict_to_parsed_evidence(extracted, partial=True) if extracted else None


def _parse_structured_evidence(excerpt: str) -> Tuple[ReportParsedEvidenceItem, ...]:
    """Deterministically parses Python-dict/JSON scanner evidence excerpts into structured items without fabricating data."""
    stripped = (excerpt or "").strip()
    if not stripped or not (stripped.startswith("[") or stripped.startswith("{")):
        return ()

    # Fast path: valid JSON or Python literal
    for loader in (json.loads, ast.literal_eval):
        try:
            obj = loader(stripped)
            raw_list = obj if isinstance(obj, list) else ([obj] if isinstance(obj, dict) else [])
            items = [it for d in raw_list if isinstance(d, dict) for it in [_dict_to_parsed_evidence(d, partial=False)] if it is not None]
            if items:
                return tuple(items)
        except Exception:
            pass

    # Truncated Python dict list path: parse each completed `{...}` + completed fields of trailing partial dict
    slices, tail = _extract_complete_dict_slices(stripped)
    out: List[ReportParsedEvidenceItem] = []
    for sl in slices:
        parsed_obj = None
        for loader in (json.loads, ast.literal_eval):
            try:
                parsed_obj = loader(sl)
                break
            except Exception:
                continue
        if isinstance(parsed_obj, dict):
            item = _dict_to_parsed_evidence(parsed_obj, partial=False)
            if item is not None:
                out.append(item)
    if tail:
        p_item = _parse_partial_dict_fields(tail)
        if p_item is not None:
            out.append(p_item)
    return tuple(out)


def _to_report_evidence(
    ev: EvidenceRecord,
    redactor: SensitiveDataRedactor,
    depseudo_pairs: Tuple[Tuple[str, str], ...] = (),
) -> ReportEvidenceEntry:
    # Always pass evidence excerpt defensively through SensitiveDataRedactor (zero raw secrets in reports!)
    red_res = redactor.redact_text(ev.sanitized_pseudonymized_excerpt)
    safe_raw = red_res.redacted_text.strip() or "[REDACTED_EMPTY_EXCERPT]"
    display_excerpt = _apply_local_depseudo(safe_raw, depseudo_pairs) if depseudo_pairs else safe_raw
    display_truncated = len(display_excerpt) > 4000
    final_excerpt = display_excerpt[:4000]
    parsed_items = _parse_structured_evidence(final_excerpt)
    collection_truncated = bool(ev.excerpt_truncated) or (
        ev.representation_type == EvidenceRepresentationType.TRUNCATED_EXCERPT
    )
    return ReportEvidenceEntry(
        evidence_alias=ev.evidence_alias,
        evidence_source=ev.evidence_source,
        evidence_type=ev.evidence_type,
        representation_type=ev.representation_type.value,
        sanitized_excerpt=final_excerpt,
        parsed_items=parsed_items,
        collection_truncated=collection_truncated,
        display_truncated=display_truncated,
        redaction_applied=True,
        integrity_hash=ev.integrity_hash,
        collection_timestamp=ev.collection_timestamp,
    )


def _to_report_claim(
    c: SecurityClaim,
    *,
    language: ReportLanguage = "en",
    depseudo_pairs: Tuple[Tuple[str, str], ...] = (),
    finding_to_asset: Optional[Dict[str, str]] = None,
    redactor: Optional[SensitiveDataRedactor] = None,
) -> ReportClaimEntry:
    def _clean_text(val: str) -> str:
        safe_txt = redactor.redact_text(val).redacted_text if redactor is not None else val
        return _apply_local_depseudo(safe_txt, depseudo_pairs) if depseudo_pairs else safe_txt

    prio = (
        c.remediation_priority.value
        if hasattr(c.remediation_priority, "value")
        else str(c.remediation_priority)
    ) if c.remediation_priority is not None else None

    raw_stmt = _clean_text(c.statement)[:4000]
    raw_rat = _clean_text(c.priority_rationale)[:1500] if c.priority_rationale else None
    raw_steps = tuple(_clean_text(s) for s in c.remediation_steps)
    affected_assets = tuple(
        dict.fromkeys(
            [s for s in c.subject_refs if s.startswith("A_")]
            + [finding_to_asset[s] for s in c.subject_refs if finding_to_asset and s in finding_to_asset]
            + re.findall(r"\bA_\d{4,}\b", c.statement)
        )
    )
    loc_stmt, loc_rat, loc_steps, trans_status = localize_claim_presentation(
        statement=raw_stmt,
        claim_type=c.claim_type.value,
        priority_rationale=raw_rat,
        remediation_steps=raw_steps,
        subject_refs=c.subject_refs,
        asset_aliases=affected_assets,
        remediation_priority=prio,
        lang=language,
    )
    loc_lims = tuple(
        dict.fromkeys(
            classify_and_localize_limitation(_clean_text(x), language)[2]
            for x in c.limitations
            if x and x.strip()
        )
    )
    return ReportClaimEntry(
        claim_id=c.claim_id,
        claim_type=c.claim_type.value,
        subject_refs=tuple(c.subject_refs),
        statement=loc_stmt[:4000],
        evidence_refs=tuple(c.evidence_refs),
        enrichment_refs=tuple(c.enrichment_refs),
        knowledge_refs=tuple(c.knowledge_refs),
        uncertainty_level=c.uncertainty_level.value,
        verification_requirement=c.verification_requirement.value,
        claim_validation_status=c.claim_validation_status.value,
        limitations=loc_lims,
        remediation_priority=prio,
        priority_rationale=loc_rat[:1500] if loc_rat else None,
        remediation_steps=loc_steps,
        merged_claim_ids=(c.claim_id,),
        affected_asset_aliases=affected_assets,
        original_statement=raw_stmt,
        translation_status=trans_status,  # type: ignore[arg-type]
    )


def _normalize_dedup_text(text: str) -> str:
    """
    Normalizes subject-specific aliases, numeric rule suffixes, and host URLs strictly for
    semantic equivalence grouping across findings of the same security issue.
    """
    cleaned = (text or "").lower()
    cleaned = re.sub(r"https?://[^\s,;)']+", "<url>", cleaned)
    cleaned = re.sub(r"\b(?:f|a|ev|eref)_\d{4,}\b", "<id>", cleaned)
    cleaned = re.sub(r"\bfinding-\d+\b", "finding-<n>", cleaned)
    cleaned = re.sub(r"\b(?:subdomain_\d+\.)?target_domain_\d+\b", "<host>", cleaned)
    cleaned = re.sub(r"\(\s*<url>\s*\)", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .,:;-()")
    return cleaned


def _merge_step_variants(steps: Sequence[str]) -> Tuple[str, ...]:
    """Deduplicates remediation steps across merged findings while keeping all affected URLs."""
    buckets: Dict[str, List[str]] = {}
    order: List[str] = []
    for stp in steps:
        norm = _normalize_dedup_text(stp)
        if norm not in buckets:
            buckets[norm] = []
            order.append(norm)
        buckets[norm].append(stp)
    out: List[str] = []
    for norm in order:
        grp = buckets[norm]
        if len(grp) == 1:
            out.append(grp[0])
            continue
        urls = list(dict.fromkeys(u for g in grp for u in re.findall(r"https?://[^\s,;)']+", g)))
        base = grp[0]
        if len(urls) > 1:
            first_urls = re.findall(r"https?://[^\s,;)']+", base)
            if first_urls:
                shown_urls = ", ".join(urls[:8]) + (f" (+{len(urls) - 8} more)" if len(urls) > 8 else "")
                base = base.replace(first_urls[0], shown_urls, 1)
        out.append(base)
    return tuple(out)


def _merge_statement_refs(group: Sequence[ReportClaimEntry], all_subjects: Sequence[str], all_assets: Sequence[str], language: ReportLanguage) -> str:
    """Updates the displayed statement of a merged claim group so it references ALL merged findings/assets/URLs."""
    first = group[0]
    stmt = first.statement
    f_ids = [s for s in all_subjects if s.startswith("F_")]
    a_ids = [a for a in all_assets if a.startswith("A_")]
    urls = list(dict.fromkeys(u for g in group for u in re.findall(r"https?://[^\s,;)']+", g.statement)))

    if len(f_ids) > 1:
        first_f = next((s for s in first.subject_refs if s.startswith("F_")), None)
        if first_f and first_f in stmt:
            joiner = "، " if language == "ar" else ", "
            joined_f = joiner.join(f_ids)
            if language == "ar" and f"للنتيجة {first_f}" in stmt:
                stmt = stmt.replace(f"للنتيجة {first_f}", f"للنتائج ({joined_f})", 1)
            else:
                stmt = stmt.replace(first_f, joined_f, 1)
    if len(a_ids) > 1:
        first_a = next((a for a in first.affected_asset_aliases if a.startswith("A_")), None)
        if first_a and first_a in stmt:
            joiner = "، " if language == "ar" else ", "
            joined_a = joiner.join(a_ids)
            if language == "ar" and f"على الأصل {first_a}" in stmt:
                stmt = stmt.replace(f"على الأصل {first_a}", f"على الأصول ({joined_a})", 1)
            else:
                stmt = stmt.replace(first_a, joined_a, 1)
    if len(urls) > 1:
        first_urls = re.findall(r"https?://[^\s,;)']+", first.statement)
        if first_urls and first_urls[0] in stmt:
            joiner = "، " if language == "ar" else ", "
            extra_lbl = f" (+{len(urls) - 8} روابط إضافية)" if (language == "ar" and len(urls) > 8) else (f" (+{len(urls) - 8} more)" if len(urls) > 8 else "")
            stmt = stmt.replace(first_urls[0], joiner.join(urls[:8]) + extra_lbl, 1)
    return stmt[:4000]


def _deduplicate_claims(
    claims: Sequence[ReportClaimEntry],
    *,
    language: ReportLanguage = "en",
) -> Tuple[ReportClaimEntry, ...]:
    """
    Consolidates duplicate claims/recommendations within a single report section when their
    meaning, confidence (`uncertainty_level`), verification requirement, and priority match.
    Preserves ALL original Claim IDs (`merged_claim_ids`), Finding IDs, Asset IDs, Evidence IDs,
    Enrichment Refs, and Knowledge Refs.
    """
    buckets: Dict[Tuple[str, str, Optional[str], str, str], List[ReportClaimEntry]] = {}
    order: List[Tuple[str, str, Optional[str], str, str]] = []
    for cl in claims:
        # Use original_statement when present so AR/EN deduplication matches the exact same groups!
        core_src = cl.original_statement or cl.statement
        key = (
            cl.claim_type,
            _normalize_dedup_text(core_src) + "|" + _normalize_dedup_text(" ".join(cl.remediation_steps)),
            cl.remediation_priority,
            cl.uncertainty_level,
            cl.verification_requirement,
        )
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(cl)

    merged_out: List[ReportClaimEntry] = []
    for key in order:
        group = buckets[key]
        first = group[0]
        if len(group) == 1:
            merged_out.append(first)
            continue
        all_ids = tuple(dict.fromkeys(cid for g in group for cid in (g.merged_claim_ids or (g.claim_id,))))
        all_subjects = tuple(dict.fromkeys(s for g in group for s in g.subject_refs))
        all_assets = tuple(dict.fromkeys(a for g in group for a in g.affected_asset_aliases))
        all_ev = tuple(dict.fromkeys(e for g in group for e in g.evidence_refs))
        all_enr = tuple(dict.fromkeys(e for g in group for e in g.enrichment_refs))
        all_kb = tuple(dict.fromkeys(k for g in group for k in g.knowledge_refs))
        all_lims = tuple(dict.fromkeys(l for g in group for l in g.limitations))
        all_steps = _merge_step_variants([st for g in group for st in g.remediation_steps])
        merged_stmt = _merge_statement_refs(group, all_subjects, all_assets, language)
        merged_rat = first.priority_rationale
        if merged_rat and len(all_subjects) > 1:
            first_f = next((s for s in first.subject_refs if s.startswith("F_")), None)
            f_ids = [s for s in all_subjects if s.startswith("F_")]
            if first_f and first_f in merged_rat and len(f_ids) > 1:
                merged_rat = merged_rat.replace(first_f, (", " if language == "en" else "، ").join(f_ids), 1)
            first_a = next((a for a in first.affected_asset_aliases if a.startswith("A_")), None)
            a_ids = [a for a in all_assets if a.startswith("A_")]
            if first_a and first_a in merged_rat and len(a_ids) > 1:
                merged_rat = merged_rat.replace(first_a, (", " if language == "en" else "، ").join(a_ids), 1)
        merged_out.append(
            first.model_copy(
                update={
                    "statement": merged_stmt[:4000],
                    "priority_rationale": merged_rat[:1500] if merged_rat else None,
                    "subject_refs": all_subjects,
                    "affected_asset_aliases": all_assets,
                    "evidence_refs": all_ev,
                    "enrichment_refs": all_enr,
                    "knowledge_refs": all_kb,
                    "limitations": all_lims,
                    "remediation_steps": all_steps,
                    "merged_claim_ids": all_ids,
                }
            )
        )
    return tuple(merged_out)


def _compute_distinct_issue_types(findings: Sequence[InternalFindingRecord]) -> int:
    """Counts distinct security issue types (category + normalized title/rule) separately from total finding instances."""
    distinct: set[Tuple[str, str]] = set()
    for f in findings:
        norm_title = " ".join((f.title_sanitized or f.source_rule or f.finding_alias).strip().lower().split())
        distinct.add((f.finding_category, norm_title))
    return len(distinct)


def _resolve_obligation_section_status(
    *,
    section_claims: Sequence[ReportClaimEntry],
    finding_category: str,
    has_evidence: bool,
    finding_claims: Sequence[ReportClaimEntry],
) -> str:
    """Explicitly distinguishes covered vs not_applicable vs insufficient_evidence vs not_analyzed (zero fabrication)."""
    if section_claims:
        if all(c.uncertainty_level == "insufficient_evidence" for c in section_claims):
            return "insufficient_evidence"
        return "covered"
    if finding_category != "vulnerability":
        return "not_applicable"
    if (not has_evidence) or (
        finding_claims and all(c.uncertainty_level == "insufficient_evidence" for c in finding_claims)
    ):
        return "insufficient_evidence"
    return "not_analyzed"


def _build_local_depseudonymize_map(inp: AnalysisInput) -> Tuple[Tuple[str, str], ...]:
    """Builds deterministic longest-first local alias -> real display pairs ONLY for authorized owner display."""
    from urllib.parse import urlsplit

    pairs: Dict[str, str] = {}
    if inp.scan_id:
        pairs["SCAN_01"] = inp.scan_id
    if inp.target_domain_alias and inp.target_domain_real:
        pairs[inp.target_domain_alias] = inp.target_domain_real
    for a in inp.assets:
        if a.pseudonymized_value and a.real_value and a.pseudonymized_value != a.real_value:
            pairs[a.pseudonymized_value] = a.real_value
            try:
                p_host = urlsplit(a.pseudonymized_value).hostname
                r_host = urlsplit(a.real_value).hostname
                if p_host and r_host and p_host != r_host:
                    pairs[p_host] = r_host
            except Exception:
                pass
    for f in inp.findings:
        if f.pseudonymized_affected_url and f.real_affected_url and f.pseudonymized_affected_url != f.real_affected_url:
            pairs[f.pseudonymized_affected_url] = f.real_affected_url
            try:
                p_host = urlsplit(f.pseudonymized_affected_url).hostname
                r_host = urlsplit(f.real_affected_url).hostname
                if p_host and r_host and p_host != r_host:
                    pairs[p_host] = r_host
            except Exception:
                pass
    return tuple(sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True))


def _apply_local_depseudo(text: str, mapping_pairs: Tuple[Tuple[str, str], ...]) -> str:
    out = text
    for alias, real_val in mapping_pairs:
        if alias in out:
            out = out.replace(alias, real_val)
    return out


def _resolve_knowledge_citations(
    claims: Sequence[SecurityClaim],
    inp: AnalysisInput,
    pkb_registry: Optional[ProjectKnowledgeRegistry],
    skb_registry: Optional[SecurityKnowledgeRegistry],
) -> Tuple[ReportKnowledgeCitationEntry, ...]:
    cited_ids = sorted({kb_id for c in claims for kb_id in c.knowledge_refs})
    if not cited_ids:
        return ()

    inp_kb = {kr.knowledge_id: kr for kr in inp.knowledge_references}
    entries: List[ReportKnowledgeCitationEntry] = []
    for kb_id in cited_ids:
        if kb_id in inp_kb:
            kr = inp_kb[kb_id]
            entries.append(
                ReportKnowledgeCitationEntry(
                    knowledge_id=kr.knowledge_id,
                    knowledge_type=kr.knowledge_type,
                    title=kr.title,
                    source_name=kr.source_name,
                    source_url=kr.source_url,
                    source_version=kr.source_version,
                )
            )
            continue
        if kb_id.startswith("PKB-") and pkb_registry is not None:
            try:
                pitem = pkb_registry.get(kb_id, require_approved=False)
                entries.append(
                    ReportKnowledgeCitationEntry(
                        knowledge_id=pitem.knowledge_id,
                        knowledge_type="project_kb",
                        title=pitem.title,
                        source_name=pitem.source_name,
                        source_url=pitem.source_url,  # Remains None for repo-backed PKB — never fabricated!
                        source_version=pitem.source_version,
                    )
                )
                continue
            except Exception:
                pass
        if kb_id.startswith("SKB-") and skb_registry is not None:
            try:
                sitem = skb_registry.get(kb_id, allow_untrusted_inspection=True)
                first_url = sitem.sources[0].url if sitem.sources else None
                first_src = sitem.sources[0].source_name if sitem.sources else "YemScan SKB"
                entries.append(
                    ReportKnowledgeCitationEntry(
                        knowledge_id=sitem.knowledge_id,
                        knowledge_type="security_kb",
                        title=sitem.title,
                        source_name=first_src,
                        source_url=first_url,
                        source_version=sitem.source_version,
                    )
                )
            except Exception:
                pass
    return tuple(entries)


def _zero_findings_disclaimer(cov_status: CoverageStatus, language: ReportLanguage) -> Optional[str]:
    if cov_status not in (
        CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN,
        CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN,
        CoverageStatus.ZERO_FINDINGS_FAILED_SCAN,
        CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER,
    ):
        return None
    if language == "ar":
        return (
            f"تنبيه تغطية (حالة {cov_status.value}): عدم رصد نتائج أمنية لا يُعد دليلًا قاطعًا على خلو الهدف من الثغرات، "
            "إذ تظل النتائج مقيدة بنطاق الفحص والأدوات والقوالب التي نُفذت فعليًا."
        )
    return (
        f"Coverage Disclaimer ({cov_status.value}): Zero observed findings does NOT prove target security; "
        "results are strictly bounded by scan scope, executed tools, and templates."
    )


def _sort_findings(findings: Sequence[InternalFindingRecord], eref_by_alias: Dict[str, EnrichmentReference]) -> List[InternalFindingRecord]:
    def _key(f: InternalFindingRecord):
        cat_rank = _CATEGORY_SORT_RANK.get(f.finding_category, 9)
        sev_rank = _SEVERITY_SORT_RANK.get(f.effective_severity.strip().lower(), 9)
        max_cvss = -1.0
        for er in f.enrichment_ref_aliases:
            ref = eref_by_alias.get(er)
            if ref is not None and ref.cvss_score is not None and ref.cvss_score > max_cvss:
                max_cvss = ref.cvss_score
        return (cat_rank, sev_rank, -max_cvss, f.finding_alias)

    return sorted(findings, key=_key)


class ReportDataBuilder:
    """
    Constructs immutable, unified `ReportDocument` objects for:
      1. `ai_assisted_validated` Executive & Technical reports (strictly gated by `ReportEligibilityVerifier`)
      2. Explicit `deterministic_rule_engine` Non-AI reports (reusing `DeterministicSummaryService`)
    """

    def __init__(
        self,
        *,
        eligibility_verifier: Optional[ReportEligibilityVerifier] = None,
        redactor: Optional[SensitiveDataRedactor] = None,
        deterministic_summary_service: Optional[DeterministicSummaryService] = None,
    ) -> None:
        self._verifier = eligibility_verifier or ReportEligibilityVerifier()
        self._redactor = redactor or SensitiveDataRedactor()
        self._det_svc = deterministic_summary_service or DeterministicSummaryService()

    def build_ai_validated_report(
        self,
        *,
        access: AccessContext,
        snapshot: DeepImmutableSnapshot,
        analysis_output: AnalysisOutput,
        binding_proof: ValidationBindingProof,
        audience: ReportAudience,
        language: ReportLanguage = "ar",
        execution_environment: ReportExecutionEnv = "isolated_dev_test",
        allow_isolated_synthetic_test: bool = False,
        expected_reference_snapshot_digest: Optional[str] = None,
        allow_live_runtime_reporting: bool = False,
        de_pseudonymize_for_owner: bool = False,
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        stale_enrichment_notice: Optional[str] = None,
        report_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> ReportDocument:
        """Builds a verified `ai_assisted_validated` Executive or Technical `ReportDocument`."""
        ts = now if now is not None else datetime.now(timezone.utc)
        elig = self._verifier.assert_eligible(
            access=access,
            snapshot=snapshot,
            analysis_output=analysis_output,
            binding_proof=binding_proof,
            execution_environment=execution_environment,
            allow_isolated_synthetic_test=allow_isolated_synthetic_test,
            expected_reference_snapshot_digest=expected_reference_snapshot_digest,
            allow_live_runtime_reporting=allow_live_runtime_reporting,
            now=ts,
        )

        inp = snapshot.analysis_input
        meta = analysis_output.execution_metadata
        cov = analysis_output.coverage_details
        depseudo_pairs = _build_local_depseudonymize_map(inp) if de_pseudonymize_for_owner else ()

        def _disp(text: str) -> str:
            safe_red = self._redactor.redact_text(text).redacted_text
            return _apply_local_depseudo(safe_red, depseudo_pairs) if depseudo_pairs else safe_red

        ev_by_alias = {
            e.evidence_alias: _to_report_evidence(e, self._redactor, depseudo_pairs)
            for e in inp.evidence_records
        }
        eref_by_alias = {r.enrichment_ref_alias: r for r in inp.enrichment_references}
        finding_to_asset = {f.finding_alias: f.asset_alias for f in inp.findings}

        # Index accepted SecurityClaims ONLY (already verified accepted by ReportEligibilityVerifier)
        claims_by_finding: Dict[str, List[ReportClaimEntry]] = {}
        scan_level_claims: List[ReportClaimEntry] = []
        remediation_priorities: List[ReportClaimEntry] = []
        key_recommendations: List[ReportClaimEntry] = []
        all_report_claims: List[ReportClaimEntry] = []

        for c in analysis_output.claims:
            rc = _to_report_claim(
                c,
                language=language,
                depseudo_pairs=depseudo_pairs,
                finding_to_asset=finding_to_asset,
                redactor=self._redactor,
            )
            all_report_claims.append(rc)
            attached_to_finding = False
            for sref in c.subject_refs:
                if sref.startswith("F_"):
                    claims_by_finding.setdefault(sref, []).append(rc)
                    attached_to_finding = True
            if not attached_to_finding or c.claim_type in (
                ClaimType.SECURITY_POSTURE_ASSESSMENT,
                ClaimType.COVERAGE_OBSERVATION,
                ClaimType.SECURITY_OBSERVATION,
                ClaimType.ASSET_ANALYSIS,
            ):
                scan_level_claims.append(rc)
            if c.claim_type == ClaimType.REMEDIATION_PRIORITY or c.remediation_priority is not None:
                remediation_priorities.append(rc)
            if c.claim_type == ClaimType.REMEDIATION_RECOMMENDATION:
                key_recommendations.append(rc)

        dedup_scan_claims = _deduplicate_claims(scan_level_claims, language=language)
        dedup_priorities = _deduplicate_claims(remediation_priorities, language=language)
        dedup_recommendations = _deduplicate_claims(key_recommendations, language=language)

        report_assets = tuple(
            ReportAssetEntry(
                asset_alias=a.asset_alias,
                asset_type=a.asset_type,
                display_value=(a.real_value if de_pseudonymize_for_owner else a.pseudonymized_value),
                scope_status=a.scope_status,
                is_api=a.is_api,
                open_ports=tuple(a.open_ports),
                status_code=a.status_code,
                webserver=a.webserver,
                technologies=tuple(a.technologies),
                is_swagger_or_doc=a.is_swagger_or_doc,
            )
            for a in inp.assets
        )

        sorted_findings = _sort_findings(inp.findings, eref_by_alias)
        distinct_issue_types = _compute_distinct_issue_types(sorted_findings)
        assets_with_findings = len({f.asset_alias for f in sorted_findings})
        report_findings: List[ReportFindingEntry] = []
        for f in sorted_findings:
            f_claims = claims_by_finding.get(f.finding_alias, [])
            ev_entries = tuple(ev_by_alias[ea] for ea in f.evidence_aliases if ea in ev_by_alias)
            acc_analysis = tuple(
                rc for rc in f_claims if rc.claim_type in (ClaimType.FINDING_ANALYSIS.value, ClaimType.EVIDENCE_INTERPRETATION.value)
            )
            acc_precond = tuple(
                rc for rc in f_claims if rc.claim_type in (ClaimType.RISK_INTERPRETATION.value, ClaimType.CORRELATION_HYPOTHESIS.value)
            )
            acc_impact = tuple(
                rc for rc in f_claims if rc.claim_type == ClaimType.POTENTIAL_IMPACT.value
            )
            acc_remed = tuple(
                rc for rc in f_claims if rc.claim_type == ClaimType.REMEDIATION_RECOMMENDATION.value
            )
            acc_prio = tuple(
                rc for rc in f_claims if rc.claim_type == ClaimType.REMEDIATION_PRIORITY.value or rc.remediation_priority is not None
            )
            report_findings.append(
                ReportFindingEntry(
                    finding_alias=f.finding_alias,
                    asset_alias=f.asset_alias,
                    finding_category=f.finding_category,
                    title=localize_text(_disp(f.title_sanitized), language)[:512] or f.finding_alias,
                    description=(localize_text(_disp(f.description_sanitized), language)[:4000] or None) if f.description_sanitized else None,
                    source_tool=f.source_tool,
                    source_rule=(f.source_rule or f.source_tool or "unspecified"),
                    affected_location=(f.real_affected_url if de_pseudonymize_for_owner else f.pseudonymized_affected_url),
                    scanner_severity=f.scanner_severity,
                    effective_severity=f.effective_severity,
                    severity_source=f.severity_source,
                    verification_status=f.verification_status,
                    is_api_context=f.is_api_context,
                    enrichment_references=tuple(
                        _to_report_enrichment(eref_by_alias[er])
                        for er in f.enrichment_ref_aliases
                        if er in eref_by_alias
                    ),
                    evidence_entries=ev_entries,
                    accepted_analysis_claims=acc_analysis,
                    accepted_precondition_claims=acc_precond,
                    accepted_impact_claims=acc_impact,
                    accepted_remediation_claims=acc_remed,
                    accepted_priority_claims=acc_prio,
                    preconditions_status=_resolve_obligation_section_status(
                        section_claims=acc_precond,
                        finding_category=f.finding_category,
                        has_evidence=bool(ev_entries),
                        finding_claims=f_claims,
                    ),  # type: ignore[arg-type]
                    impact_status=_resolve_obligation_section_status(
                        section_claims=acc_impact,
                        finding_category=f.finding_category,
                        has_evidence=bool(ev_entries),
                        finding_claims=f_claims,
                    ),  # type: ignore[arg-type]
                    remediation_status=_resolve_obligation_section_status(
                        section_claims=acc_remed or acc_prio,
                        finding_category=f.finding_category,
                        has_evidence=bool(ev_entries),
                        finding_claims=f_claims,
                    ),  # type: ignore[arg-type]
                )
            )

        dedup_analysis_claims = _deduplicate_claims(
            [c for f in report_findings for c in f.accepted_analysis_claims],
            language=language,
        )
        dedup_impact_claims = _deduplicate_claims(
            [c for f in report_findings for c in f.accepted_impact_claims],
            language=language,
        )
        dedup_risk_claims = _deduplicate_claims(
            [c for f in report_findings for c in f.accepted_precondition_claims],
            language=language,
        )

        charts = build_charts_bundle(
            stats=inp.computed_statistics,
            assets=inp.assets,
            tool_executions=inp.tool_executions,
            coverage_details=cov,
            language=language,
            scan_mode=inp.scan_mode,
        )

        # Clean, fluent, localized Executive Summary built strictly from verified snapshot facts
        # (ZERO internal schema identifiers like SCAN_01 / tool_executions / computed_statistics / waf_present!)
        stats = inp.computed_statistics
        is_ar = language == "ar"
        target_disp = inp.target_domain_real if de_pseudonymize_for_owner else inp.target_domain_alias
        recorded_tools = ", ".join(t.tool_name for t in inp.tool_executions) or ("—" if is_ar else "None")
        top_titles = list(dict.fromkeys(rf.title for rf in report_findings[:5]))
        sev_parts_ar = [
            f"{cnt} {label_severity(sev_k, 'ar')}"
            for sev_k, cnt in (
                ("critical", stats.severity_counts.critical),
                ("high", stats.severity_counts.high),
                ("medium", stats.severity_counts.medium),
                ("low", stats.severity_counts.low),
                ("informational", stats.severity_counts.informational),
                ("unknown", stats.severity_counts.unknown),
            )
            if cnt > 0
        ]
        sev_parts_en = [
            f"{cnt} {sev_k.capitalize()}"
            for sev_k, cnt in (
                ("critical", stats.severity_counts.critical),
                ("high", stats.severity_counts.high),
                ("medium", stats.severity_counts.medium),
                ("low", stats.severity_counts.low),
                ("informational", stats.severity_counts.informational),
                ("unknown", stats.severity_counts.unknown),
            )
            if cnt > 0
        ]
        owasp_tags = list(
            dict.fromkeys(
                tag
                for rf in report_findings
                for er in rf.enrichment_references
                for tag in (*er.owasp_2025_categories, *er.owasp_2021_categories)
            )
        )
        is_independent = inp.scan_mode == "independent"
        if is_independent:
            exec_opening = (
                f"شمل الفحص المستقل (الأداة: {recorded_tools}) للهدف ({target_disp}) اكتشاف {len(inp.assets)} أصول ضمن النطاق، ارتبطت نتائج أمنية بـ {assets_with_findings} منها فقط، "
                f"بإجمالي {len(inp.findings)} نتيجة أمنية فريدة تنتمي إلى {distinct_issue_types} نوع مشكلة أمنية مميز "
                f"(ثغرات: {stats.vulnerability_count}، اكتشافات تقنية: {stats.technology_detection_count}، معلوماتية: {stats.informational_count})."
                if is_ar
                else f"Independent single-tool assessment ({recorded_tools}) of {target_disp} observed {len(inp.assets)} in-scope asset(s), with security findings on {assets_with_findings} asset(s): "
                f"{len(inp.findings)} unique finding instance(s) across {distinct_issue_types} distinct issue type(s) "
                f"(vulnerabilities: {stats.vulnerability_count}, technology detections: {stats.technology_detection_count}, informational: {stats.informational_count})."
            )
        else:
            exec_opening = (
                f"شمل الفحص المتسلسل للهدف ({target_disp}) اكتشاف {len(inp.assets)} أصول ضمن النطاق، ارتبطت نتائج أمنية بـ {assets_with_findings} منها فقط، "
                f"بإجمالي {len(inp.findings)} نتيجة أمنية فريدة تنتمي إلى {distinct_issue_types} نوع مشكلة أمنية مميز "
                f"(ثغرات: {stats.vulnerability_count}، اكتشافات تقنية: {stats.technology_detection_count}، معلوماتية: {stats.informational_count})."
                if is_ar
                else f"Sequential assessment of {target_disp} discovered {len(inp.assets)} in-scope asset(s), with security findings observed on {assets_with_findings} asset(s): "
                f"{len(inp.findings)} unique finding instance(s) across {distinct_issue_types} distinct issue type(s) "
                f"(vulnerabilities: {stats.vulnerability_count}, technology detections: {stats.technology_detection_count}, informational: {stats.informational_count})."
            )
        exec_points: List[str] = [exec_opening]
        if sev_parts_ar and top_titles:
            exec_points.append(
                (
                    f"توزعت النتائج حسب شدة أداة الفحص إلى ({'، '.join(sev_parts_ar)})، وتتركز أبرز المشكلات المرصودة حول: {'؛ '.join(top_titles)}. "
                    "وتُصنف هذه الملاحظات كرصد فحص خارجي آلي يتطلب تحققًا يدويًا ولا يُعد بحد ذاته تأكيدًا لاستغلال فعلي."
                    if is_ar
                    else f"Scanner-reported severity breakdown: {', '.join(sev_parts_en)}, centered on: {'; '.join(top_titles)}. "
                    "These remain automated external scanner observations requiring manual verification rather than confirmed exploitable vulnerabilities."
                )
            )
        if stats.vulnerability_count > 0:
            owasp_ar = f" مع ربطها مرجعيًا بتصنيفات OWASP ({'، '.join(owasp_tags)})" if owasp_tags else ""
            owasp_en = f" with verified OWASP taxonomy mapping ({', '.join(owasp_tags)})" if owasp_tags else ""
            exec_points.append(
                (
                    f"تغطية درجات CVSS الرسمية للثغرات: {stats.vulnerabilities_with_verified_cvss_count}/{stats.vulnerability_count} "
                    f"({stats.cvss_coverage_percentage:.1f}%){owasp_ar}؛ وتبقى درجات CVSS المفقودة غير متوفرة دون اختلاق أو تحويل إلى 0.0."
                    if is_ar
                    else f"Official CVSS coverage across vulnerabilities: {stats.vulnerabilities_with_verified_cvss_count}/{stats.vulnerability_count} "
                    f"({stats.cvss_coverage_percentage:.1f}%){owasp_en}; unavailable CVSS scores are preserved as unavailable and never coerced to 0.0."
                )
            )
        else:
            exec_points.append(
                "لا توجد ثغرات مصنفة لحساب تغطية درجات CVSS الرسمية."
                if is_ar
                else "No vulnerability findings to evaluate official CVSS coverage."
            )

        tool_coverage_disclosure: Optional[str] = None
        if not inp.tool_executions:
            tool_coverage_disclosure = (
                "لم تتوفر سجلات تنفيذ أدوات في لقطة الفحص للتحقق من تغطية الأدوات."
                if is_ar
                else "No tool execution records were present in the scan snapshot to verify tool coverage."
            )
        elif is_independent:
            tool_coverage_disclosure = (
                f"نطاق الفحص المستقل: نُفّذ هذا الفحص في وضع مستقل لأداة واحدة ({recorded_tools}) دون تشغيل مراحل الاستطلاع أو أدوات السلسلة المتسلسلة الأخرى؛ "
                "لذا تقتصر التغطية الأمنية المثبتة في هذا التقرير على نطاق هذه الأداة فقط."
                if is_ar
                else f"Independent scan scope: This session executed in independent single-tool mode ({recorded_tools}) without running sequential multi-stage discovery or other scanners; "
                "verified security coverage in this report is intentionally bounded to this standalone tool only."
            )
            exec_points.append(tool_coverage_disclosure)
        elif len(inp.tool_executions) == 1:
            tool_coverage_disclosure = (
                f"سجل تنفيذ الأدوات في لقطة الفحص يوثّق تشغيل أداة واحدة فقط ({recorded_tools})، ولا تتوفر سجلات تنفيذ لأدوات المراحل الأخرى في سلسلة الفحص؛ "
                "لذا تقتصر تغطية الفحص المثبتة في هذا التقرير على الأداة المسجلة فقط."
                if is_ar
                else f"The scan snapshot records execution telemetry for only 1 tool ({recorded_tools}); execution records for upstream pipeline stages are absent, "
                "so verified tool coverage is strictly limited to the recorded tool(s)."
            )
            exec_points.append(tool_coverage_disclosure)

        # Honest translation disclosure if any displayed claim could not be deterministically localized offline
        displayed_claims = (
            *dedup_analysis_claims,
            *dedup_impact_claims,
            *dedup_risk_claims,
            *dedup_priorities,
            *dedup_recommendations,
        )
        preserved_en_count = sum(1 for cl in displayed_claims if cl.translation_status == "original_preserved")
        translation_disclosure: Optional[str] = None
        if is_ar and preserved_en_count > 0:
            translation_disclosure = (
                f"ملاحظة اللغة: تم تعريب العناوين والملخصات والقيود والأنماط التحليلية الموثقة حتميًا دون استدعاء خارجي، "
                f"فيما أُبقي على {preserved_en_count} ادعاء تحليلي نصي حر بصياغته الأصلية المعتمدة حفاظًا على دقة المعنى وبصمة التحقق (ValidationBindingProof) دون ترجمة مختلقة."
            )

        prov_label = (
            f"تحليل ذكي متحقق منه (اختبار اصطناعي معزول — {meta.provider_name} / {meta.model_name} — غير إنتاجي)"
            if (is_ar and elig.contains_fake_provider_output)
            else (
                f"AI-Assisted Validated Analysis (Isolated Synthetic — {meta.provider_name} / {meta.model_name} — Non-Production)"
                if elig.contains_fake_provider_output
                else (
                    f"تحليل أمني مدعوم بالذكاء الاصطناعي ومتحقق منه ({meta.provider_name} / {meta.model_name})"
                    if is_ar
                    else f"AI-Assisted Validated Security Analysis ({meta.provider_name} / {meta.model_name})"
                )
            )
        )

        provenance = ReportProvenanceBlock(
            report_origin="ai_assisted_validated",
            is_ai_assisted=True,
            provenance_label=prov_label,
            execution_environment=execution_environment,
            operational_production_eligible=elig.operational_production_eligible,
            analysis_id=meta.analysis_id,
            provider_name=meta.provider_name,
            requested_model_id=meta.model_name,
            actual_model_id=meta.model_name,
            provider_provenance_summary=elig.provider_provenance_summary,
            contains_fake_provider_output=elig.contains_fake_provider_output,
            analysis_status=meta.status,
            validation_status=meta.validation_status,
            coverage_status=meta.coverage_status,
            analysis_content_hash=elig.verified_content_hash,
            binding_proof_validation_id=binding_proof.validation_id,
            binding_proof_verified=True,
            reference_snapshot_digest=snapshot.snapshot_hash,
            input_fingerprint=inp.input_fingerprint,
            versions=meta.versions,
            reporting_engine_version=REPORTING_ENGINE_VERSION,
            template_version=REPORT_TEMPLATE_VERSION,
            stale_enrichment_notice=stale_enrichment_notice,
            generated_at=ts,
        )

        title = (
            ("التقرير الأمني التنفيذي — YemScan ISAE" if audience == "executive" else "التقرير الأمني التقني التفصيلي — YemScan ISAE")
            if is_ar
            else ("Executive Security Report — YemScan ISAE" if audience == "executive" else "Technical Security Report — YemScan ISAE")
        )
        policy_note = (
            f"سياسة عرض الملخص التنفيذي: تُعرض أهم {executive_top_findings_limit} نتائج كحد أقصى مرتّبةً حسب الفئة والشدة وCVSS الموثقة؛ "
            "ويحتوي التقرير التقني على جميع النتائج المكتشفة بالكامل دون إسقاط."
            if is_ar
            else f"Executive Top-N Policy: Displays up to top {executive_top_findings_limit} findings ordered by category, severity, and verified CVSS; "
            "the Technical Report contains ALL in-scope findings without omission."
        )

        kb_citations = _resolve_knowledge_citations(analysis_output.claims, inp, pkb_registry, skb_registry)

        # Semantically group & deduplicate all limitations into 3 clean tiers:
        #   1) scan_wide_limitations (concise, zero 59-item repetition!)
        #   2) finding_specific_limitations
        #   3) batch_scoped_notes (never promoted to scan-wide!)
        scan_wide_map: Dict[str, str] = {}
        finding_spec_map: Dict[str, str] = {}
        batch_scoped_map: Dict[str, str] = {}
        batch_assets_collected: List[str] = []

        def _ingest_lim(raw_text: str, *, from_finding_claim: bool = False) -> None:
            if not raw_text or not raw_text.strip():
                return
            clean_text = _disp(raw_text)
            scope, key, loc_msg = classify_and_localize_limitation(clean_text, language)
            if scope == "scan_wide" and from_finding_claim and key.startswith("other:"):
                scope = "finding_specific"
            if scope == "batch_scoped":
                for a_tok in re.findall(r"\bA_\d{4,}\b", clean_text):
                    if a_tok not in batch_assets_collected:
                        batch_assets_collected.append(a_tok)
                batch_scoped_map.setdefault(key, loc_msg)
            elif scope == "finding_specific":
                finding_spec_map.setdefault(key, loc_msg)
            else:
                scan_wide_map.setdefault(key, loc_msg)

        for dl in inp.data_limitations:
            _ingest_lim(dl.detail)
        for raw_lim in analysis_output.analysis_limitations:
            _ingest_lim(raw_lim)
        for raw_unc in analysis_output.uncertainties_summary:
            _ingest_lim(raw_unc)
        for raw_miss in analysis_output.missing_information:
            _ingest_lim(raw_miss)
        for c in analysis_output.claims:
            is_finding_claim = any(s.startswith("F_") for s in c.subject_refs)
            for c_lim in c.limitations:
                _ingest_lim(c_lim, from_finding_claim=is_finding_claim)

        # Consolidate all batch-scoped asset evidence notes into a single clear note listing every referenced asset
        if "batch_scoped_no_evidence_for_assets" in batch_scoped_map and batch_assets_collected:
            sorted_ba = sorted(dict.fromkeys(batch_assets_collected))
            if is_ar:
                batch_scoped_map["batch_scoped_no_evidence_for_assets"] = (
                    f"ملاحظة خاصة بدفعة الجرد: لم ترتبط مقتطفات أدلة مباشرة (EV_*) بالأصول غير المصابة بنتائج ({'، '.join(sorted_ba)}) ضمن دفعة الجرد؛ "
                    "وتخص هذه الملاحظة تلك الدفعة فقط ولا تعني غياب الأدلة على مستوى الفحص الكامل."
                )
            else:
                batch_scoped_map["batch_scoped_no_evidence_for_assets"] = (
                    f"Batch-scoped note: No direct evidence excerpts (EV_*) were attached to non-finding assets ({', '.join(sorted_ba)}) within the inventory batch; "
                    "this applies strictly to that batch and does not imply absence of evidence across the full scan."
                )

        scan_wide_lims = tuple(scan_wide_map.values())
        finding_spec_lims = tuple(finding_spec_map.values())
        batch_notes = tuple(batch_scoped_map.values())

        localized_data_lims = tuple(
            dl.model_copy(update={"detail": classify_and_localize_limitation(_disp(dl.detail), language)[2]})
            for dl in inp.data_limitations
        )

        # Preserve deduplicated legacy tuple fields for JSON/test compatibility
        dedup_unc = tuple(
            dict.fromkeys(
                classify_and_localize_limitation(_disp(u), language)[2]
                for u in analysis_output.uncertainties_summary
                if u and u.strip()
            )
        )
        dedup_miss = tuple(
            dict.fromkeys(
                classify_and_localize_limitation(_disp(m), language)[2]
                for m in analysis_output.missing_information
                if m and m.strip()
            )
        )

        return ReportDocument(
            report_id=report_id or str(uuid.uuid4()),
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            audience=audience,
            language=language,
            title=title,
            target_display=target_disp,
            scan_mode=inp.scan_mode,
            scan_status=inp.scan_status,
            raw_observation_count=stats.total_observations,
            unique_finding_count=len(report_findings),
            distinct_issue_type_count=distinct_issue_types,
            assets_with_findings_count=assets_with_findings,
            computed_statistics=stats,
            tool_executions=tuple(inp.tool_executions),
            tool_coverage_disclosure=tool_coverage_disclosure,
            translation_disclosure=translation_disclosure,
            charts=charts,
            assets=report_assets,
            findings=tuple(report_findings),
            executive_top_findings_limit=executive_top_findings_limit,
            executive_top_findings_policy_note=policy_note,
            executive_summary_points=tuple(exec_points),
            scan_level_claims=dedup_scan_claims,
            dedup_analysis_claims=dedup_analysis_claims,
            dedup_impact_claims=dedup_impact_claims,
            dedup_risk_claims=dedup_risk_claims,
            remediation_priorities=dedup_priorities,
            key_recommendations=dedup_recommendations,
            knowledge_citations=kb_citations,
            data_limitations=localized_data_lims,
            scan_wide_limitations=scan_wide_lims,
            finding_specific_limitations=finding_spec_lims,
            batch_scoped_notes=batch_notes,
            uncertainties_summary=dedup_unc,
            missing_information=dedup_miss,
            analysis_limitations=scan_wide_lims,
            zero_findings_security_disclaimer=_zero_findings_disclaimer(meta.coverage_status, language),
            provenance=provenance,
        )

    def build_deterministic_report(
        self,
        *,
        access: AccessContext,
        snapshot: DeepImmutableSnapshot,
        audience: ReportAudience,
        explicit_non_ai_request: bool = False,
        language: ReportLanguage = "ar",
        execution_environment: ReportExecutionEnv = "isolated_dev_test",
        allow_live_runtime_reporting: bool = False,
        de_pseudonymize_for_owner: bool = False,
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
        report_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> ReportDocument:
        """
        Builds a strictly Non-AI deterministic report (`report_origin = 'deterministic_rule_engine'`).
        Requires `explicit_non_ai_request=True` — NEVER invoked automatically on AI failure!
        """
        if explicit_non_ai_request is not True:
            raise ContractViolationError(
                "EXPLICIT_NON_AI_REQUEST_REQUIRED: Deterministic Non-AI report requires explicit_non_ai_request=True "
                "and must NEVER be used as an automatic AI fallback."
            )
        ts = now if now is not None else datetime.now(timezone.utc)
        det = self._det_svc.generate_summary(
            snapshot=snapshot,
            access=access,
            explicit_non_ai_request=True,
            now=ts,
        )
        inp = snapshot.analysis_input
        if inp.owner_id != access.owner_id or inp.scan_id != access.scan_id:
            raise CrossTenantViolationError("AccessContext does not match snapshot owner_id/scan_id.")

        depseudo_pairs = _build_local_depseudonymize_map(inp) if de_pseudonymize_for_owner else ()

        def _disp(text: str) -> str:
            safe_red = self._redactor.redact_text(text).redacted_text
            return _apply_local_depseudo(safe_red, depseudo_pairs) if depseudo_pairs else safe_red

        ev_by_alias = {
            e.evidence_alias: _to_report_evidence(e, self._redactor, depseudo_pairs)
            for e in inp.evidence_records
        }
        eref_by_alias = {r.enrichment_ref_alias: r for r in inp.enrichment_references}

        report_assets = tuple(
            ReportAssetEntry(
                asset_alias=a.asset_alias,
                asset_type=a.asset_type,
                display_value=(a.real_value if de_pseudonymize_for_owner else a.pseudonymized_value),
                scope_status=a.scope_status,
                is_api=a.is_api,
                open_ports=tuple(a.open_ports),
                status_code=a.status_code,
                webserver=a.webserver,
                technologies=tuple(a.technologies),
                is_swagger_or_doc=a.is_swagger_or_doc,
            )
            for a in inp.assets
        )

        sorted_findings = _sort_findings(inp.findings, eref_by_alias)
        distinct_issue_types_det = _compute_distinct_issue_types(sorted_findings)
        assets_with_findings_det = len({f.asset_alias for f in sorted_findings})
        report_findings = tuple(
            ReportFindingEntry(
                finding_alias=f.finding_alias,
                asset_alias=f.asset_alias,
                finding_category=f.finding_category,
                title=localize_text(_disp(f.title_sanitized), language)[:512] or f.finding_alias,
                description=(localize_text(_disp(f.description_sanitized), language)[:4000] or None) if f.description_sanitized else None,
                source_tool=f.source_tool,
                source_rule=(f.source_rule or f.source_tool or "unspecified"),
                affected_location=(f.real_affected_url if de_pseudonymize_for_owner else f.pseudonymized_affected_url),
                scanner_severity=f.scanner_severity,
                effective_severity=f.effective_severity,
                severity_source=f.severity_source,
                verification_status=f.verification_status,
                is_api_context=f.is_api_context,
                enrichment_references=tuple(
                    _to_report_enrichment(eref_by_alias[er])
                    for er in f.enrichment_ref_aliases
                    if er in eref_by_alias
                ),
                evidence_entries=tuple(
                    ev_by_alias[ea] for ea in f.evidence_aliases if ea in ev_by_alias
                ),
                preconditions_status="not_applicable" if f.finding_category != "vulnerability" else "not_analyzed",
                impact_status="not_applicable" if f.finding_category != "vulnerability" else "not_analyzed",
                remediation_status="not_applicable" if f.finding_category != "vulnerability" else "not_analyzed",
            )
            for f in sorted_findings
        )

        charts = build_charts_bundle(
            stats=det.computed_statistics,
            assets=inp.assets,
            tool_executions=det.tool_executions,
            coverage_details=None,
            language=language,
            scan_mode=inp.scan_mode,
        )
        is_ar = language == "ar"
        is_det_independent = inp.scan_mode == "independent"
        det_tools_label = ", ".join(t.tool_name for t in det.tool_executions) or ("—" if is_ar else "None")
        stats = det.computed_statistics
        det_mode_line = (
            (
                f"وضع الفحص: فحص مستقل لأداة واحدة ({det_tools_label})؛ تقتصر التغطية على نطاق هذه الأداة فقط دون مراحل السلسلة المتسلسلة."
                if is_det_independent
                else "وضع الفحص: فحص متسلسل متعدد المراحل (Sequential Pipeline)."
            )
            if is_ar
            else (
                f"Scan mode: Independent single-tool scan ({det_tools_label}); coverage is intentionally bounded to this standalone tool rather than a multi-stage sequential pipeline."
                if is_det_independent
                else "Scan mode: Multi-stage Sequential Pipeline."
            )
        )
        exec_points = (
            (
                "تقرير حتمي غير مدعوم بالذكاء الاصطناعي (Non-AI — deterministic_rule_engine): يعرض الحقائق المرصودة والإثراء المرجعي والإحصائيات النظامية فقط.",
                det_mode_line,
                f"إجمالي الأصول المكتشفة: {det.total_assets_observed} | إجمالي النتائج الفريدة: {det.unique_finding_count} "
                f"(ثغرات: {stats.vulnerability_count}، اكتشافات تقنية: {stats.technology_detection_count}، معلوماتية: {stats.informational_count}).",
            )
            if is_ar
            else (
                "Non-AI Deterministic Security Report (deterministic_rule_engine): presents observed facts, verified references, and system-computed statistics only.",
                det_mode_line,
                f"Total discovered assets: {det.total_assets_observed} | Unique findings: {det.unique_finding_count} "
                f"(vulnerabilities: {stats.vulnerability_count}, technology detections: {stats.technology_detection_count}, informational: {stats.informational_count}).",
            )
        )

        provenance = ReportProvenanceBlock(
            report_origin="deterministic_rule_engine",
            is_ai_assisted=False,
            provenance_label=(
                "ملخص أمني حتمي غير مدعوم بالذكاء الاصطناعي (Non-AI — deterministic_rule_engine)"
                if is_ar
                else "YemScan Deterministic Security Report (Non-AI — deterministic_rule_engine)"
            ),
            execution_environment=execution_environment,
            operational_production_eligible=bool(allow_live_runtime_reporting and execution_environment == "production"),
            analysis_id=None,
            provider_name=None,
            requested_model_id=None,
            actual_model_id=None,
            provider_provenance_summary=(),
            contains_fake_provider_output=False,
            analysis_status=None,
            validation_status=None,
            coverage_status=det.scan_coverage_classification,
            analysis_content_hash=None,
            binding_proof_validation_id=None,
            binding_proof_verified=False,
            reference_snapshot_digest=snapshot.snapshot_hash,
            input_fingerprint=inp.input_fingerprint,
            versions=None,
            reporting_engine_version=REPORTING_ENGINE_VERSION,
            template_version=REPORT_TEMPLATE_VERSION,
            stale_enrichment_notice=None,
            generated_at=ts,
        )

        target_disp = inp.target_domain_real if de_pseudonymize_for_owner else inp.target_domain_alias
        title = (
            ("التقرير الأمني التنفيذي الحتمي (Non-AI) — YemScan" if audience == "executive" else "التقرير الأمني التقني الحتمي (Non-AI) — YemScan")
            if is_ar
            else ("Deterministic Executive Security Report (Non-AI) — YemScan" if audience == "executive" else "Deterministic Technical Security Report (Non-AI) — YemScan")
        )
        policy_note = (
            f"سياسة عرض الملخص التنفيذي الحتمي: تُعرض أهم {executive_top_findings_limit} نتائج كحد أقصى مرتّبةً نظاميًا؛ "
            "ويحتوي التقرير التقني على جميع النتائج بالكامل دون استنتاجات ذكاء اصطناعي."
            if is_ar
            else f"Deterministic Executive Top-N Policy: Displays up to top {executive_top_findings_limit} findings; "
            "Technical Report lists ALL in-scope findings with zero AI-generated claims."
        )

        return ReportDocument(
            report_id=report_id or str(uuid.uuid4()),
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            audience=audience,
            language=language,
            title=title,
            target_display=target_disp,
            scan_mode=inp.scan_mode,
            scan_status=inp.scan_status,
            raw_observation_count=det.raw_observation_count,
            unique_finding_count=det.unique_finding_count,
            distinct_issue_type_count=distinct_issue_types_det,
            assets_with_findings_count=assets_with_findings_det,
            computed_statistics=stats,
            tool_executions=det.tool_executions,
            tool_coverage_disclosure=(
                (
                    f"نطاق الفحص المستقل: تم تنفيذ أداة مستقلة واحدة ({det_tools_label}) دون تشغيل مراحل سلسلة الفحص المتسلسل."
                    if is_ar
                    else f"Independent scan scope: Executed single standalone tool ({det_tools_label}) without sequential pipeline stages."
                )
                if (is_det_independent and len(det.tool_executions) >= 1)
                else (
                    (
                        f"سجل تنفيذ الأدوات في اللقطة يوثّق {len(det.tool_executions)} أداة فقط."
                        if is_ar
                        else f"Snapshot records execution telemetry for {len(det.tool_executions)} tool(s) only."
                    )
                    if len(det.tool_executions) <= 1
                    else None
                )
            ),
            charts=charts,
            assets=report_assets,
            findings=report_findings,
            executive_top_findings_limit=executive_top_findings_limit,
            executive_top_findings_policy_note=policy_note,
            executive_summary_points=exec_points,
            scan_level_claims=(),
            remediation_priorities=(),
            key_recommendations=(),
            knowledge_citations=(),
            data_limitations=tuple(
                dl.model_copy(update={"detail": classify_and_localize_limitation(_disp(dl.detail), language)[2]})
                for dl in det.data_limitations
            ),
            scan_wide_limitations=(
                ("يعتمد هذا التقرير الحتمي على الحقائق المرصودة والإثراء المرجعي فقط دون استنتاجات ذكاء اصطناعي.",)
                if is_ar
                else ("This deterministic report relies solely on observed scan facts and verified enrichment references without AI synthesis.",)
            ),
            uncertainties_summary=(),
            missing_information=(
                ("لم يُنفذ تحليل ذكاء اصطناعي في هذا التقرير الحتمي (Non-AI).",)
                if is_ar
                else ("No AI security analysis was executed for this deterministic Non-AI report.",)
            ),
            analysis_limitations=(
                ("يعتمد هذا التقرير على الحقائق المرصودة والإثراء المرجعي فقط دون استنتاجات تحليلية إضافية.",)
                if is_ar
                else ("This report relies solely on observed scan facts and verified enrichment references without AI synthesis.",)
            ),
            zero_findings_security_disclaimer=_zero_findings_disclaimer(det.scan_coverage_classification, language),
            provenance=provenance,
        )
