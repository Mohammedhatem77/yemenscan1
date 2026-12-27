"""
Reference-Based Vulnerability Normalization & Classification Engine for YemenScan.

POLICY: Official Reference Data First —
  - ZERO Local CVSS Base Score Calculation or Default CVSS Values.
  - ZERO Custom Risk/Priority Formulas (no P1-P5, no arbitrary risk weights).
  - ZERO Hardcoded Offline CISA KEV Fallbacks.
  - ZERO Prose Regex CWE Guessing or Forced CWE Parent-Child OWASP Traversal.
  - Strict Separation of Scanner-Reported Metadata vs Official Reference Data.

Authoritative Reference Standards:
  - CVE / NVD:  NIST NVD API v2.0 + MITRE CVE Services v5 (via PostgreSQL catalog)
  - CVSS:       Published FIRST v2.0/v3.0/v3.1/v4.0 assessments ONLY
  - CWE:        MITRE CWE v4.21 (structured scanner/official NVD/Wapiti module mapping ONLY)
  - OWASP Web:  OWASP Top 10:2025 (primary) + OWASP Top 10:2021 (historical)
  - OWASP API:  OWASP API Security Top 10:2023 (applied ONLY on API context)
  - EPSS:       FIRST.org EPSS (authentic verified PostgreSQL records ONLY)
  - KEV:        CISA KEV official PostgreSQL mirror (tri-state True / False / None)
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.cvss_validator import (
    normalize_scanner_severity,
    normalize_wapiti_level,
    resolve_effective_severity,
    select_preferred_cvss_assessment,
    validate_cvss_vector,
    validate_scanner_published_cvss,
)
from core.cwe_owasp_kb import (
    CWE_CATALOG,
    NUCLEI_DAST_CWE_REVIEW_NOTES,
    WAPITI_CWE_REVIEW_NOTES,
    assess_api_context,
    classify_csp_evidence_violations,
    detect_api_context,
    evaluate_cwe_mapping_policy,
    evaluate_official_cwe_definition_review,
    extract_http_response_context,
    get_cwe_metadata,
    is_nvd_cwe_placeholder,
    match_nuclei_dast_verified_cwe,
    match_wapiti_official_cwe,
    normalize_cwe_id,
    resolve_evidence_based_owasp,
    resolve_owasp_for_cwes,
)

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_CWE_TOKEN_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)


# ==============================================================================
# Fingerprint & Deduplication Engine
# ==============================================================================
def generate_finding_fingerprint(
    affected_url: str,
    title: str,
    cwe_id: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> str:
    """
    Generates a deterministic SHA-256 fingerprint for vulnerability deduplication.
    Normalizes the URL (stripping query parameter values while preserving keys).
    """
    parsed = urlparse(affected_url or "")
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")

    norm_query = ""
    if parsed.query:
        keys = sorted(set(k.split("=")[0].lower() for k in parsed.query.split("&") if k))
        norm_query = "?" + "&".join(keys)

    canonical_target = f"{scheme}://{netloc}{path}{norm_query}"
    signature = f"{canonical_target}|{cve_id or ''}|{cwe_id or ''}|{title.strip().lower()}"

    return hashlib.sha256(signature.encode("utf-8")).hexdigest()


# ==============================================================================
# Strict Structured Extraction Helpers (ZERO Prose Scraping / Guessing)
# ==============================================================================
def _split_multi_values(val: Any) -> List[str]:
    if isinstance(val, list):
        out: List[str] = []
        for item in val:
            out.extend(_split_multi_values(item))
        return out
    if isinstance(val, str):
        return [p.strip() for p in val.split(",") if p.strip()]
    return []


def _get_classification_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts classification dict whether nested inside `info` or at root level."""
    root_c = data.get("classification")
    if isinstance(root_c, dict):
        return root_c
    info = data.get("info")
    if isinstance(info, dict) and isinstance(info.get("classification"), dict):
        return info["classification"]
    return {}


def _extract_cves(data: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """
    Extracts validated CVE-YYYY-NNNN identifiers STRICTLY from structured fields
    and deterministic rule/template IDs — NEVER scraping free-text descriptions
    or narrative titles where comparative mentions ('unlike CVE-...') could
    produce false attribution.
    """
    candidates: List[str] = []
    for k in ("cve_ids", "cve_id", "cve", "cve-id"):
        candidates.extend(_split_multi_values(data.get(k)))

    classif = _get_classification_dict(data)
    for k in ("cve-id", "cve_id"):
        candidates.extend(_split_multi_values(classif.get(k)))

    cves: List[str] = []
    for item in candidates:
        for m in _CVE_RE.findall(str(item)):
            norm = m.upper()
            if norm not in cves:
                cves.append(norm)

    if not cves:
        # Check deterministic template/rule identifier fields ONLY (never description prose)
        for k in ("id", "template_id", "source_rule"):
            val = str(data.get(k) or "").strip()
            for m in _CVE_RE.findall(val):
                norm = m.upper()
                if norm not in cves:
                    cves.append(norm)

    if not cves:
        # Allow title ONLY if it explicitly starts with a CVE identifier (e.g. "CVE-2024-3400 ...")
        title_str = str(data.get("title") or data.get("name") or "").strip()
        m_lead = re.match(r"^(CVE-\d{4}-\d{4,7})\b", title_str, re.IGNORECASE)
        if m_lead:
            cves.append(m_lead.group(1).upper())

    return (cves[0] if cves else None), cves


def classify_finding_category(
    title: Optional[str] = None,
    source_rule: Optional[str] = None,
    scanner_severity: Optional[str] = None,
    tags: Optional[List[str]] = None,
    cve_id: Optional[str] = None,
    cwe_id: Optional[str] = None,
) -> str:
    """
    Deterministically classifies an observation into one of three categories so
    WAF/technology/banner detections are never silently counted as active security
    vulnerabilities in dashboards, APIs, or executive reports:
      - 'vulnerability'        : confirmed CVE, actionable CWE, or security weakness finding
      - 'technology_detection' : WAF, reverse proxy, framework/server fingerprint, banner,
                                 robots.txt/security.txt/metafile discovery without CVE/CWE
      - 'informational'        : other INFORMATIONAL observations without CVE/CWE
    """
    if str(title or "").strip().lower().startswith("wapiti anomaly:"):
        return "informational"
    if cve_id:
        return "vulnerability"

    t_low = str(title or "").strip().lower()
    r_low = str(source_rule or "").strip().lower()
    sev_up = str(scanner_severity or "").strip().upper()
    tag_set = {str(t or "").strip().lower() for t in (tags or []) if str(t or "").strip()}

    tech_title_markers = (
        "web application firewall",
        "waf protection detected",
        "cloudflare waf",
        "reverse proxy shield",
        "waf-detect",
        "waf detect",
        "tech-detect",
        "fingerprint web server",
        "fingerprint web application",
        "webserver metafiles",
        "robots.txt",
        "security.txt",
        "humans.txt",
        "sitemap.xml",
        "dns-saas-service-detection",
        "nameserver-fingerprint",
        "tls-version",
        "ssl-issuer",
        "ssl-dns-names",
        "http-missing-security-headers" if False else "caa-fingerprint",
    )
    tech_tag_markers = {"waf", "tech", "tech-detect", "fingerprint", "detect", "discovery", "dns"}

    if not cwe_id:
        if any(m in t_low or m in r_low for m in tech_title_markers):
            return "technology_detection"
        if sev_up in ("INFO", "INFORMATIONAL") and (tag_set & tech_tag_markers):
            return "technology_detection"
        if (
            "http-missing-security-headers" in r_low
            or "missing security headers" in t_low
            or "misconfig" in tag_set
        ):
            return "vulnerability"
        if sev_up in ("INFO", "INFORMATIONAL"):
            return "informational"

    return "vulnerability"


def _extract_cwes(
    data: Dict[str, Any],
) -> Tuple[Optional[str], List[str], List[str], Optional[str], List[str]]:
    """
    Extracts validated MITRE CWE identifiers strictly from:
      1. Structured scanner classification fields (e.g. Nuclei info.classification.cwe-id).
      2. Official verified Wapiti 3.3.2 definition/module references (when source is Wapiti).

    Excludes NVD placeholders (NVD-CWE-noinfo / NVD-CWE-Other) into a separate list.
    NEVER performs fuzzy prose regex guessing; returns None/[] when unconfirmed.
    Returns: (primary_cwe, cwe_ids, placeholders, mapping_source, review_notes)
    """
    candidates: List[str] = []
    for k in ("scanner_cwe_ids", "cwe_ids", "cwe_id", "cwe", "cwe-id"):
        candidates.extend(_split_multi_values(data.get(k)))

    classif = _get_classification_dict(data)
    for k in ("cwe-id", "cwe_id"):
        candidates.extend(_split_multi_values(classif.get(k)))

    cwes: List[str] = []
    placeholders: List[str] = []
    mapping_source: Optional[str] = None
    review_notes: List[str] = list(data.get("cwe_review_notes") or [])

    for item in candidates:
        s = str(item or "").strip()
        if not s:
            continue
        if is_nvd_cwe_placeholder(s):
            if s not in placeholders:
                placeholders.append(s)
            continue
        # Accept strict CWE-NNN or numeric-only strings coming from explicit cwe_id fields
        norm = normalize_cwe_id(s)
        if not norm and s.isdigit() and 1 <= int(s) <= 99999:
            norm = f"CWE-{int(s)}"
        if norm and norm not in cwes:
            cwes.append(norm)

    source_str = str(data.get("source") or "").lower()
    sources_list = [str(s).lower() for s in (data.get("sources") or [])]
    is_wapiti = (
        "wapiti" in source_str
        or "wapiti" in sources_list
        or str(data.get("id") or "").startswith("WAP-")
        or bool(data.get("wapiti_category"))
    )
    src_ev = data.get("source_evidence") if isinstance(data.get("source_evidence"), dict) else {}
    mod_name = str(data.get("wapiti_module") or src_ev.get("module") or "")
    raw_refs = data.get("wapiti_references") or data.get("references")
    explicit_cat = str(data.get("wapiti_category") or data.get("source_rule") or "").strip()

    if cwes:
        raw_map_src = data.get("cwe_mapping_source")
        if is_wapiti and not str(raw_map_src or "").startswith("wapiti_"):
            wap_match = match_wapiti_official_cwe(
                vuln_category=explicit_cat,
                module_name=mod_name,
                raw_references=raw_refs,
            )
            if not wap_match and not explicit_cat and data.get("title"):
                wap_match = match_wapiti_official_cwe(
                    vuln_category=str(data.get("title") or ""),
                    module_name=mod_name,
                    raw_references=raw_refs,
                )
            cat_low = explicit_cat.lower()
            is_generic_wapiti_err = (
                cat_low in {
                    "internal server error",
                    "resource consumption",
                    "server error",
                    "http 500",
                    "anomaly",
                    "timeout",
                    "connection timeout",
                }
                or cat_low.startswith("internal server error")
                or cat_low.startswith("http 5")
            )
            if wap_match and wap_match.get("mapping_source"):
                mapping_source = wap_match["mapping_source"]
                for wn in (wap_match.get("cwe_review_notes") or []):
                    if wn and wn not in review_notes:
                        review_notes.append(wn)
            elif not is_generic_wapiti_err and any(c in WAPITI_CWE_REVIEW_NOTES for c in cwes):
                mapping_source = "wapiti_332_official_definition"
                for c in cwes:
                    wn = WAPITI_CWE_REVIEW_NOTES.get(c)
                    if wn and wn not in review_notes:
                        review_notes.append(wn)
            else:
                mapping_source = raw_map_src or "scanner_classification"
        elif raw_map_src == "nuclei_dast_verified_definition":
            mapping_source = raw_map_src
        else:
            mapping_source = raw_map_src or "scanner_classification"
        return cwes[0], cwes, placeholders, mapping_source, review_notes

    # Official Wapiti 3.3.2 verified definition/module mapping ONLY for Wapiti findings
    if is_wapiti:
        wap_match = match_wapiti_official_cwe(
            vuln_category=explicit_cat,
            module_name=mod_name,
            raw_references=raw_refs,
        )
        # Only fall back to `title` if NO explicit Wapiti category/source_rule was supplied
        if not wap_match and not explicit_cat and data.get("title"):
            wap_match = match_wapiti_official_cwe(
                vuln_category=str(data.get("title") or ""),
                module_name=mod_name,
                raw_references=raw_refs,
            )
        if wap_match and wap_match.get("cwe_ids"):
            w_cwes = list(wap_match["cwe_ids"])
            w_notes = list(wap_match.get("cwe_review_notes") or [])
            return w_cwes[0], w_cwes, placeholders, wap_match["mapping_source"], w_notes

    # Strict exact-template-id official Nuclei DAST mapping when YAML lacks classification.cwe-id
    is_nuclei = (
        "nuclei" in source_str
        or "nuclei" in sources_list
        or bool(data.get("template_id") or data.get("template-id"))
    )
    if is_nuclei and not is_wapiti:
        tid_cand = str(
            data.get("template_id")
            or data.get("template-id")
            or data.get("source_rule")
            or data.get("id")
            or ""
        ).strip()
        dast_match = match_nuclei_dast_verified_cwe(tid_cand)
        if dast_match and dast_match.get("cwe_ids"):
            d_cwes = list(dast_match["cwe_ids"])
            d_notes = list(dast_match.get("cwe_review_notes") or [])
            return d_cwes[0], d_cwes, placeholders, dast_match["mapping_source"], d_notes

    return None, [], placeholders, None, review_notes


def _extract_scanner_cvss_and_epss(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Preserves scanner-reported template CVSS/EPSS metadata strictly as non-authoritative
    scanner hints (`scanner_cvss_*` / `scanner_epss_*`). These values are NEVER treated
    as verified NIST NVD or FIRST EPSS reference metrics.
    """
    classif = _get_classification_dict(data)

    info_dict = data.get("info") if isinstance(data.get("info"), dict) else {}
    raw_score = data.get("scanner_cvss_score")
    if raw_score is None:
        raw_score = data.get("cvss_score") if data.get("cvss_score") is not None else data.get("cvss-score")
    if raw_score is None:
        raw_score = classif.get("cvss-score") if classif.get("cvss-score") is not None else classif.get("cvss_score")

    raw_vec = (
        data.get("scanner_cvss_vector")
        or data.get("cvss_vector")
        or data.get("cvss-metrics")
        or data.get("cvss_metrics")
        or classif.get("cvss-metrics")
        or classif.get("cvss_metrics")
        or classif.get("cvss-vector")
        or classif.get("cvss_vector")
    )
    scanner_sev_hint = (
        data.get("scanner_severity")
        or data.get("source_severity")
        or data.get("severity")
        or info_dict.get("severity")
    )
    tpl_cvss = validate_scanner_published_cvss(
        raw_score,
        raw_vec,
        template_id=data.get("template_id") or data.get("template-id") or (data.get("id") if "nuclei" in str(data.get("source") or "").lower() else None),
        template_path=data.get("template_path") or data.get("template-path"),
        template_source=data.get("template_source"),
        template_version=data.get("template_version") or data.get("templates_version"),
        templates_commit=data.get("templates_commit"),
        template_signed=data.get("template_signed"),
        scanner_severity=scanner_sev_hint,
        source=data.get("source") or data.get("tool"),
    )

    raw_epss = (
        data.get("scanner_epss_score")
        if data.get("scanner_epss_score") is not None
        else data.get("epss_score")
        if data.get("epss_score") is not None
        else data.get("epss-score")
        if data.get("epss-score") is not None
        else classif.get("epss-score")
        if classif.get("epss-score") is not None
        else classif.get("epss_score")
    )
    parsed_epss: Optional[float] = None
    if raw_epss is not None:
        try:
            v = round(float(raw_epss), 5)
            if 0.0 <= v <= 1.0:
                parsed_epss = v
        except (TypeError, ValueError):
            parsed_epss = None

    raw_perc = (
        data.get("scanner_epss_percentile")
        if data.get("scanner_epss_percentile") is not None
        else data.get("epss_percentile")
        if data.get("epss_percentile") is not None
        else data.get("epss-percentile")
        if data.get("epss-percentile") is not None
        else classif.get("epss-percentile")
        if classif.get("epss-percentile") is not None
        else classif.get("epss_percentile")
    )
    parsed_perc: Optional[float] = None
    if raw_perc is not None:
        try:
            p = round(float(raw_perc), 5)
            if 0.0 <= p <= 1.0:
                parsed_perc = p
        except (TypeError, ValueError):
            parsed_perc = None

    return {
        "scanner_cvss_score": tpl_cvss["scanner_cvss_score"],
        "scanner_cvss_vector": tpl_cvss["scanner_cvss_vector"],
        "scanner_cvss_version": tpl_cvss["scanner_cvss_version"],
        "scanner_cvss_source": tpl_cvss["scanner_cvss_source"],
        "scanner_cvss_reference_url": tpl_cvss["scanner_cvss_reference_url"],
        "scanner_cvss_trusted": tpl_cvss["scanner_cvss_trusted"],
        "scanner_cvss_display_eligible": tpl_cvss["scanner_cvss_display_eligible"],
        "scanner_cvss_validation_status": tpl_cvss["scanner_cvss_validation_status"],
        "scanner_cvss_notes": tpl_cvss["scanner_cvss_notes"],
        "template_id": tpl_cvss["template_id"],
        "template_version": tpl_cvss["template_version"],
        "scanner_epss_score": parsed_epss,
        "scanner_epss_percentile": parsed_perc,
    }


def _check_cisa_kev_db(
    cve_id: Optional[str],
    db=None,
) -> Tuple[Optional[bool], str, Optional[Dict[str, Any]]]:
    """
    Tri-state lookup against PostgreSQL `cisa_kev_entries` + `enrichment_sync_metadata`:
      - (True,  'VERIFIED',       meta) -> Active entry found in synced official CISA KEV mirror.
      - (False, 'VERIFIED',       None) -> Official CISA KEV mirror is synced and CVE is NOT listed.
      - (None,  'PENDING',        None) -> CISA KEV mirror has never been synced yet or DB unavailable.
      - (None,  'NOT_APPLICABLE', None) -> Finding has no CVE ID.

    ZERO hardcoded offline fallback entries.
    """
    if not cve_id:
        return None, "NOT_APPLICABLE", None

    if db is None:
        return None, "PENDING", None

    clean_cve = cve_id.strip().upper()
    try:
        from models import CISAKEVEntry, EnrichmentSyncMetadata

        kev_row = (
            db.query(CISAKEVEntry)
            .filter(CISAKEVEntry.cve_id == clean_cve, CISAKEVEntry.is_active.is_(True))
            .first()
        )
        if kev_row:
            return True, "VERIFIED", {
                "name": kev_row.vulnerability_name,
                "vendor": kev_row.vendor_project,
                "product": kev_row.product,
                "cwe": (kev_row.cwe_ids or [None])[0],
                "cwe_ids": kev_row.cwe_ids or [],
                "action": kev_row.required_action,
                "date_added": kev_row.date_added,
                "due_date": kev_row.due_date,
                "ransomware_use": kev_row.known_ransomware_campaign_use,
                "catalog_version": kev_row.catalog_version,
                "date_released": kev_row.date_released,
                "source_url": kev_row.source_url,
            }

        sync_meta = (
            db.query(EnrichmentSyncMetadata)
            .filter(EnrichmentSyncMetadata.source_name == "cisa_kev")
            .first()
        )
        has_synced_mirror = bool(
            (sync_meta and sync_meta.last_successful_sync is not None)
            or db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(True)).first() is not None
        )
        if has_synced_mirror:
            return False, "VERIFIED", None
        return None, "PENDING", None
    except Exception:
        return None, "PENDING", None


# ==============================================================================
# Core Reference-Only Normalizer
# ==============================================================================
def normalize_vulnerability(
    vuln_data: Dict[str, Any],
    db=None,
    is_api_asset: bool = False,
    has_same_origin_api_prefix: bool = False,
) -> Dict[str, Any]:
    """
    Normalizes a Nuclei or Wapiti finding under the strict Reference-Only Policy:
      1. Extracts CVE IDs strictly from structured fields / template IDs (zero prose scraping).
      2. Extracts CWE IDs strictly from official DB catalog, structured scanner fields,
         exact Wapiti 3.3.2 module mappings, or evidence-verified official MITRE CWE
         definition reviews (zero regex guessing, zero NVD placeholders).
      3. Preserves scanner-reported CVSS/EPSS strictly as `scanner_*` metadata; authoritative
         `cvss_score`, `cvss_vector`, `cvss_severity`, `epss_score`, `is_cisa_kev` come
         EXCLUSIVELY from verified official PostgreSQL reference tables.
      4. Strictly separates `scanner_severity`, `cvss_severity`, `effective_severity`,
         and `severity_source` (preserving scanner severity when CVSS is unavailable).
      5. Resolves OWASP Top 10:2025 (primary) + OWASP Top 10:2021 (historical) + OWASP API
         Security Top 10:2023 (verified API context ONLY) via transparent Two-Path mapping:
           - Path 1 (`official_cwe_mapping`): direct CWE -> OWASP (ZERO parent-child walking).
           - Path 2 (`evidence_based_official_owasp_doc`): direct official OWASP docs + evidence.
      6. Produces ZERO fabricated CVSS/EPSS values and ZERO custom risk_priority scores.
    """
    is_wapiti_anomaly = bool(vuln_data.get("is_wapiti_anomaly")) or str(vuln_data.get("id") or "").startswith("WAP-ANOMALY-")
    cve_id, cve_ids = _extract_cves(vuln_data)
    if is_wapiti_anomaly:
        cve_id, cve_ids = None, []
        cwe_id, cwe_ids, cwe_placeholders, cwe_mapping_source, cwe_review_notes = (
            None, [], [], None, list(vuln_data.get("cwe_review_notes") or [])
        )
    else:
        cwe_id, cwe_ids, cwe_placeholders, cwe_mapping_source, cwe_review_notes = _extract_cwes(vuln_data)
    scanner_hints = _extract_scanner_cvss_and_epss(vuln_data)
    http_ctx = extract_http_response_context(vuln_data)

    affected_url = str(
        vuln_data.get("affected_url")
        or vuln_data.get("matched-at")
        or vuln_data.get("matched_at")
        or vuln_data.get("url")
        or vuln_data.get("host")
        or ""
    ).strip()

    info_dict = vuln_data.get("info", {}) if isinstance(vuln_data.get("info"), dict) else {}
    raw_tags = vuln_data.get("tags") or info_dict.get("tags") or []
    if isinstance(raw_tags, str):
        tags_list = [t.strip() for t in raw_tags.split(",") if t.strip()]
    elif isinstance(raw_tags, list):
        tags_list = [str(t).strip() for t in raw_tags if str(t).strip()]
    else:
        tags_list = []

    api_ctx_info = assess_api_context(
        url=affected_url,
        tags=tags_list,
        is_api_asset=bool(is_api_asset or vuln_data.get("is_api_context")),
        source_rule=str(vuln_data.get("source_rule") or vuln_data.get("id") or ""),
        source=str(vuln_data.get("source") or vuln_data.get("tool") or ""),
        confirmed_api_protocol=bool(vuln_data.get("confirmed_api_protocol")),
        response_content_type=http_ctx["content_type"],
        response_status_code=http_ctx["status_code"],
        has_same_origin_api_prefix=bool(
            has_same_origin_api_prefix or vuln_data.get("has_same_origin_api_prefix")
        ),
    )
    is_api_ctx = api_ctx_info["is_verified_api_context"]

    # 1. Original Scanner Severity (NEVER overwritten)
    raw_sev = (
        vuln_data.get("scanner_severity")
        or vuln_data.get("source_severity")
        or vuln_data.get("severity")
        or info_dict.get("severity")
    )
    scanner_severity = normalize_scanner_severity(raw_sev)
    wapiti_level_val = vuln_data.get("wapiti_level")
    if raw_sev is None and wapiti_level_val is not None:
        _wl, _wsev = normalize_wapiti_level(wapiti_level_val)
        wapiti_level_val = _wl
        scanner_severity = _wsev
    tool_source_raw = str(vuln_data.get("source") or vuln_data.get("tool") or "scanner").strip()

    # 2. Query PostgreSQL official VulnerabilityCatalog when CVE exists
    catalog_row = None
    if db is not None and cve_id:
        try:
            from models import VulnerabilityCatalog

            catalog_row = (
                db.query(VulnerabilityCatalog)
                .filter(VulnerabilityCatalog.cve_id == cve_id)
                .first()
            )
        except Exception:
            catalog_row = None

    # Preserve original raw scanner CWEs strictly separated from review-derived CWEs
    # (prevents idempotent second-pass normalization from merging review CWEs back into scanner_cwe_ids)
    if isinstance(vuln_data.get("scanner_cwe_ids"), list):
        scanner_cwe_ids: List[str] = [
            norm for c in vuln_data["scanner_cwe_ids"] if (norm := normalize_cwe_id(c))
        ]
    elif vuln_data.get("cwe_mapping_method") == "official_cwe_definition_review":
        scanner_cwe_ids = []
    else:
        scanner_cwe_ids = list(cwe_ids)

    # For CVE findings, prefer official NVD/MITRE CWEs from catalog (do NOT blindly merge
    # unverified scanner CWEs into official CVE CWEs). For already-reviewed non-CVE dicts,
    # re-evaluate cleanly from raw scanner CWEs + evidence review (fully idempotent).
    if vuln_data.get("cwe_mapping_method") == "official_cwe_definition_review" and not cve_id:
        candidate_cwes: List[str] = list(scanner_cwe_ids)
        cwe_mapping_source = "scanner_classification" if scanner_cwe_ids else None
    else:
        candidate_cwes = list(cwe_ids)
    if catalog_row and catalog_row.cve_id and catalog_row.cwe_status == "VERIFIED":
        official_cwes = [
            norm for c in (catalog_row.cwe_ids or ([catalog_row.cwe_id] if catalog_row.cwe_id else []))
            if (norm := normalize_cwe_id(c))
        ]
        if official_cwes:
            candidate_cwes = official_cwes
            cat_cwe_prov = (
                (catalog_row.source_provenance or {}).get("mitre_cwe")
                if isinstance(catalog_row.source_provenance, dict)
                else None
            )
            cwe_mapping_source = (
                cat_cwe_prov.get("cwe_mapping_source")
                if isinstance(cat_cwe_prov, dict) and cat_cwe_prov.get("cwe_mapping_source")
                else "official_cve_catalog"
            )
        if catalog_row.nvd_cwe_placeholders:
            for ph in catalog_row.nvd_cwe_placeholders:
                if ph not in cwe_placeholders:
                    cwe_placeholders.append(ph)

    # Ensure any candidate CWE not in the local bundled lexicon is resolved via DB/MITRE API
    if db is not None and candidate_cwes:
        allow_remote_cwe = os.getenv("AUTO_CVE_ENRICHMENT", "true").lower() not in ("false", "0", "no")
        for cand_cid in candidate_cwes:
            if cand_cid not in CWE_CATALOG:
                try:
                    from core.enrichment_service import ensure_cwe_definition

                    ensure_cwe_definition(db, cand_cid, fetch_remote=allow_remote_cwe)
                except Exception:
                    pass

    cwe_context_text = " ".join(
        str(part).strip()
        for part in (
            vuln_data.get("title"),
            info_dict.get("name"),
            vuln_data.get("description"),
            info_dict.get("description"),
            catalog_row.description if catalog_row else None,
            catalog_row.title if catalog_row else None,
        )
        if part and str(part).strip()
    )

    # Apply official MITRE CWE MappingNotes.Usage policy uniformly across ALL CWEs
    approved_review_cwes = None
    if str(cwe_mapping_source or "").startswith("wapiti_"):
        approved_review_cwes = set(WAPITI_CWE_REVIEW_NOTES.keys())
    elif cwe_mapping_source == "nuclei_dast_verified_definition":
        approved_review_cwes = set(NUCLEI_DAST_CWE_REVIEW_NOTES.keys())

    cwe_policy = evaluate_cwe_mapping_policy(
        candidate_cwes,
        mapping_source=cwe_mapping_source,
        approved_review_cwes=approved_review_cwes,
        trust_allowed_with_review=(
            cwe_mapping_source == "official_cve_catalog"
            or any(
                tok in str(cwe_mapping_source or "").lower()
                for tok in ("nist_nvd", "mitre_cve", "cisa_kev")
            )
        ),
        extra_review_notes=cwe_review_notes,
        context_text=cwe_context_text,
        mapping_method=cwe_mapping_source,
    )
    cwe_ids = list(cwe_policy["approved_cwe_ids"])
    cwe_id = cwe_policy["cwe_id"]
    cwe_status = cwe_policy["cwe_status"]
    cwe_mapping_usage = cwe_policy["cwe_mapping_usage"]
    cwe_mapping_method = cwe_policy.get("cwe_mapping_method") or cwe_mapping_source
    cwe_review_notes = list(cwe_policy["cwe_review_notes"])
    cwe_assessments = list(cwe_policy["cwe_assessments"])
    csp_violation_types: List[str] = list(vuln_data.get("csp_violation_types") or [])

    # Evidence-based official MITRE CWE definition review for non-CVE findings
    # without an approved direct CWE (e.g., git-config -> CWE-527, wildcard CSP -> CWE-942,
    # verified sensitive session cookies -> CWE-614/1004/1275, nginx-eol -> CWE-1104).
    if not is_wapiti_anomaly and not cve_id and not cwe_ids:
        def_review = evaluate_official_cwe_definition_review(vuln_data)
        if def_review:
            if def_review.get("csp_violation_types"):
                csp_violation_types = list(def_review["csp_violation_types"])
            for note in (def_review.get("cwe_review_notes") or []):
                if note and note not in cwe_review_notes:
                    cwe_review_notes.append(note)
            for assess_item in (def_review.get("cwe_assessments") or []):
                cwe_assessments.append(assess_item)

            if def_review.get("approved_cwe_ids"):
                cwe_ids = list(def_review["approved_cwe_ids"])
                cwe_id = def_review["cwe_id"]
                cwe_status = "VERIFIED"
                cwe_mapping_usage = def_review.get("cwe_mapping_usage") or "Allowed"
                cwe_mapping_source = def_review.get("cwe_mapping_source") or "official_cwe_definition_review"
                cwe_mapping_method = def_review.get("cwe_mapping_method") or "official_cwe_definition_review"
            elif cwe_status not in ("DISCOURAGED", "PROHIBITED") and def_review.get("cwe_status"):
                cwe_status = def_review["cwe_status"]
                if def_review.get("cwe_mapping_usage"):
                    cwe_mapping_usage = def_review["cwe_mapping_usage"]
                if def_review.get("cwe_mapping_source"):
                    cwe_mapping_source = def_review["cwe_mapping_source"]
                if def_review.get("cwe_mapping_method"):
                    cwe_mapping_method = def_review["cwe_mapping_method"]

    # Lookup MITRE CWE metadata (DB first, then bundled official MITRE CWE v4.21 dataset)
    cwe_meta = None
    if db is not None and cwe_id:
        try:
            from models import CWEDefinition

            cwe_rec = db.query(CWEDefinition).filter(CWEDefinition.cwe_id == cwe_id).first()
            if cwe_rec:
                cwe_meta = {
                    "cwe_id": cwe_rec.cwe_id,
                    "title": cwe_rec.name,
                    "name": cwe_rec.name,
                    "status": cwe_rec.status,
                    "mapping_usage": cwe_rec.mapping_usage,
                    "remediation": cwe_rec.remediation,
                    "source_url": cwe_rec.source_url,
                }
        except Exception:
            cwe_meta = None
    if cwe_meta is None and cwe_id:
        cwe_meta = get_cwe_metadata(cwe_id)

    if cwe_status == "PARTIAL" and cwe_meta:
        cwe_status = "VERIFIED"
    elif cwe_status == "UNAVAILABLE" and cve_id and (
        catalog_row is None or catalog_row.enrichment_status in ("PENDING", "pending")
    ):
        cwe_status = "PENDING"

    # 3. Official Published Reference CVSS ONLY (NEVER from scanner hints, NEVER from CWE defaults).
    # Note: Per FIRST CVSS FAQ, CVSS does not strictly require a CVE ID; if published official
    # reference assessments (`reference_cvss_assessments`) exist on a non-CVE finding, validate
    # them via `select_preferred_cvss_assessment` without ever promoting Scanner-Published CVSS.
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_version: Optional[str] = None
    cvss_severity: Optional[str] = None
    cvss_source: Optional[str] = None
    cvss_source_type: Optional[str] = None
    cvss_reference_url: Optional[str] = None
    cvss_last_modified: Optional[str] = None
    cvss_assessments: List[Dict[str, Any]] = []
    non_cve_ref_conflict = False
    non_cve_ref_div = False
    non_cve_ref_div_details: List[str] = []

    if catalog_row is not None and catalog_row.cvss_status in ("VERIFIED", "STALE", "CONFLICT"):
        cvss_score = catalog_row.cvss_score
        cvss_vector = catalog_row.cvss_vector
        cvss_version = catalog_row.cvss_version
        cvss_severity = catalog_row.cvss_severity
        cvss_source = catalog_row.cvss_source
        cvss_source_type = catalog_row.cvss_source_type
        cvss_reference_url = catalog_row.cvss_reference_url
        cvss_last_modified = catalog_row.cvss_last_modified
        cvss_assessments = list(catalog_row.cvss_assessments or [])
        cvss_status = catalog_row.cvss_status
    elif catalog_row is not None and catalog_row.enrichment_status == "REJECTED":
        cvss_status = "NOT_APPLICABLE"
    elif catalog_row is not None and catalog_row.cvss_status in ("UNAVAILABLE", "NOT_APPLICABLE"):
        cvss_status = catalog_row.cvss_status
    elif not cve_id:
        ext_ref_assessments = vuln_data.get("reference_cvss_assessments")
        if isinstance(ext_ref_assessments, list) and ext_ref_assessments:
            ref_sel = select_preferred_cvss_assessment(ext_ref_assessments)
            cvss_assessments = list(ref_sel["assessments"])
            cvss_status = ref_sel["cvss_status"]
            non_cve_ref_conflict = bool(ref_sel["has_internal_conflict"])
            non_cve_ref_div = bool(ref_sel["has_source_divergence"])
            non_cve_ref_div_details = list(ref_sel["source_divergence_details"])
            sel_a = ref_sel.get("selected")
            if sel_a is not None and not non_cve_ref_conflict:
                cvss_score = sel_a.get("cvss_score")
                cvss_vector = sel_a.get("cvss_vector")
                cvss_version = sel_a.get("cvss_version")
                cvss_severity = sel_a.get("cvss_severity")
                cvss_source = sel_a.get("cvss_source")
                cvss_source_type = sel_a.get("cvss_source_type")
                cvss_reference_url = sel_a.get("cvss_reference_url")
                cvss_last_modified = sel_a.get("cvss_last_modified")
        else:
            cvss_status = "UNAVAILABLE"
    else:
        cvss_status = "PENDING"

    # 4. Effective Severity Separation
    _cvss_prov = (
        (catalog_row.source_provenance or {}).get("cvss", {})
        if catalog_row is not None and isinstance(catalog_row.source_provenance, dict)
        else {}
    )
    _eff = resolve_effective_severity(
        scanner_severity=scanner_severity,
        tool_source=tool_source_raw,
        cvss_status=cvss_status,
        cvss_severity=cvss_severity,
        cvss_version=cvss_version,
        cvss_source=cvss_source,
        has_internal_conflict=bool(_cvss_prov.get("has_internal_conflict", False)),
    )
    effective_severity = _eff["effective_severity"]
    severity_source = _eff["severity_source"]
    cvss_is_stale = _eff["cvss_is_stale"]

    # 5. Official CISA KEV (Tri-State: True / False / None)
    is_cisa_kev, kev_status, cisa_meta = _check_cisa_kev_db(cve_id, db=db)
    if is_cisa_kev is None and catalog_row is not None and catalog_row.kev_checked_at is not None:
        is_cisa_kev = catalog_row.is_cisa_kev
        kev_status = catalog_row.kev_status or "VERIFIED"
        if catalog_row.is_cisa_kev is True:
            cisa_meta = {
                "date_added": catalog_row.cisa_kev_date_added,
                "due_date": catalog_row.cisa_kev_due_date,
                "ransomware_use": catalog_row.cisa_ransomware_use,
                "action": catalog_row.standard_remediation,
            }

    # If KEV lists official CWEs and finding had no approved CWE yet, evaluate KEV's official CWE
    if is_cisa_kev is True and cisa_meta and not cwe_id and cisa_meta.get("cwe_ids"):
        kev_ctx = " ".join(
            str(x).strip()
            for x in (cwe_context_text, cisa_meta.get("name"), cisa_meta.get("product"))
            if x and str(x).strip()
        )
        kev_policy = evaluate_cwe_mapping_policy(
            cisa_meta["cwe_ids"],
            mapping_source="cisa_kev_official",
            trust_allowed_with_review=True,
            extra_review_notes=cwe_review_notes,
            context_text=kev_ctx,
            mapping_method="cisa_kev_official",
        )
        if kev_policy["approved_cwe_ids"]:
            cwe_ids = list(kev_policy["approved_cwe_ids"])
            cwe_id = kev_policy["cwe_id"]
            cwe_status = kev_policy["cwe_status"]
            cwe_mapping_source = "cisa_kev_official"
            cwe_mapping_method = "cisa_kev_official"
            cwe_mapping_usage = kev_policy["cwe_mapping_usage"]
            cwe_review_notes = list(kev_policy["cwe_review_notes"])
            cwe_assessments = list(kev_policy["cwe_assessments"])
            cwe_meta = get_cwe_metadata(cwe_id)

    # 6. Official FIRST.org EPSS (ONLY from verified PostgreSQL catalog — NEVER from Nuclei template)
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_date: Optional[str] = None
    if not cve_id:
        epss_status = "NOT_APPLICABLE"
    elif catalog_row is not None and catalog_row.epss_status in ("VERIFIED", "STALE") and catalog_row.epss_score is not None:
        epss_score = catalog_row.epss_score
        epss_percentile = catalog_row.epss_percentile
        epss_date = catalog_row.epss_date
        epss_status = catalog_row.epss_status
    elif catalog_row is not None and catalog_row.epss_status in ("UNAVAILABLE", "NOT_APPLICABLE", "ERROR"):
        epss_status = catalog_row.epss_status
    else:
        epss_status = "PENDING"

    # 7. Title, Description, Remediation & Finding Category (computed BEFORE OWASP so
    #    technology/informational detections stay NOT_APPLICABLE while real vulnerabilities
    #    receive accurate Two-Path OWASP and UNMAPPED vs NOT_APPLICABLE status separation)
    title = (
        vuln_data.get("title")
        or info_dict.get("name")
        or vuln_data.get("name")
        or (cwe_meta.get("title") if cwe_meta else None)
        or cve_id
        or "Unknown Vulnerability"
    )
    title = str(title).strip()

    description = (
        vuln_data.get("description")
        or info_dict.get("description")
        or (catalog_row.description if catalog_row else "")
        or ""
    )

    remediation = (
        vuln_data.get("standard_remediation")
        or vuln_data.get("remediation")
        or info_dict.get("remediation")
        or (catalog_row.standard_remediation if catalog_row else None)
        or ((cisa_meta or {}).get("action") if is_cisa_kev is True else None)
        or (cwe_meta.get("remediation") if cwe_meta else None)
        or ""
    )

    finding_category = classify_finding_category(
        title=title,
        source_rule=str(vuln_data.get("source_rule") or vuln_data.get("template_id") or vuln_data.get("id") or ""),
        scanner_severity=scanner_severity,
        tags=tags_list,
        cve_id=cve_id,
        cwe_id=cwe_id,
    )

    # Distinguish real unmapped vulnerabilities (UNMAPPED) from non-vulnerability detections (UNAVAILABLE)
    if not cwe_ids and cwe_status == "UNAVAILABLE" and not cve_id and finding_category == "vulnerability":
        cwe_status = "UNMAPPED"

    # 8. Two-Path Official OWASP Mapping (Path 1 direct CWE + Path 2 evidence-based official docs)
    owasp_res = resolve_evidence_based_owasp(
        vuln_data,
        cwe_ids,
        is_api_context=is_api_ctx,
        finding_category=finding_category,
    )
    if is_wapiti_anomaly:
        owasp_res["owasp_primary"] = None
        owasp_res["owasp_2025_categories"] = []
        owasp_res["owasp_2021_categories"] = []
        owasp_res["owasp_api_2023"] = None
        owasp_res["owasp_api_2023_categories"] = []
        owasp_res["owasp_mappings_detail"] = []
        owasp_res["owasp_status"] = "NOT_APPLICABLE"
    elif catalog_row is not None and catalog_row.enrichment_status in ("REJECTED", "QUARANTINED_TEST"):
        owasp_res["owasp_status"] = "NOT_APPLICABLE"
    elif (
        cve_id
        and owasp_res["owasp_status"] != "VERIFIED"
        and (catalog_row is None or catalog_row.enrichment_status in ("PENDING", "pending"))
    ):
        owasp_res["owasp_status"] = "PENDING"

    # 9. Explicit Per-Standard (`cve_status`) & Overall Enrichment Status Model
    if cve_id:
        if catalog_row is not None and catalog_row.enrichment_status in (
            "VERIFIED",
            "PARTIAL",
            "REJECTED",
            "CONFLICT",
            "STALE",
            "ERROR",
            "UNAVAILABLE",
            "QUARANTINED_TEST",
        ):
            cve_status = catalog_row.enrichment_status
            enrichment_status = catalog_row.enrichment_status
            enrichment_source = catalog_row.enrichment_source
        else:
            cve_status = "PENDING"
            enrichment_status = "PENDING"
            enrichment_source = "cisa_kev_local" if is_cisa_kev is True else "awaiting_official_sync"
    else:
        cve_status = "NOT_APPLICABLE"
        if finding_category in ("technology_detection", "informational"):
            enrichment_status = "NOT_APPLICABLE"
            enrichment_source = "scanner_observation"
        else:
            ow_st = owasp_res["owasp_status"]
            if cwe_status == "VERIFIED" and ow_st == "VERIFIED":
                enrichment_status = "VERIFIED"
            elif cwe_status in ("VERIFIED", "PARTIAL") or ow_st == "VERIFIED":
                enrichment_status = "PARTIAL"
            elif cwe_status in ("DISCOURAGED", "NEEDS_REVIEW", "PROHIBITED"):
                enrichment_status = cwe_status
            else:
                enrichment_status = "UNMAPPED"
            src_parts: List[str] = []
            for sp in (cwe_mapping_source, owasp_res.get("owasp_mapping_source")):
                if sp and sp not in src_parts:
                    src_parts.append(sp)
            enrichment_source = "+".join(src_parts) if src_parts else "scanner_only"

    fingerprint = generate_finding_fingerprint(
        affected_url=affected_url,
        title=title,
        cwe_id=cwe_id,
        cve_id=cve_id,
    )

    cvss_prov = (catalog_row.source_provenance or {}).get("cvss", {}) if catalog_row and isinstance(catalog_row.source_provenance, dict) else {}

    return {
        "cve_id": cve_id,
        "cve_ids": cve_ids,
        "cve_status": cve_status,
        "cwe_id": cwe_id,
        "cwe_ids": cwe_ids,
        "scanner_cwe_ids": scanner_cwe_ids,
        "cwe_status": cwe_status,
        "cwe_mapping_usage": cwe_mapping_usage,
        "cwe_mapping_source": cwe_mapping_source,
        "cwe_mapping_method": cwe_mapping_method,
        "cwe_review_notes": cwe_review_notes,
        "cwe_assessments": cwe_assessments,
        "csp_violation_types": csp_violation_types,
        "nvd_cwe_placeholders": cwe_placeholders,
        "finding_category": finding_category,
        # Official CVSS fields (NULL/UNAVAILABLE when not officially verified)
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "cvss_severity": cvss_severity,
        "cvss_source": cvss_source,
        "cvss_source_type": cvss_source_type,
        "cvss_reference_url": cvss_reference_url,
        "cvss_last_modified": cvss_last_modified,
        "cvss_status": cvss_status,
        "cvss_assessments": cvss_assessments,
        "has_internal_conflict": bool(cvss_prov.get("has_internal_conflict", False) or non_cve_ref_conflict),
        "has_source_divergence": bool(cvss_prov.get("has_source_divergence", False) or non_cve_ref_div),
        "source_divergence_details": list(cvss_prov.get("source_divergence_details") or non_cve_ref_div_details),
        # Non-authoritative Scanner-Published CVSS preserved strictly separated from Reference CVSS
        "scanner_cvss_score": scanner_hints["scanner_cvss_score"],
        "scanner_cvss_vector": scanner_hints["scanner_cvss_vector"],
        "scanner_cvss_version": scanner_hints["scanner_cvss_version"],
        "scanner_cvss_source": scanner_hints["scanner_cvss_source"],
        "scanner_cvss_reference_url": scanner_hints["scanner_cvss_reference_url"],
        "scanner_cvss_trusted": scanner_hints["scanner_cvss_trusted"],
        "scanner_cvss_display_eligible": scanner_hints["scanner_cvss_display_eligible"],
        "scanner_cvss_validation_status": scanner_hints["scanner_cvss_validation_status"],
        "template_id": scanner_hints["template_id"],
        "template_version": scanner_hints["template_version"],
        "scanner_epss_score": scanner_hints["scanner_epss_score"],
        "scanner_epss_percentile": scanner_hints["scanner_epss_percentile"],
        # Strict Severity Separation
        "scanner_severity": scanner_severity,
        "effective_severity": effective_severity,
        "severity": effective_severity,
        "severity_source": severity_source,
        "cvss_is_stale": cvss_is_stale,
        "wapiti_level": wapiti_level_val,
        "is_api_context": is_api_ctx,
        "api_context_basis": api_ctx_info["context_basis"],
        "api_heuristic_hint_only": api_ctx_info["heuristic_hint_only"],
        # Official OWASP (2025 Final primary + 2021 Final historical + API 2023 verified-context-gated)
        "owasp_category": owasp_res["owasp_primary"],
        "owasp_2025_categories": owasp_res["owasp_2025_categories"],
        "owasp_2021_categories": owasp_res["owasp_2021_categories"],
        "owasp_api_category": owasp_res["owasp_api_2023"],
        "owasp_api_2023_categories": owasp_res["owasp_api_2023_categories"],
        "owasp_mappings_detail": owasp_res["owasp_mappings_detail"],
        "owasp_mapping_version": owasp_res["owasp_mapping_version"],
        "owasp_mapping_source": owasp_res["owasp_mapping_source"],
        "owasp_mapping_method": owasp_res.get("owasp_mapping_method"),
        "owasp_status": owasp_res["owasp_status"],
        # Official CISA KEV (Tri-State)
        "is_cisa_kev": is_cisa_kev,
        "kev_status": kev_status,
        "cisa_kev_details": cisa_meta,
        "cisa_kev_date_added": (cisa_meta or {}).get("date_added") if is_cisa_kev is True else None,
        "cisa_kev_due_date": (cisa_meta or {}).get("due_date") if is_cisa_kev is True else None,
        "cisa_ransomware_use": (cisa_meta or {}).get("ransomware_use") if is_cisa_kev is True else None,
        # Official FIRST EPSS
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "epss_date": epss_date,
        "epss_status": epss_status,
        # Narrative & Deduplication
        "title": title,
        "description": description,
        "standard_remediation": remediation,
        "vuln_status": catalog_row.vuln_status if catalog_row else None,
        "is_disputed": bool(catalog_row.is_disputed) if catalog_row else False,
        "enrichment_status": enrichment_status,
        "enrichment_source": enrichment_source,
        "source_provenance": catalog_row.source_provenance if catalog_row else None,
        "fingerprint": fingerprint,
        "affected_url": affected_url,
    }


def compute_operational_finding_stats(items: Any) -> Dict[str, Any]:
    """
    Single shared operational statistics over serialized finding dicts.
    - QUARANTINED_TEST findings are excluded from every operational counter.
    - Splits actual vulnerabilities / technology detections / informational findings.
    - CVSS coverage is computed strictly over actual vulnerabilities.
    - Missing severity is counted as UNKNOWN, never folded into informational.
    """
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "informational": 0, "unknown": 0}
    vuln = tech = info = quarantined = unknown_sev = with_cvss = stale_cvss = 0
    operational = 0
    for item in items or []:
        if str(item.get("enrichment_status") or "").upper() == "QUARANTINED_TEST":
            quarantined += 1
            continue
        operational += 1
        cat = item.get("finding_category")
        if item.get("is_wapiti_anomaly") or cat == "wapiti_anomaly" or str(item.get("id") or "").startswith("WAP-ANOMALY-"):
            cat = "informational"
        elif not cat:
            cat = classify_finding_category(
                title=item.get("title"),
                source_rule=item.get("source_rule") or item.get("id"),
                scanner_severity=item.get("scanner_severity") or item.get("severity"),
                tags=item.get("tags") if isinstance(item.get("tags"), list) else [],
                cve_id=item.get("cve_id"),
                cwe_id=item.get("cwe_id"),
            )
        item["finding_category"] = cat
        s = str(item.get("effective_severity") or item.get("severity") or "unknown").strip().lower()
        if s == "info":
            s = "informational"
        s = s if s in sev_counts else "unknown"
        sev_counts[s] += 1
        if s == "unknown":
            unknown_sev += 1
        if cat == "technology_detection":
            tech += 1
        elif cat == "informational":
            info += 1
        else:
            vuln += 1
            _cs = str(item.get("cvss_status") or "").upper()
            if item.get("cvss_score") is not None:
                if _cs == "VERIFIED":
                    with_cvss += 1
                elif _cs == "STALE":
                    stale_cvss += 1
    return {
        "vulnerability_count": vuln,
        "technology_detection_count": tech,
        "informational_count": info,
        "unknown_severity_count": unknown_sev,
        "vulnerabilities_with_verified_cvss_count": with_cvss,
        "vulnerabilities_without_verified_cvss_count": vuln - with_cvss,
        "vulnerabilities_with_stale_cvss_count": stale_cvss,
        "cvss_coverage_percentage": round(with_cvss * 100.0 / vuln, 2) if vuln else 0.0,
        "quarantined_test_count": quarantined,
        "total_observations": operational,
        "severity_counts": sev_counts,
    }


def compute_scan_stats_from_db(db: Any, scan_id: str) -> Dict[str, Any]:
    """Operational stats for one scan computed from PostgreSQL rows (shared implementation)."""
    from models import VulnerabilityCatalog, VulnerabilityFindings

    rows = (
        db.query(VulnerabilityFindings, VulnerabilityCatalog)
        .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
        .filter(VulnerabilityFindings.scan_id == scan_id)
        .all()
    )
    items: List[Dict[str, Any]] = []
    for f, c in rows:
        raw = f.raw_output if isinstance(f.raw_output, dict) else {}
        items.append({
            "title": raw.get("title"),
            "id": raw.get("id"),
            "source_rule": raw.get("source_rule"),
            "tags": raw.get("tags"),
            "finding_category": raw.get("finding_category"),
            "scanner_severity": f.scanner_severity,
            "effective_severity": f.effective_severity or f.severity,
            "enrichment_status": c.enrichment_status if c else None,
            "cve_id": c.cve_id if c else None,
            "cwe_id": c.cwe_id if c else None,
            "cvss_status": c.cvss_status if c else None,
            "cvss_score": c.cvss_score if c else None,
        })
    return compute_operational_finding_stats(items)
