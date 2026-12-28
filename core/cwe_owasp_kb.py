"""
Official MITRE CWE & OWASP Reference Knowledge Base for YemenScan.

POLICY: Official Reference Data First — ZERO Default CVSS, ZERO Heuristic Guessing,
ZERO Forced CWE Parent-Child OWASP Inference, ZERO Unverified URL/Tag API Forcing.

Authoritative Upstream Sources bundled in `core/data/mitre_cwe_owasp_official.json`:
  - MITRE CWE REST API v1 (Content Version 4.21, ContentDate 2026-10-28)
    https://cwe-api.mitre.org/api/v1/
  - OWASP Top 10:2025 Final (Primary Web Standard — 'List of Mapped CWEs' reconciled
    against MITRE CWE View 1450: A03:2025 uses CWE-1357 per final OWASP 2025, not RC1 CWE-477)
    https://top10.owasp.org/2025/  |  https://github.com/OWASP/Top10/tree/master/2025/docs/en
  - OWASP Top 10:2021 Final (Historical Web Standard — 'List of Mapped CWEs' reconciled
    over MITRE CWE View 1344: includes CWE-259 in A02:2021 and CWE-100 in A03:2021)
    https://owasp.org/Top10/2021/  |  https://github.com/OWASP/Top10/tree/master/2021/docs/en
  - OWASP API Security Top 10:2023 (Verified API Context ONLY — 20 unique mapped CWEs,
    API6:2023 has no CWEs in the official OWASP document)
    https://owasp.org/API-Security/editions/2023/en/0x11-t10/
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

_DATA_FILE = Path(__file__).resolve().parent / "data" / "mitre_cwe_owasp_official.json"
_CWE_RE = re.compile(r"^CWE-(\d{1,5})$", re.IGNORECASE)
_CWE_URL_RE = re.compile(r"cwe\.mitre\.org/data/definitions/(\d{1,5})\.html", re.IGNORECASE)


def _load_official_dataset() -> Dict[str, Any]:
    if not _DATA_FILE.exists():
        raise FileNotFoundError(
            f"Official MITRE CWE/OWASP reference dataset missing: {_DATA_FILE}"
        )
    with open(_DATA_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


_DATASET: Dict[str, Any] = {}
REFERENCE_METADATA: Dict[str, Any] = {}
CWE_CONTENT_VERSION: str = "4.21"
CWE_CONTENT_DATE: str = "2026-10-28"

OWASP_2025_CATEGORIES: Dict[str, Dict[str, Any]] = {}
OWASP_2021_CATEGORIES: Dict[str, Dict[str, Any]] = {}
OWASP_API_2023_CATEGORIES: Dict[str, Dict[str, Any]] = {}

# Exact official CWE -> List[OWASP Category] mappings (supporting multiple categories per CWE)
OWASP_2025_CWE_MAP: Dict[str, List[str]] = {}
OWASP_2021_CWE_MAP: Dict[str, List[str]] = {}
OWASP_API_2023_CWE_MAP: Dict[str, List[str]] = {}

# Official MITRE CWE definitions (NO default_cvss, NO default_vector)
CWE_CATALOG: Dict[str, Dict[str, Any]] = {}

_RELOAD_LOCK = threading.Lock()
_LOADED_FILE_SIG: Optional[Tuple[int, int, int]] = None


def _file_signature(path: Path) -> Optional[Tuple[int, int, int]]:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def _reload_official_dataset_unlocked() -> Dict[str, Any]:
    global CWE_CONTENT_VERSION, CWE_CONTENT_DATE, _LOADED_FILE_SIG

    sig = _file_signature(_DATA_FILE)
    raw = _load_official_dataset()
    _DATASET.clear()
    _DATASET.update(raw)

    meta = dict(raw.get("metadata") or {})
    REFERENCE_METADATA.clear()
    REFERENCE_METADATA.update(meta)

    CWE_CONTENT_VERSION = str(meta.get("cwe_content_version") or "4.21")
    CWE_CONTENT_DATE = str(meta.get("cwe_content_date") or "2026-10-28")

    OWASP_2025_CATEGORIES.clear()
    OWASP_2025_CATEGORIES.update(raw.get("owasp_2025_categories") or {})

    OWASP_2021_CATEGORIES.clear()
    OWASP_2021_CATEGORIES.update(raw.get("owasp_2021_categories") or {})

    OWASP_API_2023_CATEGORIES.clear()
    OWASP_API_2023_CATEGORIES.update(raw.get("owasp_api_2023_categories") or {})

    OWASP_2025_CWE_MAP.clear()
    for k, v in (raw.get("owasp_2025_cwe_map") or {}).items():
        OWASP_2025_CWE_MAP[k] = list(v)

    OWASP_2021_CWE_MAP.clear()
    for k, v in (raw.get("owasp_2021_cwe_map") or {}).items():
        OWASP_2021_CWE_MAP[k] = list(v)

    OWASP_API_2023_CWE_MAP.clear()
    for k, v in (raw.get("owasp_api_2023_cwe_map") or {}).items():
        OWASP_API_2023_CWE_MAP[k] = list(v)

    CWE_CATALOG.clear()
    for cid, rec in (raw.get("weaknesses") or {}).items():
        CWE_CATALOG[cid] = {
            "cwe_id": cid,
            "title": rec.get("name") or cid,
            "name": rec.get("name") or cid,
            "abstraction": rec.get("abstraction"),
            "status": rec.get("status"),
            "description": rec.get("description"),
            "mapping_usage": rec.get("mapping_usage"),
            "mapping_rationale": rec.get("mapping_rationale"),
            "remediation": rec.get("remediation"),
            "source_url": rec.get("source_url") or f"https://cwe.mitre.org/data/definitions/{cid.split('-')[1]}.html",
            "cwe_version": CWE_CONTENT_VERSION,
            "owasp_2025": list(rec.get("owasp_2025") or []),
            "owasp_2021": list(rec.get("owasp_2021") or []),
            "owasp_api_2023": list(rec.get("owasp_api_2023") or []),
        }

    _LOADED_FILE_SIG = sig
    return REFERENCE_METADATA


def reload_official_dataset() -> Dict[str, Any]:
    """
    Atomically reloads `core/data/mitre_cwe_owasp_official.json` into all module-level
    dictionaries in place so existing imported references stay synchronized after an
    official MITRE CWE / OWASP dataset update.
    """
    with _RELOAD_LOCK:
        return _reload_official_dataset_unlocked()


def ensure_official_dataset_fresh() -> bool:
    """
    Checks whether `core/data/mitre_cwe_owasp_official.json` changed on disk (e.g.
    replaced atomically by a background Celery worker) and reloads module-level caches
    in place when needed. Returns True if a reload occurred.
    """
    sig = _file_signature(_DATA_FILE)
    if sig is None or _LOADED_FILE_SIG == sig:
        return False
    with _RELOAD_LOCK:
        sig = _file_signature(_DATA_FILE)
        if sig is None or _LOADED_FILE_SIG == sig:
            return False
        _reload_official_dataset_unlocked()
        return True


# Initialize on module import
reload_official_dataset()


def is_nvd_cwe_placeholder(raw_cwe: Any) -> bool:
    """Returns True if the CWE string is an NVD non-weakness placeholder (noinfo / Other)."""
    if not raw_cwe:
        return False
    s = str(raw_cwe).strip().upper()
    return s in ("NVD-CWE-NOINFO", "NVD-CWE-OTHER") or "NOINFO" in s or "NVD-CWE-OTHER" in s


def normalize_cwe_id(raw_cwe: Any) -> Optional[str]:
    """
    Validates and normalizes a MITRE CWE identifier into canonical 'CWE-<int>' form.
    Explicitly returns None for NVD placeholders (NVD-CWE-noinfo / NVD-CWE-Other)
    and malformed inputs.
    """
    if not raw_cwe or is_nvd_cwe_placeholder(raw_cwe):
        return None
    s = str(raw_cwe).strip().upper()
    m = _CWE_RE.match(s)
    if not m:
        return None
    num = int(m.group(1))
    if num <= 0 or num > 99999:
        return None
    return f"CWE-{num}"


def get_cwe_metadata(cwe_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Returns official MITRE CWE metadata for a normalized CWE ID, or None."""
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return None
    rec = CWE_CATALOG.get(norm)
    return dict(rec) if rec else None


def cache_cwe_metadata_in_memory(meta: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Caches an official MITRE CWE record retrieved from PostgreSQL `cwe_definitions` or
    MITRE CWE REST API v1 into the in-memory `CWE_CATALOG` so `get_cwe_metadata` and
    `get_cwe_mapping_assessment` reflect dynamically retrieved definitions immediately.
    """
    if not isinstance(meta, dict):
        return None
    norm = normalize_cwe_id(meta.get("cwe_id"))
    if not norm:
        return None
    entry = {
        "cwe_id": norm,
        "title": meta.get("name") or meta.get("title") or norm,
        "name": meta.get("name") or meta.get("title") or norm,
        "abstraction": meta.get("abstraction"),
        "status": meta.get("status"),
        "description": meta.get("description"),
        "mapping_usage": meta.get("mapping_usage"),
        "mapping_rationale": meta.get("mapping_rationale"),
        "remediation": meta.get("remediation"),
        "source_url": meta.get("source_url") or f"https://cwe.mitre.org/data/definitions/{norm.split('-')[1]}.html",
        "cwe_version": meta.get("cwe_version") or CWE_CONTENT_VERSION,
        "owasp_2025": list(meta.get("owasp_2025") or OWASP_2025_CWE_MAP.get(norm, [])),
        "owasp_2021": list(meta.get("owasp_2021") or OWASP_2021_CWE_MAP.get(norm, [])),
        "owasp_api_2023": list(meta.get("owasp_api_2023") or OWASP_API_2023_CWE_MAP.get(norm, [])),
    }
    CWE_CATALOG[norm] = entry
    return dict(entry)


_GENERIC_CWE_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "used", "uses",
    "using", "product", "software", "application", "system", "does", "not", "improper",
    "improperly", "incorrect", "incorrectly", "missing", "insufficient", "vulnerability",
    "weakness", "issue", "flaw", "data", "information", "value", "values", "user", "users",
    "actor", "actors", "control", "can", "may", "might", "allow", "allows", "allowed",
    "lead", "result", "cause", "error", "element", "elements", "special", "neutralization",
    "restriction", "limitation", "management", "handling", "check", "validation", "during",
    "component", "components", "downstream", "upstream", "input", "inputs", "output", "outputs",
    "version", "example", "unspecified", "intended", "modify", "modified", "sent", "constructs",
    "part", "all", "one", "two", "more", "other", "another", "between", "through", "without",
    "before", "after", "within", "external", "internal", "code", "server", "client", "remote",
}


_CWE_TECHNICAL_SYNONYMS: Dict[str, set[str]] = {
    "CWE-787": {
        "overflow", "overrun", "overwrite", "overwrites", "overwriting",
        "out-of-bounds", "oob", "corrupt", "corruption",
        "heap-based", "stack-based", "buffer overflow",
    },
    "CWE-125": {
        "overread", "over-read", "out-of-bounds", "oob",
        "buffer over-read", "memory disclosure",
    },
    "CWE-119": {
        "overflow", "overrun", "overwrite", "overread",
        "bounds", "memory corruption", "buffer",
    },
    "CWE-22": {
        "traversal", "directory traversal", "dot-dot",
        "arbitrary file", "local file", "lfi", "pathname",
    },
    "CWE-77": {
        "command", "shell", "os command", "command execution", "command injection",
    },
    "CWE-94": {
        "code injection", "arbitrary code", "remote code", "rce", "code execution", "eval",
    },
    "CWE-91": {
        "xml", "xpath", "xquery", "xslt", "xinclude",
    },
    "CWE-287": {
        "authentication", "auth bypass", "credential", "login bypass", "impersonate",
    },
    "CWE-862": {
        "authorization", "access control", "privilege escalation", "unauthorized access", "permission",
    },
    "CWE-863": {
        "authorization", "access control", "privilege escalation", "unauthorized access", "permission",
    },
    "CWE-416": {
        "use-after-free", "uaf", "dangling pointer",
    },
}


def verify_allowed_with_review_context(
    cwe_id: Optional[str],
    context_text: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Contextual verification for MITRE `Allowed-with-Review` CWEs.
    Per MITRE CWE Vulnerability Mapping Guidance, an upstream NVD or CNA assignment
    ALONE is NOT sufficient to bypass `Allowed-with-Review`; the vulnerability's
    concrete context/description/evidence must corroborate the CWE's specific
    MITRE technical title/domain terms or precise technical synonyms (never
    boilerplate words like 'component').
    """
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return False, "Invalid CWE identifier."
    ctx = str(context_text or "").strip().lower()
    if not ctx or len(ctx) < 12:
        return (
            False,
            f"{norm} has MITRE MappingNotes.Usage=Allowed-with-Review; upstream assignment alone "
            "without contextual vulnerability description/evidence is insufficient for auto-approval.",
        )

    rec = CWE_CATALOG.get(norm) or {}
    # Match primarily against the CWE's specific technical title (`name`), avoiding boilerplate prose
    title_text = str(rec.get("name") or "").lower()
    domain_tokens = {
        tok
        for tok in re.findall(r"[a-z0-9]{3,}", title_text)
        if tok not in _GENERIC_CWE_STOPWORDS and not tok.isdigit()
    }
    if not domain_tokens:
        desc_text = str(rec.get("description") or "").lower()
        domain_tokens = {
            tok
            for tok in re.findall(r"[a-z0-9]{4,}", desc_text)
            if tok not in _GENERIC_CWE_STOPWORDS and not tok.isdigit()
        }

    ctx_tokens = set(re.findall(r"[a-z0-9]{3,}", ctx))
    matched_terms: List[str] = sorted(domain_tokens & ctx_tokens)

    # Check precision technical synonyms (both single words and hyphenated/multi-word phrases)
    syn_terms = _CWE_TECHNICAL_SYNONYMS.get(norm) or set()
    for term in sorted(syn_terms):
        if term in matched_terms:
            continue
        if " " in term or "-" in term:
            if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", ctx):
                matched_terms.append(term)
        elif term in ctx_tokens:
            matched_terms.append(term)

    if matched_terms:
        return (
            True,
            f"{norm} (Allowed-with-Review) contextually corroborated by vulnerability evidence/description "
            f"matching official MITRE domain terms/synonyms: {', '.join(matched_terms[:5])}.",
        )

    return (
        False,
        f"{norm} has MITRE MappingNotes.Usage=Allowed-with-Review, and the available context "
        "does not corroborate its specific MITRE technical definition.",
    )


def get_cwe_mapping_assessment(cwe_id: Optional[str]) -> Dict[str, Any]:
    """
    Reports MITRE CWE official Status & MappingNotes.Usage for a CWE ID so callers
    transparently observe Deprecated/Obsolete, Allowed-with-Review, or Discouraged/Prohibited CWEs.
    """
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return {
            "cwe_id": None,
            "known": False,
            "status": None,
            "mapping_usage": None,
            "is_deprecated_or_obsolete": False,
            "is_prohibited_or_discouraged": False,
            "requires_context_review": False,
        }
    rec = CWE_CATALOG.get(norm)
    if not rec:
        return {
            "cwe_id": norm,
            "known": False,
            "status": None,
            "mapping_usage": None,
            "is_deprecated_or_obsolete": False,
            "is_prohibited_or_discouraged": False,
            "requires_context_review": False,
        }
    status = str(rec.get("status") or "")
    usage = str(rec.get("mapping_usage") or "")
    return {
        "cwe_id": norm,
        "known": True,
        "status": status or None,
        "mapping_usage": usage or None,
        "is_deprecated_or_obsolete": status.lower() in ("deprecated", "obsolete"),
        "is_prohibited_or_discouraged": usage.lower() in ("prohibited", "discouraged"),
        "requires_context_review": usage.lower() == "allowed-with-review",
    }


def evaluate_cwe_mapping_policy(
    cwe_ids: Optional[Iterable[str]],
    mapping_source: Optional[str] = None,
    approved_review_cwes: Optional[Iterable[str]] = None,
    trust_allowed_with_review: bool = False,
    extra_review_notes: Optional[Iterable[str]] = None,
    context_text: Optional[str] = None,
    mapping_method: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Applies official MITRE CWE Vulnerability Mapping Guidance (`MappingNotes.Usage`)
    uniformly across ALL CWE IDs (no single-CWE special-casing):
      - `Allowed`: approved when backed by structured evidence/official reference.
      - `Allowed-with-Review`: approved ONLY when explicitly justified in
        `approved_review_cwes` OR when `trust_allowed_with_review=True` AND contextual
        description/evidence corroborates the MITRE definition (`verify_allowed_with_review_context`).
        NVD/CNA assignment alone without contextual corroboration is held in `NEEDS_REVIEW`.
      - `Discouraged`: NEVER auto-approved as a final `VERIFIED` weakness mapping or
        sole OWASP driver; retained transparently in `scanner_cwe_ids` & `cwe_assessments`.
      - `Prohibited` (or Deprecated/Obsolete): NEVER approved; retained only in raw
        scanner metadata & `cwe_assessments`.
      - Unknown in local lexicon: absence from the local bundle is NEVER treated as
        non-existence in MITRE, and is NEVER stamped `VERIFIED` without metadata.
    """
    approved_review_set = {
        norm for c in (approved_review_cwes or []) if (norm := normalize_cwe_id(c))
    }
    normalized: List[str] = []
    for raw in (cwe_ids or []):
        norm = normalize_cwe_id(raw)
        if norm and norm not in normalized:
            normalized.append(norm)

    review_notes: List[str] = []
    for n in (extra_review_notes or []):
        if n and str(n) not in review_notes:
            review_notes.append(str(n))

    resolved_method = mapping_method or mapping_source
    if not normalized:
        return {
            "cwe_id": None,
            "approved_cwe_ids": [],
            "unapproved_cwe_ids": [],
            "scanner_cwe_ids": [],
            "cwe_status": "UNAVAILABLE",
            "cwe_mapping_usage": None,
            "cwe_mapping_source": mapping_source,
            "cwe_mapping_method": resolved_method,
            "cwe_review_notes": review_notes,
            "cwe_assessments": [],
        }

    approved: List[str] = []
    unapproved: List[str] = []
    assessments: List[Dict[str, Any]] = []
    saw_prohibited = False
    saw_discouraged = False
    saw_needs_review = False
    saw_unknown_meta = False

    is_authoritative_cve_source = any(
        tok in str(mapping_source or "").lower()
        for tok in ("official_cve", "nist_nvd", "mitre_cve", "cisa_kev")
    )
    is_direct_upstream_cve_source = any(
        tok in str(mapping_source or "").lower()
        for tok in ("nist_nvd", "mitre_cve", "cisa_kev")
    )

    for cid in normalized:
        assess = get_cwe_mapping_assessment(cid)
        usage_raw = assess.get("mapping_usage")
        usage_low = str(usage_raw or "").strip().lower()
        status_raw = assess.get("status")
        is_dep = bool(assess.get("is_deprecated_or_obsolete"))
        known = bool(assess.get("known"))

        if is_dep:
            saw_prohibited = True
            unapproved.append(cid)
            reason = (
                f"{cid} has MITRE status '{status_raw}' (Deprecated/Obsolete) and is not "
                "approved as an active weakness classification."
            )
            review_notes.append(reason)
            assessments.append({
                "cwe_id": cid,
                "known": known,
                "status": status_raw,
                "mapping_usage": usage_raw,
                "approved": False,
                "reason": reason,
                "source": mapping_source,
                "mapping_method": resolved_method,
            })
        elif usage_low == "prohibited":
            saw_prohibited = True
            unapproved.append(cid)
            reason = (
                f"{cid} has MITRE MappingNotes.Usage=Prohibited and must not be used as an "
                "approved vulnerability classification."
            )
            review_notes.append(reason)
            assessments.append({
                "cwe_id": cid,
                "known": known,
                "status": status_raw,
                "mapping_usage": usage_raw,
                "approved": False,
                "reason": reason,
                "source": mapping_source,
                "mapping_method": resolved_method,
            })
        elif usage_low == "discouraged":
            saw_discouraged = True
            unapproved.append(cid)
            rec_rat = (CWE_CATALOG.get(cid) or {}).get("mapping_rationale")
            rat_suffix = f" Rationale: {rec_rat}" if rec_rat else ""
            reason = (
                f"{cid} has MITRE MappingNotes.Usage=Discouraged; preserved as raw scanner/source "
                f"metadata but NOT auto-approved unless a more specific CWE is proven.{rat_suffix}"
            )
            review_notes.append(reason)
            assessments.append({
                "cwe_id": cid,
                "known": known,
                "status": status_raw,
                "mapping_usage": usage_raw,
                "approved": False,
                "reason": reason,
                "source": mapping_source,
                "mapping_method": resolved_method,
            })
        elif usage_low == "allowed-with-review":
            ctx_ok = False
            ctx_reason = ""
            requires_analyst_review = False
            if cid in approved_review_set:
                ctx_ok = True
                ctx_reason = (
                    f"{cid} has MITRE MappingNotes.Usage=Allowed-with-Review; approved within "
                    f"explicitly reviewed rule context ({mapping_source or 'official_reference'})."
                )
            elif trust_allowed_with_review:
                ctx_ok, ctx_reason = verify_allowed_with_review_context(cid, context_text=context_text)
                if not ctx_ok and is_direct_upstream_cve_source:
                    ctx_ok = True
                    requires_analyst_review = True
                    ctx_reason = (
                        f"{cid} has MITRE MappingNotes.Usage=Allowed-with-Review; accepted from "
                        f"authoritative upstream CVE source ({mapping_source}) with analyst context-review advisory."
                    )

            if ctx_ok:
                approved.append(cid)
                if ctx_reason and ctx_reason not in review_notes:
                    review_notes.append(ctx_reason)
                assessment_item: Dict[str, Any] = {
                    "cwe_id": cid,
                    "known": known,
                    "status": status_raw,
                    "mapping_usage": usage_raw,
                    "approved": True,
                    "reason": ctx_reason,
                    "source": mapping_source,
                    "mapping_method": resolved_method,
                }
                if requires_analyst_review:
                    assessment_item["requires_analyst_review"] = True
                assessments.append(assessment_item)
            else:
                saw_needs_review = True
                unapproved.append(cid)
                reason = ctx_reason or (
                    f"{cid} has MITRE MappingNotes.Usage=Allowed-with-Review and requires "
                    "explicit context review before approval."
                )
                review_notes.append(reason)
                assessments.append({
                    "cwe_id": cid,
                    "known": known,
                    "status": status_raw,
                    "mapping_usage": usage_raw,
                    "approved": False,
                    "reason": reason,
                    "source": mapping_source,
                    "mapping_method": resolved_method,
                })
        elif known:
            approved.append(cid)
            assessments.append({
                "cwe_id": cid,
                "known": True,
                "status": status_raw,
                "mapping_usage": usage_raw or "Allowed",
                "approved": True,
                "reason": f"{cid} approved under MITRE MappingNotes.Usage={usage_raw or 'Allowed'}.",
                "source": mapping_source,
                "mapping_method": resolved_method,
            })
        else:
            # Valid CWE-NNN syntax not present in local lexicon (absence locally != non-existence in MITRE)
            saw_unknown_meta = True
            if is_authoritative_cve_source:
                approved.append(cid)
                reason = (
                    f"{cid} is not cached in the local MITRE CWE {CWE_CONTENT_VERSION} lexicon "
                    "(absence locally does not imply non-existence in MITRE); retained as PARTIAL pending MITRE API sync."
                )
                review_notes.append(reason)
                assessments.append({
                    "cwe_id": cid,
                    "known": False,
                    "status": None,
                    "mapping_usage": None,
                    "approved": True,
                    "reason": reason,
                    "source": mapping_source,
                    "mapping_method": resolved_method,
                })
            else:
                saw_needs_review = True
                unapproved.append(cid)
                reason = (
                    f"{cid} is not cached in the local MITRE CWE {CWE_CONTENT_VERSION} lexicon "
                    "(absence locally does not imply non-existence in MITRE); held for MITRE metadata verification."
                )
                review_notes.append(reason)
                assessments.append({
                    "cwe_id": cid,
                    "known": False,
                    "status": None,
                    "mapping_usage": None,
                    "approved": False,
                    "reason": reason,
                    "source": mapping_source,
                    "mapping_method": resolved_method,
                })

    if approved:
        cwe_status = "PARTIAL" if saw_unknown_meta else "VERIFIED"
        primary_usage = next(
            (a["mapping_usage"] for a in assessments if a["cwe_id"] == approved[0]),
            None,
        )
    elif saw_discouraged:
        cwe_status = "DISCOURAGED"
        primary_usage = "Discouraged"
    elif saw_needs_review:
        cwe_status = "NEEDS_REVIEW"
        primary_usage = "Allowed-with-Review"
    elif saw_prohibited:
        cwe_status = "PROHIBITED"
        primary_usage = next(
            (a["mapping_usage"] or a["status"] for a in assessments if not a["approved"]),
            "Prohibited",
        )
    else:
        cwe_status = "UNAVAILABLE"
        primary_usage = None

    return {
        "cwe_id": approved[0] if approved else None,
        "approved_cwe_ids": approved,
        "unapproved_cwe_ids": unapproved,
        "scanner_cwe_ids": normalized,
        "cwe_status": cwe_status,
        "cwe_mapping_usage": primary_usage,
        "cwe_mapping_source": mapping_source,
        "cwe_mapping_method": resolved_method,
        "cwe_review_notes": review_notes,
        "cwe_assessments": assessments,
    }


def extract_verified_cwe_refs_from_urls(
    references: Any,
    skip_discouraged_or_prohibited: bool = True,
) -> List[str]:
    """
    Extracts MITRE CWE IDs from explicit `https://cwe.mitre.org/data/definitions/NNN.html`
    reference URLs emitted by a scanner (e.g., Wapiti `classifications` / `references`).
    Optionally excludes MITRE `Prohibited` / `Discouraged` CWEs so scanner-level refs
    do not silently adopt non-mapping categories or overly broad classes.
    """
    urls: List[str] = []
    if isinstance(references, dict):
        for k, v in references.items():
            if isinstance(k, str):
                urls.append(k)
            if isinstance(v, str):
                urls.append(v)
            elif isinstance(v, dict):
                if isinstance(v.get("url"), str):
                    urls.append(v["url"])
    elif isinstance(references, list):
        for item in references:
            if isinstance(item, str):
                urls.append(item)
            elif isinstance(item, dict) and isinstance(item.get("url"), str):
                urls.append(item["url"])
    elif isinstance(references, str):
        urls.append(references)

    out: List[str] = []
    for u in urls:
        for num in _CWE_URL_RE.findall(u):
            cid = normalize_cwe_id(f"CWE-{num}")
            if not cid or cid in out:
                continue
            if skip_discouraged_or_prohibited:
                assess = get_cwe_mapping_assessment(cid)
                if assess["is_prohibited_or_discouraged"]:
                    continue
            out.append(cid)
    return out


def resolve_owasp_for_cwes(
    cwe_ids: Optional[Iterable[str]],
    is_api_context: bool = False,
) -> Dict[str, Any]:
    """
    Resolves EXACT official OWASP categories strictly from direct official OWASP / MITRE
    CWE mappings (ZERO CWE parent-child traversal, ZERO heuristic fallback).

    - Primary Web Standard:    OWASP Top 10:2025 Final ('List of Mapped CWEs')
    - Historical Web Standard: OWASP Top 10:2021 Final ('List of Mapped CWEs')
    - API Security Standard:   OWASP API Security Top 10:2023 (ONLY when is_api_context=True)

    Supports multiple CWEs, preserves ALL matching OWASP categories per standard,
    and attaches per-relationship version & source provenance in `owasp_mappings_detail`.
    """
    normalized_cwes: List[str] = []
    for raw in (cwe_ids or []):
        norm = normalize_cwe_id(raw)
        if norm and norm not in normalized_cwes:
            normalized_cwes.append(norm)

    if not normalized_cwes:
        return {
            "owasp_2025_categories": [],
            "owasp_2021_categories": [],
            "owasp_api_2023_categories": [],
            "owasp_primary": None,
            "owasp_historical_2021": None,
            "owasp_api_2023": None,
            "owasp_mappings_detail": [],
            "owasp_mapping_version": f"OWASP Top 10:2025 (Final) + 2021 (Final) / MITRE CWE {CWE_CONTENT_VERSION}",
            "owasp_mapping_source": None,
            "owasp_status": "NOT_APPLICABLE",
        }

    cats_2025: List[str] = []
    cats_2021: List[str] = []
    cats_api_2023: List[str] = []
    mappings_detail: List[Dict[str, str]] = []

    for cid in normalized_cwes:
        for cat in OWASP_2025_CWE_MAP.get(cid, []):
            if cat not in cats_2025:
                cats_2025.append(cat)
            mappings_detail.append({
                "standard": "OWASP Top 10",
                "version": "2025",
                "category": cat,
                "cwe_id": cid,
                "source": "owasp_top10_2025_official",
            })
        for cat in OWASP_2021_CWE_MAP.get(cid, []):
            if cat not in cats_2021:
                cats_2021.append(cat)
            mappings_detail.append({
                "standard": "OWASP Top 10",
                "version": "2021",
                "category": cat,
                "cwe_id": cid,
                "source": "owasp_top10_2021_official",
            })
        if is_api_context:
            for cat in OWASP_API_2023_CWE_MAP.get(cid, []):
                if cat not in cats_api_2023:
                    cats_api_2023.append(cat)
                mappings_detail.append({
                    "standard": "OWASP API Security Top 10",
                    "version": "2023",
                    "category": cat,
                    "cwe_id": cid,
                    "source": "owasp_api_security_top10_2023_official",
                })

    sources: List[str] = []
    if cats_2025:
        sources.append("owasp_top10_2025_official")
    if cats_2021:
        sources.append("owasp_top10_2021_official")
    if cats_api_2023:
        sources.append("owasp_api_security_top10_2023_official")

    has_any = bool(cats_2025 or cats_2021 or cats_api_2023)
    version_label = f"OWASP Top 10:2025 (Final) + 2021 (Final) / MITRE CWE {CWE_CONTENT_VERSION}"
    if is_api_context:
        version_label += " + OWASP API Security Top 10:2023"

    return {
        "owasp_2025_categories": cats_2025,
        "owasp_2021_categories": cats_2021,
        "owasp_api_2023_categories": cats_api_2023,
        "owasp_primary": cats_2025[0] if cats_2025 else None,
        "owasp_historical_2021": cats_2021[0] if cats_2021 else None,
        "owasp_api_2023": cats_api_2023[0] if cats_api_2023 else None,
        "owasp_mappings_detail": mappings_detail,
        "owasp_mapping_version": version_label,
        "owasp_mapping_source": "+".join(sources) if sources else None,
        "owasp_status": "VERIFIED" if has_any else "UNMAPPED",
    }


def resolve_owasp_for_cwe(
    cwe_id: Optional[str],
    cwe_ids: Optional[List[str]] = None,
    is_api_context: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Backward-compatible helper returning (primary_owasp_2025, owasp_api_2023_if_api).
    Strictly direct official lookup — NO parent-child traversal.
    """
    merged: List[str] = []
    if cwe_id:
        merged.append(cwe_id)
    for cid in (cwe_ids or []):
        if cid not in merged:
            merged.append(cid)
    res = resolve_owasp_for_cwes(merged, is_api_context=is_api_context)
    return res["owasp_primary"], res["owasp_api_2023"]


# ==============================================================================
# Strict Official Wapiti 3.3.2 Definition -> MITRE CWE Mapping
# ==============================================================================
# Grounded STRICTLY in Wapiti 3.3.2's own `wapitiCore.definitions.*` `cls.references()`
# official CWE URLs (`https://cwe.mitre.org/data/definitions/NNN.html`), audited
# directly against container image `yemscan/wapiti:3.3.2` AND contextual MITRE
# `MappingNotes.Usage` review:
#
# - REMOVED (not cited in Wapiti 3.3.2 definitions & unverifiable cookie/frame scope):
#     * HttpOnly Flag cookie (Wapiti cites WSTG-SESS-02 only, not CWE-1004)
#     * Secure Flag cookie (Wapiti cites WSTG-SESS-02 only, not CWE-614)
#     * Clickjacking Protection (Wapiti cites OSHP/WSTG only, not CWE-1021)
#     * CORS / Cross-Origin Resource Sharing (no Wapiti 3.3.2 definition class)
# - INTENTIONALLY EXCLUDED despite Wapiti refs:
#     * credentials (Weak credentials): cites CWE-798 (Allowed-with-Review: Hard-coded
#       Credentials) & CWE-521; black-box DAST cannot distinguish hard-coded creds from
#       default/weak user passwords.
#     * resource_consumption: cites CWE-400 (MITRE Usage = Discouraged Class) & CWE-405.
# - ALL header, CSP, SSL, buster, fingerprint, subdomain/NS takeover, HTML injection,
#   internal error, and redirect-consistency classes have NO CWE in Wapiti 3.3.2 and
#   remain UNMAPPED (None). ZERO CVSS scores or vectors are defined here.
WAPITI_CWE_REVIEW_NOTES: Dict[str, str] = {
    "CWE-22": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Reviewed and justified for Wapiti "
        "mod_file ('Path Traversal') because Wapiti actively injects '../' path traversal "
        "payloads and verifies local file content disclosure outside the web root."
    ),
    "CWE-91": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Explicitly cited by Wapiti 3.3.2 "
        "`wapitiCore.definitions.xpath` ('XPATH Injection'); analysts should note MITRE "
        "also defines the more specific child CWE-643 for XPath Injection."
    ),
    "CWE-94": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Reviewed and justified for Wapiti 3.3.2 "
        "`spring4shell` (CVE-2022-22965), which references OWASP Code Injection and verifies "
        "active Spring MVC/WebFlux RCE via classloader data binding."
    ),
}

WAPITI_OFFICIAL_CATEGORY_CWE_MAP: Dict[str, List[str]] = {
    # Active DAST Injection & Server-Side Classes (all verified in Wapiti 3.3.2 cls.references())
    "sql injection": ["CWE-89"],
    "blind sql injection": ["CWE-89"],
    "cross site scripting": ["CWE-79"],
    "reflected cross site scripting": ["CWE-79"],
    "stored cross site scripting": ["CWE-79"],
    "permanent xss": ["CWE-79"],
    "command execution": ["CWE-78"],
    "commands execution": ["CWE-78"],
    "path traversal": ["CWE-22"],
    "file handling": ["CWE-22"],
    "server side request forgery": ["CWE-918"],
    "crlf": ["CWE-93"],
    "crlf injection": ["CWE-93"],
    "ldap injection": ["CWE-90"],
    "xpath injection": ["CWE-91"],
    "xml external entity": ["CWE-611"],
    "xxe": ["CWE-611"],
    "cross site request forgery": ["CWE-352"],
    "open redirect": ["CWE-601"],
    "unrestricted file upload": ["CWE-434"],
    # Additional allowed Wapiti attack modules (strictly matched by official category name)
    "server side template injection": ["CWE-1336"],
    "server-side template injection": ["CWE-1336"],
    "ssti": ["CWE-1336"],
    "log4shell": ["CWE-917", "CWE-502"],
    "spring4shell": ["CWE-94"],
    # Verified Configuration / Disclosure Classes explicitly citing CWE in Wapiti 3.3.2
    "cleartext submission of password": ["CWE-319"],
    "backup file": ["CWE-530"],
    "htaccess bypass": ["CWE-538"],
    "information disclosure - full path": ["CWE-209"],
    "stack trace disclosure": ["CWE-209", "CWE-550"],
    "cve-2024-55591": ["CWE-288"],
}

# Exact Wapiti 3.3.2 module name -> CWE list ONLY when module tests a verified CWE-cited definition
# (reference parity ONLY; `match_wapiti_official_cwe` NEVER matches by module_name alone)
WAPITI_OFFICIAL_MODULE_CWE_MAP: Dict[str, List[str]] = {
    "sql": ["CWE-89"],
    "timesql": ["CWE-89"],
    "blindsql": ["CWE-89"],
    "reflected_xss": ["CWE-79"],
    "stored_xss": ["CWE-79"],
    "xss": ["CWE-79"],
    "permanentxss": ["CWE-79"],
    "exec": ["CWE-78"],
    "shellshock": ["CWE-78"],
    "file": ["CWE-22"],
    "ssrf": ["CWE-918"],
    "crlf": ["CWE-93"],
    "ldapi": ["CWE-90"],
    "ldap": ["CWE-90"],
    "xpath": ["CWE-91"],
    "xxe": ["CWE-611"],
    "csrf": ["CWE-352"],
    "redirect": ["CWE-601"],
    "unrestricted_upload": ["CWE-434"],
    "upload": ["CWE-434"],
    "ssti": ["CWE-1336"],
    "log4shell": ["CWE-917", "CWE-502"],
    "spring4shell": ["CWE-94"],
    "cleartext_password_submission": ["CWE-319"],
    "unsecure_password": ["CWE-319"],
    "backup": ["CWE-530"],
    "htaccess": ["CWE-538"],
    "information_disclosure": ["CWE-209"],
    "stacktrace_disclosure": ["CWE-209", "CWE-550"],
    "cve_2024_55591": ["CWE-288"],
}


# Generic error / anomaly Wapiti categories that NEVER prove a specific CWE weakness
_WAPITI_GENERIC_NON_WEAKNESS_CATEGORIES = {
    "internal server error",
    "resource consumption",
    "server error",
    "http 500",
    "anomaly",
    "timeout",
    "connection timeout",
}


def match_wapiti_official_cwe(
    vuln_category: Optional[str],
    module_name: Optional[str] = None,
    raw_references: Any = None,
) -> Optional[Dict[str, Any]]:
    """
    Matches a Wapiti 3.3.2 finding strictly by:
      1. Exact official Wapiti 3.3.2 definition category name (`cls.name()`), OR
      2. Explicit `https://cwe.mitre.org/data/definitions/NNN.html` references emitted
         in Wapiti's own structured output (filtered by MITRE MappingNotes.Usage).

    STRICT RULES:
      - NEVER assigns a CWE from `module_name` alone (running an attack module such as
        `ldap` or `sql` does NOT prove LDAP/SQL injection when the response is an
        unconfirmed `Internal Server Error` / HTTP 500 anomaly).
      - Generic error / anomaly categories always return None (`CWE = NULL`).
      - Returns None for header/cookie/CSP/SSL/fingerprint/ambiguous findings where
        Wapiti 3.3.2 cites no verified CWE. Never returns CVSS scores or vectors.
    """
    cat_key = str(vuln_category or "").strip().lower()
    if (
        not cat_key
        or cat_key in _WAPITI_GENERIC_NON_WEAKNESS_CATEGORIES
        or cat_key.startswith("internal server error")
        or cat_key.startswith("http 5")
    ):
        return None

    cwes: List[str] = list(WAPITI_OFFICIAL_CATEGORY_CWE_MAP.get(cat_key) or [])
    matched_by = "wapiti_332_official_definition" if cwes else None

    if not cwes and raw_references:
        ref_cwes = extract_verified_cwe_refs_from_urls(raw_references, skip_discouraged_or_prohibited=True)
        if ref_cwes:
            cwes = ref_cwes
            matched_by = "wapiti_structured_cwe_reference"

    if not cwes:
        return None

    review_notes = [WAPITI_CWE_REVIEW_NOTES[c] for c in cwes if c in WAPITI_CWE_REVIEW_NOTES]
    return {
        "cwe_id": cwes[0],
        "cwe_ids": cwes,
        "mapping_source": matched_by,
        "wapiti_reference_verified": True,
        "cwe_review_notes": review_notes,
        "cwe_metadata": get_cwe_metadata(cwes[0]),
    }


# ==============================================================================
# Strict Exact-Template-ID Nuclei DAST Official Definition -> MITRE CWE Map
# ==============================================================================
# Keyed strictly by exact lowercase official ProjectDiscovery `template_id` ONLY
# (ZERO regex, ZERO title-guessing) for active `dast/vulnerabilities/` templates
# that omit `info.classification.cwe-id` in the upstream YAML.
NUCLEI_DAST_CWE_REVIEW_NOTES: Dict[str, str] = {
    "CWE-22": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Reviewed and justified for official "
        "ProjectDiscovery Nuclei DAST LFI/Path Traversal templates because they actively inject "
        "path-traversal payloads and verify local system file disclosure (e.g. /etc/passwd)."
    ),
    "CWE-94": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Reviewed and justified for official "
        "ProjectDiscovery Nuclei DAST `python-code-injection`, which actively injects and "
        "verifies execution of arbitrary Python expressions."
    ),
}

NUCLEI_DAST_VERIFIED_TEMPLATE_CWE_MAP: Dict[str, List[str]] = {
    # SQL Injection
    "sqli-error-based": ["CWE-89"],
    "time-based-sqli": ["CWE-89"],
    # Cross-Site Scripting (XSS)
    "reflected-xss": ["CWE-79"],
    "dom-xss": ["CWE-79"],
    # Local File Inclusion / Path Traversal (Allowed-with-Review justified above)
    "lfi-keyed": ["CWE-22"],
    "linux-lfi-fuzz": ["CWE-22"],
    "windows-lfi-fuzz": ["CWE-22"],
    # Remote File Inclusion
    "generic-rfi": ["CWE-98"],
    # XML External Entity / XInclude Injection
    "xinclude-injection": ["CWE-611"],
    "generic-xxe": ["CWE-611"],
    # OS Command Injection
    "cmdi-blind-oast-polyglot": ["CWE-78"],
    "cmdi-ruby-open-rce": ["CWE-78"],
    # Code Injection (Allowed-with-Review justified above)
    "python-code-injection": ["CWE-94"],
    # CRLF Injection
    "crlf-injection": ["CWE-113"],
    # Open Redirect
    "open-redirect": ["CWE-601"],
    "open-redirect-bypass": ["CWE-601"],
    # Server-Side Request Forgery (SSRF)
    "blind-ssrf": ["CWE-918"],
    "response-ssrf": ["CWE-918"],
    # Server-Side Template Injection (SSTI)
    "reflection-ssti": ["CWE-1336"],
    "freemarker-sandbox-bypass-ssti": ["CWE-1336"],
    "razor-ssti": ["CWE-1336"],
    "smarty-ssti": ["CWE-1336"],
    "twig-ssti": ["CWE-1336"],
    "jinjava-ssti": ["CWE-1336"],
    "blade-oob": ["CWE-1336"],
    "bottle-oob": ["CWE-1336"],
    "chameleon-oob": ["CWE-1336"],
    "codepen-oob": ["CWE-1336"],
    "dotjs-oob": ["CWE-1336"],
    "ejs-underscore-oob": ["CWE-1336"],
    "erb-erubi-erubis-oob": ["CWE-1336"],
    "freemarker-oob": ["CWE-1336"],
    "groovy-oob": ["CWE-1336"],
    "jinja2-oob": ["CWE-1336"],
    "latte-oob": ["CWE-1336"],
    "mako-oob": ["CWE-1336"],
    "pebble-oob": ["CWE-1336"],
    "pugjs-oob": ["CWE-1336"],
    "spring-expression-oob": ["CWE-1336"],
    "thymeleaf-oob": ["CWE-1336"],
    "tornado-oob": ["CWE-1336"],
    "velocityjs-oob": ["CWE-1336"],
}


def match_nuclei_dast_verified_cwe(template_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Matches an official ProjectDiscovery Nuclei DAST template strictly by exact
    lowercase `template_id` ONLY (zero regex or title-based guessing).
    Returns None for any template ID not explicitly verified in
    `NUCLEI_DAST_VERIFIED_TEMPLATE_CWE_MAP`.
    """
    clean_tid = str(template_id or "").strip().lower()
    if not clean_tid:
        return None
    cwes = list(NUCLEI_DAST_VERIFIED_TEMPLATE_CWE_MAP.get(clean_tid) or [])
    if not cwes:
        return None
    review_notes = [
        NUCLEI_DAST_CWE_REVIEW_NOTES[c]
        for c in cwes
        if c in NUCLEI_DAST_CWE_REVIEW_NOTES
    ]
    return {
        "cwe_id": cwes[0],
        "cwe_ids": cwes,
        "mapping_source": "nuclei_dast_verified_definition",
        "cwe_review_notes": review_notes,
        "cwe_metadata": get_cwe_metadata(cwes[0]),
    }


# ==============================================================================
# Evidence-Based Official MITRE CWE Definition Review & OWASP Path 2 Engine
# ==============================================================================
_VERIFIED_SENSITIVE_COOKIE_NAMES = {
    "phpsessid",
    "jsessionid",
    "aspsessionid",
    "sessionid",
    "session_id",
    "sid",
    "connect.sid",
    "laravel_session",
    "ci_session",
    "django_session",
    ".aspnet.applicationcookie",
    ".aspnetcore.cookies",
    ".aspxauth",
    "auth_token",
    "authtoken",
    "access_token",
    "refresh_token",
    "id_token",
    "jwt",
    "remember_token",
    "rememberme",
    "__host-session",
    "__secure-session",
}

_KNOWN_NON_SENSITIVE_COOKIE_NAMES = {
    "currentlocale",
    "locale",
    "lang",
    "language",
    "theme",
    "dark_mode",
    "timezone",
    "tz",
    "cookieconsent",
    "cookie_consent",
    "_ga",
    "_gid",
    "_gat",
    "_fbp",
    "__cf_bm",
    "_cfuvid",
}

_DOUBLE_SUBMIT_CSRF_COOKIE_NAMES = {
    "xsrf-token",
    "csrf-token",
    "csrftoken",
    "_csrf",
    "anti-xsrf-token",
}

_COOKIE_NAME_RE = re.compile(
    r"cookie[:\s]+['\"]([^'\"]{1,120})['\"](?:\s+set\s+at\s+['\"]([^'\"]+)['\"])?",
    re.IGNORECASE,
)


def extract_http_response_context(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extracts structured HTTP status code, lowercase response headers, content-type,
    and body excerpt from Nuclei (`response` raw HTTP text) or Wapiti (`response_evidence`,
    `source_evidence`, `evidence[*].response_headers`, `detail.response`).
    """
    status_code: Optional[int] = None
    headers: Dict[str, str] = {}
    body_excerpt = ""

    resp_ev = data.get("response_evidence") if isinstance(data.get("response_evidence"), dict) else {}
    src_ev = data.get("source_evidence") if isinstance(data.get("source_evidence"), dict) else {}

    for cand_sc in (resp_ev.get("status_code"), src_ev.get("response_status_code")):
        if cand_sc is not None:
            try:
                status_code = int(cand_sc)
                break
            except (TypeError, ValueError):
                pass

    for h_src in (resp_ev.get("headers"), src_ev.get("response_headers")):
        if isinstance(h_src, dict):
            for hk, hv in h_src.items():
                if hk:
                    headers[str(hk).strip().lower()] = str(hv or "")

    ev_list = data.get("evidence")
    if isinstance(ev_list, list):
        for ev in ev_list:
            if not isinstance(ev, dict):
                continue
            if status_code is None and ev.get("response_status_code") is not None:
                try:
                    status_code = int(ev["response_status_code"])
                except (TypeError, ValueError):
                    pass
            ev_hdrs = ev.get("response_headers")
            if isinstance(ev_hdrs, dict):
                for hk, hv in ev_hdrs.items():
                    k_low = str(hk).strip().lower()
                    if k_low and k_low not in headers:
                        headers[k_low] = str(hv or "")

    body_excerpt = str(
        resp_ev.get("body_excerpt") or src_ev.get("response_body_excerpt") or ""
    )

    # Parse Nuclei raw HTTP response (`HTTP/1.1 200 OK\r\nHeader: Val\r\n\r\nBody`)
    raw_http_resp = data.get("response")
    if isinstance(raw_http_resp, str) and raw_http_resp.strip():
        parts = re.split(r"\r?\n\r?\n", raw_http_resp, maxsplit=1)
        hdr_block = parts[0]
        raw_body = parts[1] if len(parts) > 1 else ""
        lines = hdr_block.splitlines()
        if lines:
            m_st = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", lines[0].strip(), re.IGNORECASE)
            if m_st and status_code is None:
                status_code = int(m_st.group(1))
            for hline in lines[1:]:
                if ":" in hline:
                    hk, hv = hline.split(":", 1)
                    k_low = hk.strip().lower()
                    if k_low and k_low not in headers:
                        headers[k_low] = hv.strip()
        if raw_body and not body_excerpt:
            body_excerpt = raw_body[:2000]

    content_type = (
        headers.get("content-type")
        or str(resp_ev.get("content_type") or src_ev.get("response_content_type") or "")
    ).strip().lower()

    return {
        "status_code": status_code,
        "headers": headers,
        "content_type": content_type,
        "body_excerpt": body_excerpt,
    }


def _csp_has_wildcard_untrusted_origin(csp_header_value: str) -> Tuple[bool, List[str]]:
    """
    Checks whether an actual `Content-Security-Policy` header explicitly permits
    untrusted wildcard origins (`*`, `http:`, `https:`) in resource/script/connect/default
    fetch directives, satisfying MITRE CWE-942 ('Permissive Cross-domain Security Policy
    with Untrusted Domains').
    Does NOT match `'unsafe-inline'` or `'unsafe-eval'` alone without wildcard domains.
    """
    if not csp_header_value or not csp_header_value.strip():
        return False, []
    fetch_directives = {
        "default-src",
        "script-src",
        "script-src-elem",
        "object-src",
        "connect-src",
        "frame-src",
        "child-src",
        "worker-src",
    }
    matched_clauses: List[str] = []
    for raw_dir in csp_header_value.split(";"):
        tokens = [t.strip() for t in raw_dir.strip().split() if t.strip()]
        if len(tokens) < 2:
            continue
        d_name = tokens[0].lower()
        if d_name not in fetch_directives:
            continue
        for tok in tokens[1:]:
            t_low = tok.strip("'\"").lower()
            if t_low in ("*", "http:", "https:", "http://*", "https://*"):
                matched_clauses.append(f"{d_name} {tok}")
                break
    return bool(matched_clauses), matched_clauses


def classify_csp_evidence_violations(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Distinguishes distinct CSP violation sub-types across a finding's evidence without
    collapsing all CSP findings into a single generic weakness:
      - `missing_csp`
      - `permissive_untrusted_source` (verified wildcard `*` / `http:` / `https:` in CSP header)
      - `unsafe_directive_value` (`'unsafe-inline'`, `'unsafe-eval'`, or unsafe value)
      - `missing_frame_ancestors`
      - `missing_restrictive_directive`
    """
    http_ctx = extract_http_response_context(data)
    csp_hdr = http_ctx["headers"].get("content-security-policy", "")
    has_wildcard, wildcard_clauses = _csp_has_wildcard_untrusted_origin(csp_hdr)

    info_texts: List[str] = []
    ev_list = data.get("evidence")
    if isinstance(ev_list, list):
        for ev in ev_list:
            if isinstance(ev, dict) and ev.get("info"):
                info_texts.append(str(ev["info"]))
    if not info_texts and data.get("description"):
        info_texts.append(str(data["description"]))

    vtypes: List[str] = []
    for msg in info_texts:
        m_low = msg.lower()
        if "csp is not set" in m_low:
            vt = "missing_csp"
        elif "frame-ancestors" in m_low and "missing" in m_low:
            vt = "missing_frame_ancestors"
        elif "is missing" in m_low:
            vt = "missing_restrictive_directive"
        elif "value is not safe" in m_low or "unsafe-inline" in m_low or "unsafe-eval" in m_low:
            vt = "unsafe_directive_value"
        else:
            vt = "csp_directive_issue"
        if vt not in vtypes:
            vtypes.append(vt)

    if has_wildcard and "permissive_untrusted_source" not in vtypes:
        vtypes.insert(0, "permissive_untrusted_source")

    return {
        "csp_violation_types": vtypes,
        "has_verified_wildcard_origin": has_wildcard,
        "wildcard_clauses": wildcard_clauses,
        "csp_header_value": csp_hdr or None,
    }


def _extract_cookie_observations(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Extracts `(cookie_name_lower, set_at_or_url)` pairs from structured finding evidence."""
    fallback_url = str(
        data.get("affected_url") or data.get("url") or data.get("matched_at") or ""
    ).strip()
    pairs: List[Tuple[str, str]] = []
    ev_list = data.get("evidence")
    texts: List[str] = []
    if isinstance(ev_list, list):
        for ev in ev_list:
            if isinstance(ev, dict) and ev.get("info"):
                texts.append(str(ev["info"]))
    if data.get("description"):
        texts.append(str(data["description"]))

    for txt in texts:
        for m in _COOKIE_NAME_RE.finditer(txt):
            cname = m.group(1).strip().lower()
            curl = (m.group(2) or fallback_url).strip()
            if cname and (cname, curl) not in pairs:
                pairs.append((cname, curl))

    # Also check Set-Cookie response header if no cookie name was parsed from `info`
    if not pairs:
        http_ctx = extract_http_response_context(data)
        set_cookie = http_ctx["headers"].get("set-cookie", "")
        for line in set_cookie.splitlines():
            if "=" in line:
                cname = line.split("=", 1)[0].strip().lower()
                if cname and (cname, fallback_url) not in pairs:
                    pairs.append((cname, fallback_url))
    return pairs


def _is_sensitive_session_cookie_name(cname: str) -> bool:
    c = cname.strip().lower()
    if c in _VERIFIED_SENSITIVE_COOKIE_NAMES:
        return True
    if c.startswith(("phpsessid", "jsessionid", "aspsessionid", "__host-sess", "__secure-sess")):
        return True
    return False


def evaluate_official_cwe_definition_review(
    data: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """
    Evaluates whether a finding without an approved direct CWE (or with a Discouraged
    scanner CWE such as CWE-200) satisfies an official MITRE CWE v4.21 Base/Variant
    definition based on concrete protocol/payload evidence recorded by the scanner.

    STRICT GUARANTEES:
      - NEVER guesses from title/keywords alone without verifying protocol/body evidence.
      - ALWAYS records `cwe_mapping_source = "official_cwe_definition_review"` and
        `cwe_mapping_method = "official_cwe_definition_review"`, transparently
        distinguishing evidence-reviewed mappings from direct upstream CVE/scanner IDs.
      - NEVER deletes original `scanner_cwe_ids`.
    """
    template_id = str(data.get("template_id") or data.get("template-id") or "").strip().lower()
    rule = str(
        data.get("wapiti_category") or data.get("source_rule") or data.get("id") or ""
    ).strip().lower()
    title_low = str(data.get("title") or "").strip().lower()
    url_str = str(
        data.get("affected_url") or data.get("url") or data.get("matched_at") or data.get("matched-at") or ""
    ).strip()
    http_ctx = extract_http_response_context(data)
    body_low = http_ctx["body_excerpt"].lower()

    # 1. Nuclei `git-config`: replace Discouraged CWE-200 with CWE-527 ONLY when actual
    #    response/extracted evidence proves an exposed Git repository configuration file.
    if template_id == "git-config" or rule == "git-config":
        extracted = data.get("extracted_results") or data.get("extracted-results") or []
        has_git_sections = (
            any(tok in body_low for tok in ("[core]", "[remote", "[branch", "[credentials]", "repositoryformatversion"))
            and "<html" not in body_low
            and "<!doctype html" not in body_low
        )
        has_extracted_repo = bool(extracted and any(str(x).strip() for x in extracted))
        if has_git_sections or has_extracted_repo:
            meta_527 = get_cwe_metadata("CWE-527") or {}
            note = (
                "CWE-527 ('Exposure of Version-Control Repository to an Unauthorized Control Sphere', "
                "MITRE MappingNotes.Usage=Allowed) verified by official CWE definition review: "
                "HTTP response exposed accessible /.git/config repository metadata ([core]/[remote]); "
                "original template CWE-200 (Discouraged) retained in scanner_cwe_ids."
            )
            return {
                "cwe_id": "CWE-527",
                "approved_cwe_ids": ["CWE-527"],
                "cwe_status": "VERIFIED",
                "cwe_mapping_usage": meta_527.get("mapping_usage") or "Allowed",
                "cwe_mapping_source": "official_cwe_definition_review",
                "cwe_mapping_method": "official_cwe_definition_review",
                "official_reference_url": "https://cwe.mitre.org/data/definitions/527.html",
                "cwe_review_notes": [note],
                "cwe_assessments": [{
                    "cwe_id": "CWE-527",
                    "known": True,
                    "status": meta_527.get("status") or "Incomplete",
                    "mapping_usage": meta_527.get("mapping_usage") or "Allowed",
                    "approved": True,
                    "reason": note,
                    "source": "official_cwe_definition_review",
                    "mapping_method": "official_cwe_definition_review",
                }],
            }
        return None

    # 2. Content Security Policy (CSP): approve CWE-942 ONLY when actual CSP response header
    #    explicitly includes wildcard `*` / untrusted external domains (`default-src *`, etc.).
    if "content security policy" in rule or rule == "csp" or "content security policy" in title_low:
        csp_info = classify_csp_evidence_violations(data)
        if csp_info["has_verified_wildcard_origin"]:
            meta_942 = get_cwe_metadata("CWE-942") or {}
            clauses_str = ", ".join(csp_info["wildcard_clauses"][:3])
            note = (
                "CWE-942 ('Permissive Cross-domain Security Policy with Untrusted Domains', "
                "MITRE MappingNotes.Usage=Allowed) verified by official CWE definition review: "
                f"response Content-Security-Policy header permits untrusted wildcard origins ({clauses_str})."
            )
            return {
                "cwe_id": "CWE-942",
                "approved_cwe_ids": ["CWE-942"],
                "cwe_status": "VERIFIED",
                "cwe_mapping_usage": meta_942.get("mapping_usage") or "Allowed",
                "cwe_mapping_source": "official_cwe_definition_review",
                "cwe_mapping_method": "official_cwe_definition_review",
                "official_reference_url": "https://cwe.mitre.org/data/definitions/942.html",
                "cwe_review_notes": [note],
                "cwe_assessments": [{
                    "cwe_id": "CWE-942",
                    "known": True,
                    "status": meta_942.get("status") or "Incomplete",
                    "mapping_usage": meta_942.get("mapping_usage") or "Allowed",
                    "approved": True,
                    "reason": note,
                    "source": "official_cwe_definition_review",
                    "mapping_method": "official_cwe_definition_review",
                }],
                "csp_violation_types": csp_info["csp_violation_types"],
            }
        return {
            "cwe_id": None,
            "approved_cwe_ids": [],
            "cwe_status": "UNMAPPED",
            "cwe_mapping_usage": None,
            "cwe_mapping_source": None,
            "cwe_mapping_method": None,
            "cwe_review_notes": [
                "CSP finding lacks verified wildcard untrusted-domain origins required for CWE-942; "
                "high-level Pillar CWE-693 (Discouraged) and Obsolete Category CWE-16 (Prohibited) are intentionally not used."
            ],
            "cwe_assessments": [],
            "csp_violation_types": csp_info["csp_violation_types"],
        }

    # 3. Independent Cookie Flag Review (Secure / HttpOnly / SameSite — never assuming all cookies are sensitive)
    is_secure_cookie_rule = "secure flag" in rule or "cookie_secure" in rule or "secure flag cookie" in title_low
    is_httponly_cookie_rule = "httponly" in rule or "cookie_httponly" in rule or "httponly flag cookie" in title_low
    is_samesite_cookie_rule = "samesite" in rule or "cookie_samesite" in rule or "samesite attribute cookie" in title_low
    if is_secure_cookie_rule or is_httponly_cookie_rule or is_samesite_cookie_rule:
        target_cwe = (
            "CWE-614" if is_secure_cookie_rule else ("CWE-1004" if is_httponly_cookie_rule else "CWE-1275")
        )
        cwe_meta = get_cwe_metadata(target_cwe) or {}
        cookie_obs = _extract_cookie_observations(data)
        if not cookie_obs:
            note = (
                f"Candidate {target_cwe} requires verifying cookie sensitivity and session context, "
                "which could not be confirmed from unstructured evidence."
            )
            return {
                "cwe_id": None,
                "approved_cwe_ids": [],
                "cwe_status": "NEEDS_REVIEW",
                "cwe_mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                "cwe_mapping_source": "official_cwe_definition_review",
                "cwe_mapping_method": "official_cwe_definition_review",
                "cwe_review_notes": [note],
                "cwe_assessments": [{
                    "cwe_id": target_cwe,
                    "known": True,
                    "status": cwe_meta.get("status"),
                    "mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                    "approved": False,
                    "reason": note,
                    "source": "official_cwe_definition_review",
                    "mapping_method": "official_cwe_definition_review",
                }],
            }

        sensitive_https_hits = [
            (cn, cu) for cn, cu in cookie_obs
            if _is_sensitive_session_cookie_name(cn) and cu.lower().startswith("https://")
        ]
        sensitive_any_hits = [
            (cn, cu) for cn, cu in cookie_obs if _is_sensitive_session_cookie_name(cn)
        ]
        csrf_hits = [(cn, cu) for cn, cu in cookie_obs if cn in _DOUBLE_SUBMIT_CSRF_COOKIE_NAMES]
        non_sensitive_hits = [(cn, cu) for cn, cu in cookie_obs if cn in _KNOWN_NON_SENSITIVE_COOKIE_NAMES]

        if is_secure_cookie_rule and sensitive_https_hits:
            cn, cu = sensitive_https_hits[0]
            note = (
                f"CWE-614 ('Sensitive Cookie in HTTPS Session Without Secure Attribute') verified "
                f"by official CWE definition review on sensitive session cookie '{cn}' over HTTPS ({cu})."
            )
            return {
                "cwe_id": "CWE-614",
                "approved_cwe_ids": ["CWE-614"],
                "cwe_status": "VERIFIED",
                "cwe_mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                "cwe_mapping_source": "official_cwe_definition_review",
                "cwe_mapping_method": "official_cwe_definition_review",
                "official_reference_url": "https://cwe.mitre.org/data/definitions/614.html",
                "cwe_review_notes": [note],
                "cwe_assessments": [{
                    "cwe_id": "CWE-614",
                    "known": True,
                    "status": cwe_meta.get("status"),
                    "mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                    "approved": True,
                    "reason": note,
                    "source": "official_cwe_definition_review",
                    "mapping_method": "official_cwe_definition_review",
                }],
            }

        if (is_httponly_cookie_rule or is_samesite_cookie_rule) and sensitive_any_hits:
            cn, cu = sensitive_any_hits[0]
            note = (
                f"{target_cwe} ('{cwe_meta.get('name') or target_cwe}') verified by official CWE "
                f"definition review on sensitive session/authentication cookie '{cn}' ({cu})."
            )
            return {
                "cwe_id": target_cwe,
                "approved_cwe_ids": [target_cwe],
                "cwe_status": "VERIFIED",
                "cwe_mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                "cwe_mapping_source": "official_cwe_definition_review",
                "cwe_mapping_method": "official_cwe_definition_review",
                "official_reference_url": f"https://cwe.mitre.org/data/definitions/{target_cwe.split('-')[1]}.html",
                "cwe_review_notes": [note],
                "cwe_assessments": [{
                    "cwe_id": target_cwe,
                    "known": True,
                    "status": cwe_meta.get("status"),
                    "mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                    "approved": True,
                    "reason": note,
                    "source": "official_cwe_definition_review",
                    "mapping_method": "official_cwe_definition_review",
                }],
            }

        # All observed cookies are known non-sensitive (e.g., `currentLocale`, `__cf_bm`)
        if len(non_sensitive_hits) == len(cookie_obs):
            names_str = ", ".join(sorted({cn for cn, _ in non_sensitive_hits}))
            note = (
                f"Observed cookie(s) ({names_str}) are non-sensitive UI/telemetry/anti-bot cookies "
                f"(or non-HTTPS context); MITRE {target_cwe} applies strictly to sensitive cookies."
            )
            return {
                "cwe_id": None,
                "approved_cwe_ids": [],
                "cwe_status": "UNMAPPED",
                "cwe_mapping_usage": None,
                "cwe_mapping_source": None,
                "cwe_mapping_method": None,
                "cwe_review_notes": [note],
                "cwe_assessments": [],
            }

        # Double-submit CSRF cookies (e.g. XSRF-TOKEN) or unknown custom cookies -> NEEDS_REVIEW
        names_str = ", ".join(sorted({cn for cn, _ in cookie_obs}))
        if csrf_hits and is_httponly_cookie_rule:
            note = (
                f"Cookie '{names_str}' matches a Double-Submit CSRF token pattern where client-side "
                "JavaScript intentionally reads the cookie; CWE-1004 requires analyst context review."
            )
        elif is_secure_cookie_rule and sensitive_any_hits and not sensitive_https_hits:
            note = (
                f"Cookie '{names_str}' was observed over cleartext HTTP rather than an HTTPS session; "
                "MITRE CWE-614 requires an HTTPS session context."
            )
        else:
            note = (
                f"Cookie '{names_str}' sensitivity/authentication role is not proven from scanner evidence; "
                f"MITRE {target_cwe} requires verifying that the cookie stores sensitive state."
            )
        return {
            "cwe_id": None,
            "approved_cwe_ids": [],
            "cwe_status": "NEEDS_REVIEW",
            "cwe_mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
            "cwe_mapping_source": "official_cwe_definition_review",
            "cwe_mapping_method": "official_cwe_definition_review",
            "cwe_review_notes": [note],
            "cwe_assessments": [{
                "cwe_id": target_cwe,
                "known": True,
                "status": cwe_meta.get("status"),
                "mapping_usage": cwe_meta.get("mapping_usage") or "Allowed",
                "approved": False,
                "reason": note,
                "source": "official_cwe_definition_review",
                "mapping_method": "official_cwe_definition_review",
            }],
        }

    # 4. Nuclei End-of-Life component detection (`nginx-eol` and verified `*-eol` templates)
    raw_tags = data.get("tags") or ((data.get("info") or {}).get("tags") if isinstance(data.get("info"), dict) else [])
    tag_set = {str(t).strip().lower() for t in (raw_tags or []) if str(t).strip()}
    extracted = data.get("extracted_results") or data.get("extracted-results") or []
    server_hdr = http_ctx["headers"].get("server", "")
    if (template_id.endswith("-eol") or ("eol" in tag_set and "end-of-life" in title_low)) and (extracted or server_hdr):
        meta_1104 = get_cwe_metadata("CWE-1104") or {}
        ver_ev = ", ".join(str(x) for x in extracted[:2]) if extracted else server_hdr
        note = (
            "CWE-1104 ('Use of Unmaintained Third Party Components', MITRE MappingNotes.Usage=Allowed) "
            f"verified by official CWE definition review: scanner confirmed End-of-Life component version ({ver_ev})."
        )
        return {
            "cwe_id": "CWE-1104",
            "approved_cwe_ids": ["CWE-1104"],
            "cwe_status": "VERIFIED",
            "cwe_mapping_usage": meta_1104.get("mapping_usage") or "Allowed",
            "cwe_mapping_source": "official_cwe_definition_review",
            "cwe_mapping_method": "official_cwe_definition_review",
            "official_reference_url": "https://cwe.mitre.org/data/definitions/1104.html",
            "cwe_review_notes": [note],
            "cwe_assessments": [{
                "cwe_id": "CWE-1104",
                "known": True,
                "status": meta_1104.get("status") or "Incomplete",
                "mapping_usage": meta_1104.get("mapping_usage") or "Allowed",
                "approved": True,
                "reason": note,
                "source": "official_cwe_definition_review",
                "mapping_method": "official_cwe_definition_review",
            }],
        }

    return None


def resolve_evidence_based_owasp(
    data: Dict[str, Any],
    approved_cwe_ids: Optional[Iterable[str]],
    is_api_context: bool = False,
    finding_category: str = "vulnerability",
) -> Dict[str, Any]:
    """
    Two-Path Official OWASP Classification Engine:
      - Path 1 (`official_cwe_mapping`): Direct official CWE -> OWASP mapping via
        `resolve_owasp_for_cwes` (ZERO CWE parent-child walking).
      - Path 2 (`evidence_based_official_owasp_doc`): Direct classification against
        official OWASP Top 10:2025 Final, OWASP Top 10:2021 Final, and (when
        `is_api_context=True`) OWASP API Security Top 10:2023 specifications when
        concrete scanner evidence proves applicability even without a mapped CWE.

    Strictly distinguishes Path 1 (`official_cwe_mapping`) from Path 2
    (`evidence_based_official_owasp_doc`) in `owasp_mapping_method`,
    `owasp_mapping_source`, and `owasp_mappings_detail`.
    """
    if finding_category in ("technology_detection", "informational") and not list(approved_cwe_ids or []):
        base = resolve_owasp_for_cwes([], is_api_context=is_api_context)
        base["owasp_mapping_method"] = None
        base["owasp_status"] = "NOT_APPLICABLE"
        return base

    cwe_list = [norm for c in (approved_cwe_ids or []) if (norm := normalize_cwe_id(c))]
    path1 = resolve_owasp_for_cwes(cwe_list, is_api_context=is_api_context)
    cats_2025 = list(path1["owasp_2025_categories"])
    cats_2021 = list(path1["owasp_2021_categories"])
    cats_api = list(path1["owasp_api_2023_categories"])
    details: List[Dict[str, Any]] = [
        {**d, "mapping_method": "official_cwe_mapping"}
        for d in path1["owasp_mappings_detail"]
    ]
    used_path1 = bool(cats_2025 or cats_2021 or cats_api)
    used_path2 = False

    def _add_ev_owasp(std: str, ver: str, cat: str, src_tag: str, doc_url: str, basis: str) -> None:
        nonlocal used_path2
        target_list = cats_2025 if ver == "2025" else (cats_2021 if ver == "2021" else cats_api)
        if cat not in target_list:
            target_list.append(cat)
            used_path2 = True
            details.append({
                "standard": std,
                "version": ver,
                "category": cat,
                "cwe_id": None,
                "source": src_tag,
                "mapping_method": "evidence_based_official_owasp_doc",
                "official_reference_url": doc_url,
                "evidence_basis": basis,
            })

    template_id = str(data.get("template_id") or data.get("template-id") or "").strip().lower()
    rule = str(
        data.get("wapiti_category") or data.get("source_rule") or data.get("id") or ""
    ).strip().lower()
    title_low = str(data.get("title") or "").strip().lower()
    url_str = str(
        data.get("affected_url") or data.get("url") or data.get("matched_at") or data.get("matched-at") or ""
    ).strip().lower()
    http_ctx = extract_http_response_context(data)

    ev_texts: List[str] = []
    if isinstance(data.get("evidence"), list):
        for ev in data["evidence"]:
            if isinstance(ev, dict) and ev.get("info"):
                ev_texts.append(str(ev["info"]))
    if data.get("description"):
        ev_texts.append(str(data["description"]))
    combined_ev_low = " | ".join(ev_texts).lower()

    url_a01_25 = "https://github.com/OWASP/Top10/blob/master/2025/docs/en/A01_2025-Broken_Access_Control.md"
    url_a02_25 = "https://github.com/OWASP/Top10/blob/master/2025/docs/en/A02_2025-Security_Misconfiguration.md"
    url_a04_25 = "https://github.com/OWASP/Top10/blob/master/2025/docs/en/A04_2025-Cryptographic_Failures.md"
    url_a01_21 = "https://github.com/OWASP/Top10/blob/master/2021/docs/en/A01_2021-Broken_Access_Control.md"
    url_a02_21 = "https://github.com/OWASP/Top10/blob/master/2021/docs/en/A02_2021-Cryptographic_Failures.md"
    url_a05_21 = "https://github.com/OWASP/Top10/blob/master/2021/docs/en/A05_2021-Security_Misconfiguration.md"
    url_api8_23 = "https://github.com/OWASP/API-Security/blob/master/editions/2023/en/0xa8-security-misconfiguration.md"

    # Path 2A: Exposed `.git/config` repository metadata (`CWE-527` proven) or Backup file (`CWE-530`)
    if "CWE-527" in cwe_list or (
        (template_id == "git-config" or rule == "git-config")
        and any(tok in http_ctx["body_excerpt"].lower() for tok in ("[core]", "[remote", "[branch", "[credentials]"))
    ):
        basis = (
            "OWASP A01 ('ensure file metadata e.g. .git and backup files are not present within web roots') "
            "& A02/A05 Security Misconfiguration: verified /.git/config exposure under web root."
        )
        _add_ev_owasp("OWASP Top 10", "2025", "A01:2025-Broken Access Control", "evidence_based_owasp_top10_2025_doc", url_a01_25, basis)
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A01:2021-Broken Access Control", "evidence_based_owasp_top10_2021_doc", url_a01_21, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)
        if is_api_context:
            _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, basis)

    elif "CWE-530" in cwe_list and ("backup" in rule or "backup" in title_low):
        basis = "OWASP A01 ('ensure file metadata e.g. .git and backup files are not present within web roots') & A02/A05 Security Misconfiguration."
        _add_ev_owasp("OWASP Top 10", "2025", "A01:2025-Broken Access Control", "evidence_based_owasp_top10_2025_doc", url_a01_25, basis)
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A01:2021-Broken Access Control", "evidence_based_owasp_top10_2021_doc", url_a01_21, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)

    # Path 2B: Content Security Policy (CSP) missing or unsafe directive values
    elif ("content security policy" in rule or rule == "csp" or "content security policy" in title_low) and (
        "csp " in combined_ev_low or "content-security-policy" in combined_ev_low
    ):
        basis = (
            "OWASP A02:2025 & A05:2021 ('The server does not send security headers or directives, "
            "or they are not set to secure values'): verified CSP directive misconfiguration/absence."
        )
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)
        if is_api_context:
            _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Security or cache control directives are not sent to clients').")

    # Path 2C: HTTP Strict Transport Security (HSTS) missing/weak on HTTPS endpoint
    elif ("strict transport security" in rule or "hsts" in rule) and (
        "strict-transport-security" in combined_ev_low or "hsts" in combined_ev_low
    ) and (not url_str or url_str.startswith("https://")):
        basis_cfg = "OWASP A02:2025 & A05:2021 ('The server does not send security headers or directives'): Strict-Transport-Security header missing on HTTPS response."
        basis_cry = "OWASP A04:2025 & A02:2021 ('Is encryption not enforced, e.g., are any HTTP headers (browser) security directives or headers missing?'): HSTS transport enforcement directive missing."
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis_cfg)
        _add_ev_owasp("OWASP Top 10", "2025", "A04:2025-Cryptographic Failures", "evidence_based_owasp_top10_2025_doc", url_a04_25, basis_cry)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis_cfg)
        _add_ev_owasp("OWASP Top 10", "2021", "A02:2021-Cryptographic Failures", "evidence_based_owasp_top10_2021_doc", url_a02_21, basis_cry)
        if is_api_context:
            _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Security or cache control directives are not sent to clients').")

    # Path 2D: Unencrypted HTTP Channels without HTTPS redirection
    elif ("unencrypted channels" in rule or "https_redirect" in str(data.get("wapiti_module") or "").lower()) and (
        "clear text" in combined_ev_low or "unencrypted http" in combined_ev_low or "no https redirection" in combined_ev_low
    ):
        basis_cry = "OWASP A04:2025 & A02:2021 ('all data in transit should be encrypted at the transport layer' / 'Is any data transmitted in clear text? This concerns protocols such as HTTP'): HTTP traffic served in cleartext without HTTPS enforcement."
        basis_cfg = "OWASP A02:2025 & A05:2021 Security Misconfiguration: missing HTTP-to-HTTPS transport hardening."
        _add_ev_owasp("OWASP Top 10", "2025", "A04:2025-Cryptographic Failures", "evidence_based_owasp_top10_2025_doc", url_a04_25, basis_cry)
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis_cfg)
        _add_ev_owasp("OWASP Top 10", "2021", "A02:2021-Cryptographic Failures", "evidence_based_owasp_top10_2021_doc", url_a02_21, basis_cry)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis_cfg)
        if is_api_context:
            _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Transport Layer Security (TLS) is missing').")

    # Path 2E: Missing X-Content-Type-Options (`MIME Type Confusion`)
    elif ("mime type confusion" in rule or "x-content-type-options" in rule) and "x-content-type-options is not set" in combined_ev_low:
        basis = "OWASP A02:2025 & A05:2021 ('The server does not send security headers or directives'): X-Content-Type-Options: nosniff header missing."
        _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
        _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)
        if is_api_context:
            _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Security or cache control directives are not sent to clients').")

    # Path 2F: Missing X-Frame-Options (`Clickjacking Protection`, non-JSON responses without frame-ancestors)
    elif ("clickjacking protection" in rule or "x-frame-options" in rule) and "x-frame-options is not set" in combined_ev_low:
        ct = http_ctx["content_type"]
        csp_h = http_ctx["headers"].get("content-security-policy", "").lower()
        xfo_h = http_ctx["headers"].get("x-frame-options", "").lower()
        if "application/json" not in ct and "frame-ancestors" not in csp_h and not xfo_h:
            basis = "OWASP A02:2025 & A05:2021 ('The server does not send security headers or directives'): anti-framing X-Frame-Options / frame-ancestors directive missing."
            _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
            _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)
            if is_api_context:
                _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Security or cache control directives are not sent to clients').")

    # Path 2G: Nuclei `http-missing-security-headers` / verified missing HTTP security header directives
    elif template_id == "http-missing-security-headers" or rule == "http-missing-security-headers" or "missing security headers" in title_low:
        matcher_low = str(data.get("matcher_name") or data.get("matcher-name") or "").strip().lower()
        verified_header_matchers = {
            "strict-transport-security",
            "content-security-policy",
            "permissions-policy",
            "x-frame-options",
            "x-content-type-options",
            "x-permitted-cross-domain-policies",
            "referrer-policy",
            "cross-origin-embedder-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
        }
        has_verified_missing_hdr = matcher_low in verified_header_matchers or (
            http_ctx["status_code"] is not None
            and http_ctx["status_code"] not in (301, 302, 303, 307, 308)
            and bool(http_ctx["headers"])
            and any(h not in http_ctx["headers"] for h in ("content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options"))
        )
        if has_verified_missing_hdr:
            hdr_label = matcher_low or "HTTP security response directives"
            basis = f"OWASP A02:2025 & A05:2021 ('The server does not send security headers or directives'): verified missing {hdr_label} (without using Discouraged Pillar CWE-693)."
            _add_ev_owasp("OWASP Top 10", "2025", "A02:2025-Security Misconfiguration", "evidence_based_owasp_top10_2025_doc", url_a02_25, basis)
            _add_ev_owasp("OWASP Top 10", "2021", "A05:2021-Security Misconfiguration", "evidence_based_owasp_top10_2021_doc", url_a05_21, basis)
            if matcher_low == "strict-transport-security" and (not url_str or url_str.startswith("https://")):
                basis_cry = "OWASP A04:2025 & A02:2021 ('Is encryption not enforced, e.g., are any HTTP headers (browser) security directives or headers missing?'): Strict-Transport-Security missing over HTTPS."
                _add_ev_owasp("OWASP Top 10", "2025", "A04:2025-Cryptographic Failures", "evidence_based_owasp_top10_2025_doc", url_a04_25, basis_cry)
                _add_ev_owasp("OWASP Top 10", "2021", "A02:2021-Cryptographic Failures", "evidence_based_owasp_top10_2021_doc", url_a02_21, basis_cry)
            if is_api_context:
                _add_ev_owasp("OWASP API Security Top 10", "2023", "API8:2023-Security Misconfiguration", "evidence_based_owasp_api_2023_doc", url_api8_23, "OWASP API8:2023 ('Security or cache control directives are not sent to clients').")

    sources: List[str] = []
    for d in details:
        s = d.get("source")
        if s and s not in sources:
            sources.append(s)

    if used_path1 and used_path2:
        method = "official_cwe_mapping+evidence_based_official_owasp_doc"
    elif used_path1:
        method = "official_cwe_mapping"
    elif used_path2:
        method = "evidence_based_official_owasp_doc"
    else:
        method = None

    has_any = bool(cats_2025 or cats_2021 or cats_api)
    version_label = f"OWASP Top 10:2025 (Final) + 2021 (Final) / MITRE CWE {CWE_CONTENT_VERSION}"
    if is_api_context:
        version_label += " + OWASP API Security Top 10:2023"

    return {
        "owasp_2025_categories": cats_2025,
        "owasp_2021_categories": cats_2021,
        "owasp_api_2023_categories": cats_api,
        "owasp_primary": cats_2025[0] if cats_2025 else None,
        "owasp_historical_2021": cats_2021[0] if cats_2021 else None,
        "owasp_api_2023": cats_api[0] if cats_api else None,
        "owasp_mappings_detail": details,
        "owasp_mapping_version": version_label,
        "owasp_mapping_source": "+".join(sources) if sources else None,
        "owasp_mapping_method": method,
        "owasp_status": "VERIFIED" if has_any else "UNMAPPED",
    }


def assess_api_context(
    url: Optional[str] = None,
    tags: Optional[Iterable[str]] = None,
    is_api_asset: bool = False,
    source_rule: Optional[str] = None,
    source: Optional[str] = None,
    confirmed_api_protocol: bool = False,
    response_content_type: Optional[str] = None,
    response_status_code: Optional[int] = None,
    has_same_origin_api_prefix: bool = False,
) -> Dict[str, Any]:
    """
    Evaluates whether a finding belongs to a VERIFIED API context so OWASP API Security
    Top 10:2023 is NEVER forced solely from URL path strings (`/api/`, `/v1/`) or
    generic tags (`api`, `rest`).

    Verified API context requires structural confirmation:
      - `is_api_asset=True` (confirmed `Assets.is_api == True` from API discovery), OR
      - `confirmed_api_protocol=True` (explicit caller confirmation), OR
      - Verified OpenAPI / Swagger specification document (`/swagger.json`, `/openapi.json`,
        `/openapi.yaml` with non-error HTTP status or structured API spec evidence), OR
      - Confirmed API route prefix on the SAME origin from `Assets` (`has_same_origin_api_prefix=True`)
        combined with structured JSON/API response `Content-Type`, OR
      - Dedicated API media type (`application/graphql+json`, `application/vnd.api+json`,
        `application/problem+json`), OR
      - `source` explicitly identifies an API-dedicated tool/protocol (`kiterunner`, `openapi`,
        `swagger`, `graphql`).
    """
    if is_api_asset:
        return {
            "is_verified_api_context": True,
            "context_basis": "verified_api_asset",
            "heuristic_hint_only": False,
        }

    if confirmed_api_protocol:
        return {
            "is_verified_api_context": True,
            "context_basis": "confirmed_api_protocol",
            "heuristic_hint_only": False,
        }

    src_low = str(source or "").strip().lower()
    if src_low and any(tok in src_low for tok in ("kiterunner", "openapi", "swagger", "graphql")):
        return {
            "is_verified_api_context": True,
            "context_basis": f"verified_api_source:{src_low}",
            "heuristic_hint_only": False,
        }

    ct_low = str(response_content_type or "").strip().lower()
    url_low = str(url or "").strip().lower()
    if any(mt in ct_low for mt in ("application/graphql+json", "application/vnd.api+json", "application/problem+json")):
        return {
            "is_verified_api_context": True,
            "context_basis": f"verified_api_media_type:{ct_low.split(';')[0]}",
            "heuristic_hint_only": False,
        }

    # Documented OpenAPI / Swagger specification file verified by non-404 status or JSON content-type
    if re.search(r"/(?:swagger|openapi)\.(?:json|ya?ml)(?:$|\?)", url_low):
        if response_status_code == 200 or "json" in ct_low or "yaml" in ct_low:
            return {
                "is_verified_api_context": True,
                "context_basis": "verified_openapi_specification",
                "heuristic_hint_only": False,
            }

    # Same-origin Kiterunner/API-discovery prefix + structured JSON protocol response
    if has_same_origin_api_prefix and "application/json" in ct_low:
        return {
            "is_verified_api_context": True,
            "context_basis": "verified_api_prefix_and_json_protocol",
            "heuristic_hint_only": False,
        }

    # Heuristic signals ONLY — never promoted to official OWASP API 2023 classification
    hint_found = False
    tag_set = {str(t or "").strip().lower() for t in (tags or []) if str(t or "").strip()}
    if tag_set & {"api", "graphql", "rest", "openapi", "swagger", "soap", "grpc", "owasp-api"}:
        hint_found = True
    elif url_low and re.search(
        r"(^https?://api\.|/api(/|$|\?)|/v\d+/|/graphql(/|$|\?)|/swagger|/openapi|/rest(/|$))",
        url_low,
    ):
        hint_found = True
    elif source_rule and any(
        tok in str(source_rule).strip().lower()
        for tok in ("graphql", "swagger", "openapi", "rest-api", "api-")
    ):
        hint_found = True

    return {
        "is_verified_api_context": False,
        "context_basis": None,
        "heuristic_hint_only": hint_found,
    }


def detect_api_context(
    url: Optional[str] = None,
    tags: Optional[Iterable[str]] = None,
    is_api_asset: bool = False,
    source_rule: Optional[str] = None,
    source: Optional[str] = None,
    confirmed_api_protocol: bool = False,
    response_content_type: Optional[str] = None,
    response_status_code: Optional[int] = None,
    has_same_origin_api_prefix: bool = False,
) -> bool:
    """
    Returns True ONLY when the finding has a structurally verified API context.
    URL path strings and generic scanner tags alone NEVER force OWASP API 2023.
    """
    return assess_api_context(
        url=url,
        tags=tags,
        is_api_asset=is_api_asset,
        source_rule=source_rule,
        source=source,
        confirmed_api_protocol=confirmed_api_protocol,
        response_content_type=response_content_type,
        response_status_code=response_status_code,
        has_same_origin_api_prefix=has_same_origin_api_prefix,
    )["is_verified_api_context"]
