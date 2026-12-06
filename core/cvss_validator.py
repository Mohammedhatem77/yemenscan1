"""
Official FIRST.org CVSS Reference Validator & Selection Engine for YemenScan.

POLICY: Official Reference Data First — ZERO Local CVSS Mathematical Scoring.
This module strictly:
  1. Validates published CVSS v2.0, v3.0, v3.1, and v4.0 scores, vector syntax,
     versions, qualitative ratings, and authority provenance from official sources
     (NIST NVD, MITRE CVE Program, CNA, ADP).
  2. Maps validated scores to official FIRST.org / NIST qualitative severity ratings
     strictly by version:
       - CVSS v3.0 / v3.1 / v4.0:
           0.0      -> NONE
           0.1-3.9  -> LOW
           4.0-6.9  -> MEDIUM
           7.0-8.9  -> HIGH
           9.0-10.0 -> CRITICAL
       - CVSS v2.0 (historical):
           0.0-3.9  -> LOW
           4.0-6.9  -> MEDIUM
           7.0-10.0 -> HIGH
  3. Never computes, recalculates, alters, converts, merges, or averages CVSS scores.
  4. Preserves all published official assessments and selects a default display
     assessment using a documented, deterministic Reference Authority Policy.
  5. Flags data inconsistencies or cross-source disagreements explicitly without
     mutating the published upstream values.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

# Official FIRST.org CVSS vector prefix patterns
_CVSS_V4_PREFIX_RE = re.compile(r"^CVSS:4\.0/", re.IGNORECASE)
_CVSS_V3_PREFIX_RE = re.compile(r"^CVSS:(3\.[01])/", re.IGNORECASE)

# Official CVSS v3.0 / v3.1 Base Metric Value Domains (FIRST.org Specification)
_V3_BASE_DOMAINS: Dict[str, set] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"H", "L", "N"},
    "I": {"H", "L", "N"},
    "A": {"H", "L", "N"},
}

# Official CVSS v4.0 Mandatory Base Metric Value Domains (FIRST.org Specification)
_V4_BASE_DOMAINS: Dict[str, set] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}

# Official CVSS v2.0 Mandatory Base Metric Value Domains (FIRST.org / NIST Historical Spec)
_V2_BASE_DOMAINS: Dict[str, set] = {
    "AV": {"L", "A", "N"},
    "AC": {"H", "M", "L"},
    "AU": {"M", "S", "N"},
    "C": {"N", "P", "C"},
    "I": {"N", "P", "C"},
    "A": {"N", "P", "C"},
}

SUPPORTED_CVSS_VERSIONS = ("4.0", "3.1", "3.0", "2.0")

# Documented Deterministic Project Display Policy (NOT an official FIRST/NIST authority ranking standard)
CVSS_SELECTION_POLICY = (
    "YemenScan Project Display Policy (NOT an official FIRST.org or NIST authority-ranking standard): "
    "For primary display only, prefer valid non-conflicting published Base Score assessments in deterministic order: "
    "(1) NIST NVD Primary (v4.0 > v3.1 > v3.0 > v2.0), "
    "(2) Official CNA / ADP from CVE Program (v4.0 > v3.1 > v3.0 > v2.0), "
    "(3) NVD Secondary (v4.0 > v3.1 > v3.0 > v2.0). "
    "All alternative official assessments are retained verbatim; Base Scores are never mixed with "
    "Temporal/Threat/Environmental metrics, never merged, averaged, recalculated, or chosen by maximum value. "
    "Score divergence between NIST NVD and an official CNA/ADP is treated as legitimate independent official "
    "assessment variance and NEVER as automatic proof that either assessment is invalid."
)


def normalize_cvss_version(version: Optional[str]) -> Optional[str]:
    """Normalizes a CVSS version string into '2.0', '3.0', '3.1', or '4.0'."""
    if version is None:
        return None
    v = str(version).strip()
    if v in ("2", "2.0"):
        return "2.0"
    if v in ("3.0", "3"):
        return "3.0"
    if v == "3.1":
        return "3.1"
    if v in ("4", "4.0"):
        return "4.0"
    return None


def official_cvss_severity(
    score: Optional[float],
    version: Optional[str] = "3.1",
) -> Optional[str]:
    """
    Returns the EXACT official FIRST.org / NIST qualitative severity rating
    for a numeric CVSS Base Score and CVSS specification version.

    Returns None if score is None or out of [0.0, 10.0].
    Note: Distinguishes CVSS 0.0 -> 'NONE' (v3.x/v4.0) from 'INFORMATIONAL' or 'UNAVAILABLE'.
    """
    if score is None:
        return None
    try:
        val = float(score)
    except (TypeError, ValueError):
        return None

    if val < 0.0 or val > 10.0:
        return None

    # Round strictly to 1 decimal place for boundary comparison without altering stored value
    s = round(val, 1)
    ver = normalize_cvss_version(version) or "3.1"

    if ver == "2.0":
        # Historical NVD CVSS v2.0 Qualitative Severity Rating Scale
        if s >= 7.0:
            return "HIGH"
        if s >= 4.0:
            return "MEDIUM"
        return "LOW"

    # Official FIRST.org CVSS v3.0 / v3.1 / v4.0 Qualitative Severity Rating Scale
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s >= 0.1:
        return "LOW"
    return "NONE"


def validate_cvss_vector(
    vector: Optional[str],
    expected_version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validates a published CVSS vector string against FIRST.org syntax for
    v2.0, v3.0, v3.1, and v4.0 WITHOUT mutating or fabricating any metric.

    Returns:
        {
            "valid": bool,
            "raw_vector": Optional[str],
            "detected_version": Optional[str],
            "errors": List[str],
        }
    """
    if vector is None or not isinstance(vector, str) or not vector.strip():
        return {
            "valid": False,
            "raw_vector": None,
            "detected_version": None,
            "errors": ["Missing CVSS vector string"],
        }

    raw = vector.strip()
    errors: List[str] = []
    detected_version: Optional[str] = None

    m4 = _CVSS_V4_PREFIX_RE.match(raw)
    m3 = _CVSS_V3_PREFIX_RE.match(raw)

    if m4:
        detected_version = "4.0"
        body = raw[len(m4.group(0)):]
        required_domains = _V4_BASE_DOMAINS
    elif m3:
        detected_version = m3.group(1)
        body = raw[len(m3.group(0)):]
        required_domains = _V3_BASE_DOMAINS
    else:
        # Check CVSS v2.0 format: AV:N/AC:L/Au:N/C:P/I:P/A:P (with optional parens)
        v2_body = raw[1:-1].strip() if (raw.startswith("(") and raw.endswith(")")) else raw
        if re.match(r"^AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]", v2_body):
            detected_version = "2.0"
            body = v2_body
            required_domains = _V2_BASE_DOMAINS
        else:
            return {
                "valid": False,
                "raw_vector": raw,
                "detected_version": None,
                "errors": [f"Unrecognized or malformed CVSS vector format: '{raw}'"],
            }

    kv: Dict[str, str] = {}
    for segment in body.split("/"):
        seg = segment.strip()
        if not seg:
            continue
        if ":" not in seg:
            errors.append(f"Malformed CVSS metric segment '{seg}'")
            continue
        k, v = seg.split(":", 1)
        ku = k.strip().upper()
        vu = v.strip().upper()
        if ku in kv:
            errors.append(f"Duplicate CVSS metric '{ku}'")
        kv[ku] = vu

    for req_metric, allowed_vals in required_domains.items():
        if req_metric not in kv:
            errors.append(f"Missing mandatory CVSS v{detected_version} base metric '{req_metric}'")
        elif kv[req_metric] not in allowed_vals:
            errors.append(
                f"Invalid value '{kv[req_metric]}' for CVSS v{detected_version} metric '{req_metric}'"
            )

    norm_expected = normalize_cvss_version(expected_version)
    if norm_expected and detected_version and norm_expected != detected_version:
        errors.append(
            f"CVSS version mismatch: declared v{norm_expected} vs vector v{detected_version}"
        )

    return {
        "valid": len(errors) == 0,
        "raw_vector": raw,
        "detected_version": detected_version,
        "errors": errors,
    }


def validate_published_cvss_assessment(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates a single published official CVSS assessment from NVD, CVE Program,
    CNA, or ADP WITHOUT altering or recalculating the published score or vector.

    Preserves original upstream values even when a validation conflict is detected.
    """
    raw_score = assessment.get("cvss_score")
    raw_vector = assessment.get("cvss_vector")
    raw_version = assessment.get("cvss_version")
    raw_severity = assessment.get("cvss_severity")
    score_metric_type = str(assessment.get("score_metric_type") or "base").strip().lower()
    source = str(assessment.get("cvss_source") or "").strip() or None
    source_type = str(assessment.get("cvss_source_type") or "").strip() or None
    reference_url = str(assessment.get("cvss_reference_url") or "").strip() or None
    fetched_at = assessment.get("cvss_fetched_at")
    last_modified = assessment.get("cvss_last_modified")

    conflicts: List[str] = []
    invalid_reasons: List[str] = []

    # 0. Strictly enforce Base Score separation (never mix Temporal / Threat / Environmental metrics)
    if score_metric_type != "base":
        invalid_reasons.append(
            f"Non-base CVSS metric '{score_metric_type}' cannot be stored as CVSS Base Score"
        )

    # 1. Validate numeric score without modifying published value
    parsed_score: Optional[float] = None
    if raw_score is None:
        invalid_reasons.append("Missing published cvss_score")
    else:
        try:
            f_score = float(raw_score)
            if 0.0 <= f_score <= 10.0:
                parsed_score = round(f_score, 1)
            else:
                invalid_reasons.append(f"Published cvss_score {raw_score} out of range [0.0, 10.0]")
        except (TypeError, ValueError):
            invalid_reasons.append(f"Non-numeric published cvss_score '{raw_score}'")

    # 2. Validate vector and version consistency
    norm_version = normalize_cvss_version(raw_version)
    vec_check = validate_cvss_vector(raw_vector, expected_version=norm_version)
    detected_version = vec_check["detected_version"]

    if raw_vector is not None and not vec_check["valid"]:
        conflicts.extend(vec_check["errors"])

    effective_version = norm_version or detected_version
    if effective_version is None:
        invalid_reasons.append(f"Unsupported or missing cvss_version '{raw_version}'")

    # 3. Validate published severity against FIRST.org official scale (never overwrite on conflict)
    expected_severity = official_cvss_severity(parsed_score, effective_version)
    pub_severity_norm = str(raw_severity).strip().upper() if raw_severity else None

    if pub_severity_norm and expected_severity and pub_severity_norm != expected_severity:
        conflicts.append(
            f"Published severity '{pub_severity_norm}' contradicts FIRST CVSS v{effective_version} "
            f"scale for score {parsed_score} (expected '{expected_severity}')"
        )

    final_severity = pub_severity_norm or expected_severity

    if not source:
        conflicts.append("Missing official cvss_source attribution")

    if invalid_reasons:
        validation_status = "INVALID"
    elif conflicts:
        validation_status = "CONFLICT"
    else:
        validation_status = "VERIFIED"

    return {
        "cvss_score": parsed_score if parsed_score is not None else raw_score,
        "cvss_vector": str(raw_vector).strip() if isinstance(raw_vector, str) and raw_vector.strip() else None,
        "cvss_version": effective_version or (str(raw_version).strip() if raw_version else None),
        "cvss_severity": final_severity,
        "expected_official_severity": expected_severity,
        "score_metric_type": score_metric_type,
        "cvss_source": source,
        "cvss_source_type": source_type,
        "cvss_reference_url": reference_url,
        "cvss_fetched_at": fetched_at,
        "cvss_last_modified": last_modified,
        "validation_status": validation_status,
        "conflict_reasons": invalid_reasons + conflicts,
    }


def _assessment_sort_key(item: Dict[str, Any]) -> Tuple[int, int, int, str]:
    """
    Deterministic authority ranking key (lower tuple sorts first):
      0. Validation state: VERIFIED (0) < CONFLICT (1) < INVALID (2)
      1. Authority tier:
           0 = NIST NVD Primary (source == 'nvd@nist.gov' or NVD Primary)
           1 = Official CNA / ADP from CVE Program
           2 = NVD Secondary
           3 = Other verified official feed
      2. Version preference within same authority tier: 4.0 (0) < 3.1 (1) < 3.0 (2) < 2.0 (3)
      3. Source name lexicographical tie-breaker for determinism
    """
    v_status = item.get("validation_status", "INVALID")
    status_rank = 0 if v_status == "VERIFIED" else (1 if v_status == "CONFLICT" else 2)

    src = str(item.get("cvss_source") or "").lower()
    src_type = str(item.get("cvss_source_type") or "").lower()

    if src == "nvd@nist.gov" or src_type == "primary":
        auth_rank = 0
    elif src_type in ("cna", "adp", "cisa-adp"):
        auth_rank = 1
    elif src_type == "secondary":
        auth_rank = 2
    else:
        auth_rank = 3

    ver = str(item.get("cvss_version") or "")
    ver_rank = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}.get(ver, 4)

    return (status_rank, auth_rank, ver_rank, src)


def deduplicate_cvss_assessments(assessments: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Deduplicates identical official CVSS assessments while preserving all distinct
    authorities (e.g., NIST NVD Primary vs CNA vs CISA-ADP) and all versions
    (v2.0, v3.0, v3.1, v4.0).

    When the same non-NVD CNA/ADP assessment arrives from BOTH NIST NVD (reported as
    `Secondary`) and MITRE CVE Services v5 (reported as `CNA`/`ADP`) with identical
    `(cvss_version, cvss_score, cvss_vector)`, retains the primary `CNA`/`ADP` record
    and records the NVD Secondary mirror under `also_reported_by` instead of
    double-counting the same assessment.
    """
    seen = set()
    unique: List[Dict[str, Any]] = []
    for raw in assessments:
        if not isinstance(raw, dict):
            continue
        validated = (
            dict(raw)
            if "validation_status" in raw and "conflict_reasons" in raw
            else validate_published_cvss_assessment(raw)
        )
        key = (
            str(validated.get("cvss_source") or "").lower(),
            str(validated.get("cvss_source_type") or "").lower(),
            str(validated.get("cvss_version") or ""),
            validated.get("cvss_score"),
            validated.get("cvss_vector"),
        )
        if key not in seen:
            seen.add(key)
            unique.append(validated)

    # Collapse cross-endpoint CNA/ADP <-> NVD-Secondary mirrors of the exact same
    # (version, score, vector), while NEVER collapsing NIST NVD Primary (`nvd@nist.gov`).
    cna_adp_by_sig: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for item in unique:
        src_type = str(item.get("cvss_source_type") or "").lower()
        if src_type in ("cna", "adp", "cisa-adp"):
            sig = (item.get("cvss_version"), item.get("cvss_score"), item.get("cvss_vector"))
            cna_adp_by_sig.setdefault(sig, item)

    deduped: List[Dict[str, Any]] = []
    for item in unique:
        src = str(item.get("cvss_source") or "").lower()
        src_type = str(item.get("cvss_source_type") or "").lower()
        if src_type == "secondary" and src != "nvd@nist.gov":
            sig = (item.get("cvss_version"), item.get("cvss_score"), item.get("cvss_vector"))
            mirror_target = cna_adp_by_sig.get(sig)
            if mirror_target is not None:
                also = list(mirror_target.get("also_reported_by") or [])
                mirror_ref = {
                    "cvss_source": item.get("cvss_source"),
                    "cvss_source_type": item.get("cvss_source_type"),
                    "cvss_reference_url": item.get("cvss_reference_url"),
                }
                if mirror_ref not in also:
                    also.append(mirror_ref)
                mirror_target["also_reported_by"] = also
                continue
        deduped.append(item)
    return deduped


def select_preferred_cvss_assessment(
    assessments: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Validates, retains, and selects the default display CVSS assessment from all
    published official assessments according to CVSS_SELECTION_POLICY.

    - Never merges, averages, recalculates, or alters published scores.
    - Detects same-version cross-source score/severity disagreements transparently.
    - Returns cvss_status='UNAVAILABLE' and selected=None when no valid/usable
      published official assessment exists.
    """
    normalized = deduplicate_cvss_assessments(assessments)
    if not normalized:
        return {
            "selected": None,
            "assessments": [],
            "cvss_status": "UNAVAILABLE",
            "has_conflict": False,
            "has_internal_conflict": False,
            "conflict_details": [],
            "internal_conflict_details": [],
            "has_source_divergence": False,
            "source_divergence_details": [],
            "selection_policy": CVSS_SELECTION_POLICY,
        }

    ranked = sorted(normalized, key=_assessment_sort_key)

    # Strictly separate:
    #   (A) Internal data contradictions / malformed assessments (`has_internal_conflict`)
    #   (B) Legitimate cross-source divergence across valid independent authorities (`has_source_divergence`)
    internal_conflict_details: List[str] = []
    source_divergence_details: List[str] = []
    by_version: Dict[str, List[Dict[str, Any]]] = {}
    for a in ranked:
        if a["validation_status"] in ("CONFLICT", "INVALID"):
            for r in a.get("conflict_reasons") or []:
                msg = f"[{a.get('cvss_source') or 'unknown'} v{a.get('cvss_version')}] {r}"
                if msg not in internal_conflict_details:
                    internal_conflict_details.append(msg)
        ver = str(a.get("cvss_version") or "")
        if ver and a["validation_status"] != "INVALID":
            by_version.setdefault(ver, []).append(a)

    for ver, group in by_version.items():
        distinct_scores = {g.get("cvss_score") for g in group if g.get("cvss_score") is not None}
        if len(distinct_scores) > 1:
            summary = ", ".join(
                f"{g.get('cvss_source') or g.get('cvss_source_type') or 'unknown'}={g.get('cvss_score')}"
                for g in group
            )
            source_divergence_details.append(
                f"Legitimate cross-source CVSS v{ver} Base Score divergence: {summary}"
            )

    has_internal_conflict = bool(internal_conflict_details)
    has_source_divergence = bool(source_divergence_details)

    # Pick highest-ranked non-INVALID assessment
    usable = [a for a in ranked if a["validation_status"] != "INVALID"]
    if not usable:
        return {
            "selected": None,
            "assessments": ranked,
            "cvss_status": "CONFLICT",
            "has_conflict": True,
            "has_internal_conflict": True,
            "conflict_details": internal_conflict_details,
            "internal_conflict_details": internal_conflict_details,
            "has_source_divergence": has_source_divergence,
            "source_divergence_details": source_divergence_details,
            "selection_policy": CVSS_SELECTION_POLICY,
        }

    selected = usable[0]
    if selected["validation_status"] == "CONFLICT":
        status = "CONFLICT"
    else:
        # Selected assessment is internally valid; legitimate cross-source divergence
        # (e.g., NIST NVD Primary vs CNA) is recorded separately without marking either invalid.
        status = "VERIFIED"

    return {
        "selected": selected,
        "assessments": ranked,
        "cvss_status": status,
        "has_conflict": has_internal_conflict,
        "has_internal_conflict": has_internal_conflict,
        "conflict_details": internal_conflict_details,
        "internal_conflict_details": internal_conflict_details,
        "has_source_divergence": has_source_divergence,
        "source_divergence_details": source_divergence_details,
        "selection_policy": CVSS_SELECTION_POLICY,
    }


def normalize_scanner_severity(raw_severity: Optional[str]) -> str:
    """
    Normalizes scanner-reported severity while keeping strict separation between
    scanner informational findings ('INFORMATIONAL'), unknown ('UNKNOWN'), and
    official CVSS 'NONE' (0.0).
    """
    if not raw_severity:
        return "UNKNOWN"
    s = str(raw_severity).strip().upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return s
    if s in ("INFO", "INFORMATIONAL"):
        return "INFORMATIONAL"
    if s == "NONE":
        return "NONE"
    return "UNKNOWN"


# Nuclei: info.severity is used verbatim; only syntactic case/synonym normalization.
normalize_nuclei_severity = normalize_scanner_severity


# Official Wapiti 3.3.2 levels (wapitiCore/language/vulnerability.py):
# CRITICAL_LEVEL=4, HIGH_LEVEL=3, MEDIUM_LEVEL=2, LOW_LEVEL=1, INFO_LEVEL=0
WAPITI_OFFICIAL_LEVEL_MAP: Dict[int, str] = {
    0: "INFORMATIONAL",
    1: "LOW",
    2: "MEDIUM",
    3: "HIGH",
    4: "CRITICAL",
}
_WAPITI_LEVEL_STR_RE = re.compile(r"^[0-4]$")


def normalize_wapiti_level(raw_level: Any) -> Tuple[Optional[int], str]:
    """
    Strict exact mapping of an original Wapiti `level` to its official severity.
    Missing/invalid values (None, bool, float, out-of-range, non-numeric strings)
    yield (None, "UNKNOWN"); nothing is guessed or defaulted.
    """
    if raw_level is None or isinstance(raw_level, (bool, float)):
        return None, "UNKNOWN"
    if isinstance(raw_level, int):
        lvl = raw_level
    elif isinstance(raw_level, str) and _WAPITI_LEVEL_STR_RE.match(raw_level.strip()):
        lvl = int(raw_level.strip())
    else:
        return None, "UNKNOWN"
    if lvl in WAPITI_OFFICIAL_LEVEL_MAP:
        return lvl, WAPITI_OFFICIAL_LEVEL_MAP[lvl]
    return None, "UNKNOWN"


def resolve_effective_severity(
    scanner_severity: Any,
    tool_source: Any = None,
    cvss_status: Optional[str] = None,
    cvss_severity: Optional[str] = None,
    cvss_version: Optional[str] = None,
    cvss_source: Optional[str] = None,
    has_internal_conflict: bool = False,
) -> Dict[str, Any]:
    """
    Single authoritative effective-severity policy:
      VERIFIED -> official CVSS severity; STALE -> last official CVSS severity,
      explicitly flagged stale; CONFLICT/internal conflict -> scanner severity;
      otherwise -> scanner severity; both absent -> UNKNOWN.
    Never uses EPSS, KEV, CWE or OWASP.
    """
    scanner_sev = normalize_scanner_severity(scanner_severity)
    tool_slug = re.sub(r"[^a-z0-9]+", "_", str(tool_source or "scanner").lower()).strip("_") or "scanner"
    status = str(cvss_status or "").upper()
    cvss_sev = normalize_scanner_severity(cvss_severity) if cvss_severity else "UNKNOWN"
    src_tag = str(cvss_source or "official").replace(" ", "_")
    ver = cvss_version or "3.1"

    if status in ("VERIFIED", "STALE") and cvss_sev != "UNKNOWN" and not has_internal_conflict:
        is_stale = status == "STALE"
        return {
            "scanner_severity": scanner_sev,
            "effective_severity": cvss_sev,
            "severity_source": f"official_cvss_v{ver}_{src_tag}" + ("_stale" if is_stale else ""),
            "cvss_is_stale": is_stale,
        }
    if status == "CONFLICT" or has_internal_conflict:
        return {
            "scanner_severity": scanner_sev,
            "effective_severity": scanner_sev,
            "severity_source": (
                f"scanner_{tool_slug}_cvss_conflict" if scanner_sev != "UNKNOWN" else "unknown_cvss_conflict"
            ),
            "cvss_is_stale": False,
        }
    return {
        "scanner_severity": scanner_sev,
        "effective_severity": scanner_sev,
        "severity_source": f"scanner_{tool_slug}" if scanner_sev != "UNKNOWN" else "unknown",
        "cvss_is_stale": False,
    }


# ==============================================================================
# Scanner-Published CVSS Validator (Strictly Separated from Reference CVSS)
# ==============================================================================
_OFFICIAL_NUCLEI_TEMPLATE_INDEX: Optional[Dict[str, str]] = None
_DEFAULT_NUCLEI_COMMIT = "79fb682760ab3d5b0e22afbb44709353cbebf023"
_DEFAULT_NUCLEI_VERSION = "v10.5.1"


def _get_runtime_templates_root(override_dir: Optional[str] = None) -> Path:
    if override_dir:
        return Path(override_dir)
    return Path(__file__).resolve().parent.parent / "nuclei_runtime_templates"


def _lookup_official_nuclei_template_relpath(
    template_id: Optional[str],
    template_path: Optional[str] = None,
    runtime_templates_dir: Optional[str] = None,
) -> Optional[str]:
    """
    Resolves an official executed Nuclei template's relative path inside
    `nuclei_runtime_templates/` (e.g., `http/exposures/configs/git-config.yaml`).
    """
    global _OFFICIAL_NUCLEI_TEMPLATE_INDEX
    root = _get_runtime_templates_root(runtime_templates_dir)
    if not root.is_dir():
        return None

    # 1. Try explicit template_path first (stripping `/app/nuclei_runtime_templates/` or `/opt/nuclei-templates/`)
    if template_path:
        norm_p = str(template_path).replace("\\", "/").strip()
        for marker in ("nuclei_runtime_templates/", "nuclei-templates/", "nuclei_templates_official/"):
            if marker in norm_p:
                rel = norm_p.split(marker, 1)[1].lstrip("/")
                if (root / rel).is_file():
                    return rel
        if not norm_p.startswith("/") and (root / norm_p).is_file():
            return norm_p

    if not template_id:
        return None
    clean_tid = str(template_id).strip().lower()

    # 2. Cached lookup by filename stem in `nuclei_runtime_templates/`
    if runtime_templates_dir is None:
        if _OFFICIAL_NUCLEI_TEMPLATE_INDEX is None:
            idx: Dict[str, str] = {}
            for fp in root.rglob("*.yaml"):
                rel = fp.relative_to(root).as_posix()
                idx.setdefault(fp.stem.lower(), rel)
            _OFFICIAL_NUCLEI_TEMPLATE_INDEX = idx
        return _OFFICIAL_NUCLEI_TEMPLATE_INDEX.get(clean_tid)

    for fp in root.rglob("*.yaml"):
        if fp.stem.lower() == clean_tid:
            return fp.relative_to(root).as_posix()
    return None


def _inspect_official_nuclei_template_file(
    rel_path: str,
    runtime_templates_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspects the actual executed template YAML on disk to verify:
      - Presence of official ProjectDiscovery `# digest:` signature
      - Exact `info.classification.cvss-score` and `cvss-metrics`
    """
    root = _get_runtime_templates_root(runtime_templates_dir)
    fp = root / rel_path
    if not fp.is_file():
        return {"exists": False, "signed": False, "cvss_score": None, "cvss_vector": None}
    try:
        raw_text = fp.read_text(encoding="utf-8", errors="replace")
        has_digest = bool(re.search(r"^#\s*digest:\s*[0-9a-fA-F:]{32,}\s*$", raw_text, re.MULTILINE))
        doc = yaml.safe_load(raw_text) or {}
        info = doc.get("info") if isinstance(doc, dict) and isinstance(doc.get("info"), dict) else {}
        classif = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        raw_sc = classif.get("cvss-score") if classif.get("cvss-score") is not None else classif.get("cvss_score")
        parsed_sc: Optional[float] = None
        if raw_sc is not None and not isinstance(raw_sc, bool):
            try:
                parsed_sc = round(float(raw_sc), 1)
            except (TypeError, ValueError):
                parsed_sc = None
        raw_vec = (
            classif.get("cvss-metrics")
            or classif.get("cvss_metrics")
            or classif.get("cvss-vector")
            or classif.get("cvss_vector")
        )
        vec_str = str(raw_vec).strip() if isinstance(raw_vec, str) and raw_vec.strip() else None
        return {
            "exists": True,
            "signed": has_digest,
            "template_id": str(doc.get("id") or "").strip() if isinstance(doc, dict) else None,
            "cvss_score": parsed_sc,
            "cvss_vector": vec_str,
        }
    except Exception:
        return {"exists": True, "signed": False, "cvss_score": None, "cvss_vector": None}


def validate_scanner_published_cvss(
    score: Any,
    vector: Optional[str] = None,
    *,
    template_id: Optional[str] = None,
    template_path: Optional[str] = None,
    template_source: Optional[str] = None,
    template_version: Optional[str] = None,
    templates_commit: Optional[str] = None,
    template_signed: Optional[bool] = None,
    scanner_severity: Optional[str] = None,
    source: Optional[str] = None,
    runtime_templates_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validates a Scanner-Published CVSS score/vector (e.g., published inside an official
    signed ProjectDiscovery Nuclei template) strictly SEPARATED from Reference CVSS.

    GUARANTEES:
      - Properly supports `0.0` (never drops `0.0` via Python falsiness).
      - NEVER promotes a template score into Reference CVSS (`cvss_score`) or alters
        `effective_severity`.
      - Rejects display eligibility for custom / locally modified / unsigned templates
        or invalid vectors or contradictory score/severity pairs, while preserving raw
        template metadata transparently.
    """
    clean_tid = str(template_id or "").strip() or None
    clean_ver = str(template_version or "").strip() or None
    clean_commit = str(templates_commit or "").strip() or _DEFAULT_NUCLEI_COMMIT
    notes: List[str] = []

    # 1. Parse numeric score (supporting 0.0 cleanly)
    parsed_score: Optional[float] = None
    score_invalid = False
    if score is not None:
        if isinstance(score, bool):
            score_invalid = True
            notes.append("Invalid boolean scanner CVSS score.")
        else:
            try:
                f_val = float(score)
                if 0.0 <= f_val <= 10.0:
                    parsed_score = round(f_val, 1)
                else:
                    score_invalid = True
                    notes.append(f"Scanner CVSS score {score} is out of valid range [0.0, 10.0].")
            except (TypeError, ValueError):
                score_invalid = True
                notes.append(f"Non-numeric scanner CVSS score '{score}'.")

    vec_str = str(vector).strip() if isinstance(vector, str) and vector.strip() else None
    if parsed_score is None and vec_str is None:
        return {
            "scanner_cvss_score": None,
            "scanner_cvss_vector": None,
            "scanner_cvss_version": None,
            "scanner_cvss_severity": None,
            "scanner_cvss_source": None,
            "scanner_cvss_reference_url": None,
            "scanner_cvss_trusted": False,
            "scanner_cvss_applicable": False,
            "scanner_cvss_display_eligible": False,
            "scanner_cvss_validation_status": "INVALID" if score_invalid else "UNAVAILABLE",
            "scanner_cvss_notes": notes,
            "template_id": clean_tid,
            "template_version": clean_ver,
        }

    # 2. Validate vector format & detect version (v2.0/v3.0/v3.1/v4.0)
    vec_check = validate_cvss_vector(vec_str) if vec_str else None
    detected_version = vec_check["detected_version"] if (vec_check and vec_check["valid"]) else None
    vec_valid = bool(vec_check and vec_check["valid"])
    if vec_str and not vec_valid:
        notes.extend(vec_check["errors"] if vec_check else ["Invalid scanner CVSS vector."])

    expected_sev = (
        official_cvss_severity(parsed_score, detected_version)
        if (parsed_score is not None and detected_version is not None)
        else None
    )

    # 3. Verify official Nuclei template provenance & signature (reject custom/modified templates)
    src_low = str(source or "").strip().lower()
    tpl_src_low = str(template_source or "").strip().lower()
    is_nuclei_origin = ("nuclei" in src_low) or ("nuclei" in tpl_src_low) or bool(clean_tid and not src_low.startswith("wapiti"))

    rel_path = (
        _lookup_official_nuclei_template_relpath(clean_tid, template_path=template_path, runtime_templates_dir=runtime_templates_dir)
        if is_nuclei_origin
        else None
    )
    disk_meta = (
        _inspect_official_nuclei_template_file(rel_path, runtime_templates_dir=runtime_templates_dir)
        if rel_path
        else {"exists": False, "signed": False, "cvss_score": None, "cvss_vector": None}
    )

    explicitly_untrusted = (
        template_signed is False
        or (tpl_src_low and tpl_src_low not in ("official-nuclei-templates", "nuclei-templates", "projectdiscovery/nuclei-templates"))
    )

    is_trusted = False
    if is_nuclei_origin and not explicitly_untrusted:
        if disk_meta["exists"]:
            if not disk_meta["signed"]:
                notes.append("Executed template lacks official ProjectDiscovery digest signature.")
            elif (
                disk_meta["cvss_score"] is not None
                and parsed_score is not None
                and disk_meta["cvss_score"] != parsed_score
            ):
                notes.append(
                    f"Reported scanner CVSS score ({parsed_score}) mismatches executed official template ({disk_meta['cvss_score']})."
                )
            elif (
                disk_meta["cvss_vector"]
                and vec_str
                and disk_meta["cvss_vector"].strip().upper() != vec_str.strip().upper()
            ):
                notes.append("Reported scanner CVSS vector mismatches executed official template.")
            else:
                is_trusted = True
        elif template_signed is True and tpl_src_low == "official-nuclei-templates":
            is_trusted = True
        else:
            notes.append("Template could not be verified against the official signed Nuclei template library.")
    elif explicitly_untrusted:
        notes.append("Custom, locally modified, or unsigned template CVSS is retained as raw metadata only and not trusted.")

    effective_ver = clean_ver or (_DEFAULT_NUCLEI_VERSION if is_trusted else None)
    src_label: Optional[str] = None
    ref_url: Optional[str] = None
    if is_trusted:
        src_label = f"ProjectDiscovery nuclei-templates ({effective_ver})" if effective_ver else "ProjectDiscovery nuclei-templates"
        if rel_path:
            ref_url = f"https://github.com/projectdiscovery/nuclei-templates/blob/{clean_commit}/{rel_path}"
        else:
            ref_url = f"https://github.com/projectdiscovery/nuclei-templates/tree/{clean_commit}"
    elif is_nuclei_origin:
        src_label = f"Unverified Nuclei Template ({clean_tid or 'custom'})"

    # 4. Verify basic applicability & severity consistency (without altering scanner severity)
    is_applicable = True
    if parsed_score is None or score_invalid or not vec_valid:
        is_applicable = False
    elif scanner_severity and expected_sev:
        norm_scan_sev = normalize_scanner_severity(scanner_severity)
        # Allow CVSS 0.0 (NONE) with scanner INFORMATIONAL/NONE; flag genuine severity contradictions
        if norm_scan_sev not in ("UNKNOWN", expected_sev) and not (expected_sev == "NONE" and norm_scan_sev == "INFORMATIONAL"):
            is_applicable = False
            notes.append(
                f"Template CVSS score {parsed_score} (FIRST v{detected_version}={expected_sev}) "
                f"diverges from template severity '{norm_scan_sev}'; retained as template metadata only."
            )

    if score_invalid or (vec_str and not vec_valid) or parsed_score is None:
        val_status = "INVALID"
    elif not is_trusted:
        val_status = "UNTRUSTED_TEMPLATE"
    elif not is_applicable:
        val_status = "UNVERIFIED_APPLICABILITY"
    else:
        val_status = "VERIFIED_TEMPLATE"

    return {
        "scanner_cvss_score": parsed_score,
        "scanner_cvss_vector": vec_str,
        "scanner_cvss_version": detected_version,
        "scanner_cvss_severity": expected_sev,
        "scanner_cvss_source": src_label,
        "scanner_cvss_reference_url": ref_url,
        "scanner_cvss_trusted": is_trusted,
        "scanner_cvss_applicable": is_applicable,
        "scanner_cvss_display_eligible": bool(is_trusted and is_applicable and parsed_score is not None and vec_valid),
        "scanner_cvss_validation_status": val_status,
        "scanner_cvss_notes": notes,
        "template_id": clean_tid,
        "template_version": effective_ver,
    }
