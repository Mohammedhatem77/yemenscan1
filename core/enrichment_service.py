"""
Reference-Based Security Enrichment Service for YemenScan (PostgreSQL + Redis + Celery).

POLICY: Official Reference Data First —
  - ZERO Local CVSS Base Score Math or Default CVSS Values.
  - ZERO Custom Risk/Priority Formulas (P1-P5 permanently removed).
  - ZERO CWE Parent-Child Forced OWASP Traversal.
  - Atomic Full-Mirror CISA KEV Sync (including detection of withdrawn CVEs).
  - Independent Daily FIRST.org EPSS Sync with Monotonic Date Protection.
  - Full Multi-Assessment Official CVSS Retention (NVD Primary/Secondary, CNA, ADP).
  - Per-Source Provenance & Explicit Missing/Conflict/Stale/Rejected States.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import requests
from sqlalchemy.orm import Session

import core.cwe_owasp_kb as cwe_kb
from core.cvss_validator import (
    CVSS_SELECTION_POLICY,
    resolve_effective_severity,
    select_preferred_cvss_assessment,
)
from core.fs_utils import atomic_write_json
from core.cwe_owasp_kb import (
    CWE_CATALOG,
    CWE_CONTENT_DATE,
    CWE_CONTENT_VERSION,
    REFERENCE_METADATA,
    cache_cwe_metadata_in_memory,
    evaluate_cwe_mapping_policy,
    get_cwe_metadata,
    normalize_cwe_id,
    resolve_owasp_for_cwes,
)
from core.threat_intel_client import (
    CISA_KEV_FEED_URL,
    FIRST_EPSS_API_URL,
    _get_redis_client,
    build_resilient_http_session,
    fetch_cisa_kev_feed,
    fetch_epss_batch,
    fetch_mitre_cve,
    fetch_mitre_cwe,
    fetch_mitre_cwe_version,
    fetch_nvd_cve,
    resilient_get,
)
from models import (
    CISAKEVEntry,
    CWEDefinition,
    EnrichmentSyncMetadata,
    FindingCVELink,
    ScanSessions,
    VulnerabilityCatalog,
    VulnerabilityFindings,
)

logger = logging.getLogger("yemenscan.enrichment_service")

NVD_ANALYZED_TTL_DAYS = int(os.getenv("NVD_ANALYZED_TTL_DAYS", "7"))
NVD_INCOMPLETE_TTL_HOURS = int(os.getenv("NVD_INCOMPLETE_TTL_HOURS", "24"))
EPSS_TTL_HOURS = int(os.getenv("EPSS_TTL_HOURS", "24"))

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_INCOMPLETE_NVD_STATUSES = {
    "received",
    "awaiting analysis",
    "undergoing analysis",
    "deferred",
}


def _dialect_name(db: Session) -> str:
    try:
        bind = db.get_bind()
        return bind.dialect.name if bind is not None else ""
    except Exception:
        return ""


def _upsert_rows(
    db: Session,
    model_cls,
    rows: List[Dict[str, Any]],
    pk_cols: List[str],
    update_cols: List[str],
) -> None:
    """Executes atomic PostgreSQL ON CONFLICT DO UPDATE (or portable ORM merge for SQLite tests)."""
    if not rows:
        return

    dialect = _dialect_name(db)
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        chunk_size = 250
        for i in range(0, len(rows), chunk_size):
            chunk = rows[i : i + chunk_size]
            stmt = pg_insert(model_cls).values(chunk)
            set_map = {col: getattr(stmt.excluded, col) for col in update_cols}
            stmt = stmt.on_conflict_do_update(index_elements=pk_cols, set_=set_map)
            db.execute(stmt)
        return

    # Portable fallback for isolated SQLite unit-test fixtures ONLY
    for r in rows:
        pk_filter = {k: r[k] for k in pk_cols}
        existing = db.query(model_cls).filter_by(**pk_filter).first()
        if existing is None:
            db.add(model_cls(**r))
        else:
            for col in update_cols:
                if col in r:
                    setattr(existing, col, r[col])
    db.flush()


def _record_sync_metadata(
    db: Session,
    source_name: str,
    source_url: Optional[str],
    status: str,
    source_version: Optional[str] = None,
    source_published_at: Optional[str] = None,
    record_count: Optional[int] = None,
    last_error: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    succeeded: bool = False,
) -> None:
    now_utc = datetime.now(timezone.utc)
    rec = db.query(EnrichmentSyncMetadata).filter(
        EnrichmentSyncMetadata.source_name == source_name
    ).first()
    if rec is None:
        rec = EnrichmentSyncMetadata(
            source_name=source_name,
            source_url=source_url,
            source_version=source_version,
            source_published_at=source_published_at,
            last_successful_sync=now_utc if succeeded else None,
            last_attempt_at=now_utc,
            record_count=record_count,
            status=status,
            last_error=last_error,
            details=details,
        )
        db.add(rec)
    else:
        if source_url:
            rec.source_url = source_url
        if source_version:
            rec.source_version = source_version
        if source_published_at:
            rec.source_published_at = source_published_at
        if record_count is not None:
            rec.record_count = record_count
        rec.last_attempt_at = now_utc
        if succeeded:
            rec.last_successful_sync = now_utc
            rec.last_error = None
        else:
            rec.last_error = last_error
        rec.status = status
        if details is not None:
            rec.details = details
    db.flush()


# ==============================================================================
# 1. Official MITRE CWE & OWASP Reference Seeding (ZERO Default CVSS / No Traversal)
# ==============================================================================
def seed_cwe_definitions_to_db(db: Session) -> int:
    """
    Seeds/updates `cwe_definitions` in PostgreSQL strictly from the official
    bundled MITRE CWE v4.21 + OWASP Top 10:2025 (View 1450) + OWASP Top 10:2021
    (View 1344) + OWASP API Security Top 10:2023 dataset.
    Contains ZERO default CVSS scores or vectors.
    """
    now_utc = datetime.now(timezone.utc)
    rows: List[Dict[str, Any]] = []
    for cwe_id, meta in CWE_CATALOG.items():
        ow25 = list(meta.get("owasp_2025") or [])
        ow21 = list(meta.get("owasp_2021") or [])
        ow_api = list(meta.get("owasp_api_2023") or [])
        rows.append({
            "cwe_id": cwe_id,
            "name": str(meta.get("name") or cwe_id)[:500],
            "description": meta.get("description"),
            "abstraction": meta.get("abstraction"),
            "status": meta.get("status"),
            "cwe_version": cwe_kb.CWE_CONTENT_VERSION,
            "mapping_usage": meta.get("mapping_usage"),
            "mapping_rationale": meta.get("mapping_rationale"),
            "owasp_2025": ow25,
            "owasp_2021": ow21[0][:120] if ow21 else None,
            "owasp_2021_list": ow21,
            "owasp_api_2023": ow_api[0][:120] if ow_api else None,
            "owasp_api_2023_list": ow_api,
            "remediation": meta.get("remediation"),
            "parent_cwe_ids": [],
            "source": "mitre_cwe_official",
            "source_url": meta.get("source_url"),
            "updated_at": now_utc,
        })

    _upsert_rows(
        db=db,
        model_cls=CWEDefinition,
        rows=rows,
        pk_cols=["cwe_id"],
        update_cols=[
            "name",
            "description",
            "abstraction",
            "status",
            "cwe_version",
            "mapping_usage",
            "mapping_rationale",
            "owasp_2025",
            "owasp_2021",
            "owasp_2021_list",
            "owasp_api_2023",
            "owasp_api_2023_list",
            "remediation",
            "source_url",
            "updated_at",
        ],
    )

    _record_sync_metadata(
        db=db,
        source_name="mitre_cwe",
        source_url="https://cwe-api.mitre.org/api/v1/",
        source_version=cwe_kb.CWE_CONTENT_VERSION,
        source_published_at=cwe_kb.CWE_CONTENT_DATE,
        record_count=len(rows),
        status="VERIFIED",
        succeeded=True,
        details=cwe_kb.REFERENCE_METADATA,
    )
    _record_sync_metadata(
        db=db,
        source_name="owasp_web_2025",
        source_url="https://top10.owasp.org/2025/",
        source_version=f"2025 Final (Official OWASP Top 10:2025 / CWE {cwe_kb.CWE_CONTENT_VERSION})",
        source_published_at=cwe_kb.CWE_CONTENT_DATE,
        record_count=cwe_kb.REFERENCE_METADATA.get("owasp_2025_cwe_count"),
        status="VERIFIED",
        succeeded=True,
    )
    _record_sync_metadata(
        db=db,
        source_name="owasp_web_2021",
        source_url="https://owasp.org/Top10/2021/",
        source_version=f"2021 Final (Official OWASP Top 10:2021 / CWE {cwe_kb.CWE_CONTENT_VERSION})",
        source_published_at=cwe_kb.CWE_CONTENT_DATE,
        record_count=cwe_kb.REFERENCE_METADATA.get("owasp_2021_cwe_count"),
        status="VERIFIED",
        succeeded=True,
    )
    _record_sync_metadata(
        db=db,
        source_name="owasp_api_2023",
        source_url="https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
        source_version="2023",
        source_published_at="2023-06-01",
        record_count=cwe_kb.REFERENCE_METADATA.get("owasp_api_2023_cwe_count"),
        status="VERIFIED",
        succeeded=True,
    )

    db.commit()
    return len(rows)


def check_mitre_cwe_release_version(db: Session) -> Dict[str, Any]:
    """Queries MITRE CWE REST API `/api/v1/cwe/version` to check upstream release status."""
    cwe_kb.ensure_official_dataset_fresh()
    local_ver = cwe_kb.CWE_CONTENT_VERSION
    local_date = cwe_kb.CWE_CONTENT_DATE
    try:
        live = fetch_mitre_cwe_version()
        if not live:
            raise RuntimeError("Empty response from MITRE CWE version API")
        up_ver = live.get("content_version")
        up_date = live.get("content_date")
        is_current = (up_ver == local_ver)
        _record_sync_metadata(
            db=db,
            source_name="mitre_cwe",
            source_url=live.get("source_url"),
            source_version=local_ver,
            source_published_at=local_date,
            record_count=len(cwe_kb.CWE_CATALOG),
            status="VERIFIED" if is_current else "STALE",
            succeeded=True,
            details={"local_version": local_ver, "upstream": live},
        )
        db.commit()
        return {
            "status": "VERIFIED" if is_current else "STALE",
            "local_version": local_ver,
            "upstream_version": up_ver,
            "upstream_date": up_date,
            "update_available": not is_current,
        }
    except Exception as exc:
        existing_meta = db.query(EnrichmentSyncMetadata).filter(
            EnrichmentSyncMetadata.source_name == "mitre_cwe"
        ).first()
        fail_status = "STALE" if (existing_meta and existing_meta.last_successful_sync) else "ERROR"
        _record_sync_metadata(
            db=db,
            source_name="mitre_cwe",
            source_url="https://cwe-api.mitre.org/api/v1/cwe/version",
            status=fail_status,
            last_error=str(exc),
            succeeded=False,
        )
        db.commit()
        return {"status": "ERROR", "local_version": local_ver, "error": str(exc)}


_OWASP_2025_OFFICIAL_FILES: List[tuple[str, str]] = [
    ("A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control.md"),
    ("A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration.md"),
    ("A03:2025-Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures.md"),
    ("A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures.md"),
    ("A05:2025-Injection", "A05_2025-Injection.md"),
    ("A06:2025-Insecure Design", "A06_2025-Insecure_Design.md"),
    ("A07:2025-Authentication Failures", "A07_2025-Authentication_Failures.md"),
    ("A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures.md"),
    ("A09:2025-Security Logging and Alerting Failures", "A09_2025-Security_Logging_and_Alerting_Failures.md"),
    ("A10:2025-Mishandling of Exceptional Conditions", "A10_2025-Mishandling_of_Exceptional_Conditions.md"),
]

_OWASP_2021_OFFICIAL_FILES: List[tuple[str, str]] = [
    ("A01:2021-Broken Access Control", "A01_2021-Broken_Access_Control.md"),
    ("A02:2021-Cryptographic Failures", "A02_2021-Cryptographic_Failures.md"),
    ("A03:2021-Injection", "A03_2021-Injection.md"),
    ("A04:2021-Insecure Design", "A04_2021-Insecure_Design.md"),
    ("A05:2021-Security Misconfiguration", "A05_2021-Security_Misconfiguration.md"),
    ("A06:2021-Vulnerable and Outdated Components", "A06_2021-Vulnerable_and_Outdated_Components.md"),
    ("A07:2021-Identification and Authentication Failures", "A07_2021-Identification_and_Authentication_Failures.md"),
    ("A08:2021-Software and Data Integrity Failures", "A08_2021-Software_and_Data_Integrity_Failures.md"),
    ("A09:2021-Security Logging and Monitoring Failures", "A09_2021-Security_Logging_and_Monitoring_Failures.md"),
    ("A10:2021-Server-Side Request Forgery (SSRF)", "A10_2021-Server-Side_Request_Forgery_%28SSRF%29.md"),
]

_OWASP_API_2023_OFFICIAL_FILES: List[tuple[str, str]] = [
    ("API1:2023-Broken Object Level Authorization", "0xa1-broken-object-level-authorization.md"),
    ("API2:2023-Broken Authentication", "0xa2-broken-authentication.md"),
    ("API3:2023-Broken Object Property Level Authorization", "0xa3-broken-object-property-level-authorization.md"),
    ("API4:2023-Unrestricted Resource Consumption", "0xa4-unrestricted-resource-consumption.md"),
    ("API5:2023-Broken Function Level Authorization", "0xa5-broken-function-level-authorization.md"),
    ("API6:2023-Unrestricted Access to Sensitive Business Flows", "0xa6-unrestricted-access-to-sensitive-business-flows.md"),
    ("API7:2023-Server Side Request Forgery", "0xa7-server-side-request-forgery.md"),
    ("API8:2023-Security Misconfiguration", "0xa8-security-misconfiguration.md"),
    ("API9:2023-Improper Inventory Management", "0xa9-improper-inventory-management.md"),
    ("API10:2023-Unsafe Consumption of APIs", "0xaa-unsafe-consumption-of-apis.md"),
]


def _extract_owasp_doc_cwes(markdown_text: str, marker: str) -> List[str]:
    idx = markdown_text.find(marker)
    if idx < 0:
        return []
    section = markdown_text[idx:]
    next_hdr = re.search(r"\n##\s+", section[len(marker):])
    if next_hdr:
        section = section[: len(marker) + next_hdr.start()]
    nums = sorted({int(n) for n in re.findall(r"\bCWE-(\d{1,5})\b", section)})
    return [f"CWE-{n}" for n in nums]


def _format_mitre_weakness_record(
    w: Dict[str, Any],
    owasp_2025_map: Dict[str, List[str]],
    owasp_2021_map: Dict[str, List[str]],
    owasp_api_map: Dict[str, List[str]],
) -> Dict[str, Any]:
    cid = f"CWE-{w['ID']}"
    mn = w.get("MappingNotes") or {}
    mit_parts = [
        re.sub(r"\s+", " ", str(m.get("Description") or "")).strip()
        for m in (w.get("PotentialMitigations") or [])[:3]
        if m.get("Description")
    ]
    return {
        "cwe_id": cid,
        "name": str(w.get("Name") or cid),
        "abstraction": w.get("Abstraction"),
        "status": w.get("Status"),
        "description": re.sub(r"\s+", " ", str(w.get("Description") or "")).strip() or None,
        "mapping_usage": mn.get("Usage"),
        "mapping_rationale": mn.get("Rationale"),
        "remediation": " ".join(mit_parts) if mit_parts else None,
        "source_url": f"https://cwe.mitre.org/data/definitions/{w['ID']}.html",
        "owasp_2025": list(owasp_2025_map.get(cid) or []),
        "owasp_2021": list(owasp_2021_map.get(cid) or []),
        "owasp_api_2023": list(owasp_api_map.get(cid) or []),
    }


def _format_mitre_category_record(
    c: Dict[str, Any],
    owasp_2025_map: Dict[str, List[str]],
    owasp_2021_map: Dict[str, List[str]],
    owasp_api_map: Dict[str, List[str]],
) -> Dict[str, Any]:
    cid = f"CWE-{c['ID']}"
    mn = c.get("MappingNotes") or {}
    return {
        "cwe_id": cid,
        "name": str(c.get("Name") or cid),
        "abstraction": "Category",
        "status": c.get("Status"),
        "description": re.sub(r"\s+", " ", str(c.get("Summary") or "")).strip() or None,
        "mapping_usage": mn.get("Usage") or "Prohibited",
        "mapping_rationale": mn.get("Rationale"),
        "remediation": None,
        "source_url": f"https://cwe.mitre.org/data/definitions/{c['ID']}.html",
        "owasp_2025": list(owasp_2025_map.get(cid) or []),
        "owasp_2021": list(owasp_2021_map.get(cid) or []),
        "owasp_api_2023": list(owasp_api_map.get(cid) or []),
    }


def sync_official_cwe_owasp_dataset(
    db: Session,
    timeout: int = 30,
) -> Dict[str, Any]:
    """
    Safe atomic update mechanism for the official MITRE CWE & OWASP dataset
    (`core/data/mitre_cwe_owasp_official.json` + PostgreSQL `cwe_definitions`).

    Steps:
      1. Fetches official MITRE CWE API v1 release version.
      2. Fetches all 30 official OWASP Top 10:2025 Final, OWASP Top 10:2021 Final,
         and OWASP API Security Top 10:2023 docs concurrently via thread-local
         resilient HTTP sessions (max_workers=6).
      3. Splits known MITRE Categories from Weaknesses and batch-fetches each via its
         dedicated official endpoint (`/category/{nums}` vs `/weakness/{nums}`)
         concurrently (max_workers=4 for weaknesses, max_workers=2 for categories).
      4. Validates schema & minimum integrity invariants BEFORE touching disk or DB.
      5. Atomically replaces `mitre_cwe_owasp_official.json` via temp sibling + os.replace,
         reloads in-memory KB (`reload_official_dataset`), and upserts `cwe_definitions`.
      6. On ANY upstream or validation failure, aborts cleanly without altering existing
         disk JSON or DB rows and records `last_error` in `enrichment_sync_metadata`.
    """
    headers = {"User-Agent": "YemenScan-ReferenceEnrichment/2.0"}
    now_iso = datetime.now(timezone.utc).isoformat()
    existing_json = cwe_kb._load_official_dataset()
    existing_ver = str(existing_json.get("metadata", {}).get("cwe_content_version") or "")

    tls = threading.local()
    created_sessions: List[requests.Session] = []
    sessions_lock = threading.Lock()

    def _get_thread_session() -> requests.Session:
        sess = getattr(tls, "session", None)
        if sess is None:
            sess = build_resilient_http_session()
            tls.session = sess
            with sessions_lock:
                created_sessions.append(sess)
        return sess

    try:
        # 1. Fetch official MITRE CWE release metadata
        live_ver = fetch_mitre_cwe_version(timeout=min(timeout, 25), session=_get_thread_session())
        if not live_ver or not live_ver.get("content_version"):
            raise RuntimeError("Failed to retrieve official MITRE CWE version from cwe-api.mitre.org")
        cwe_ver = str(live_ver["content_version"]).strip()
        cwe_date = str(live_ver.get("content_date") or "").strip() or now_iso[:10]
        logger.info(
            "[CWE/OWASP Sync] MITRE upstream version=%s (date=%s), local=%s",
            cwe_ver,
            cwe_date,
            existing_ver or "unknown",
        )

        # 2. Fetch all 30 official OWASP docs concurrently (preserving deterministic order)
        base_top10 = "https://raw.githubusercontent.com/OWASP/Top10/master"
        base_api = "https://raw.githubusercontent.com/OWASP/API-Security/master/editions/2023/en"
        owasp_specs: List[Tuple[str, str, str, str, bool]] = []
        for cat_label, fname in _OWASP_2025_OFFICIAL_FILES:
            owasp_specs.append(("2025", cat_label, f"{base_top10}/2025/docs/en/{fname}", "List of Mapped CWEs", True))
        for cat_label, fname in _OWASP_2021_OFFICIAL_FILES:
            owasp_specs.append(("2021", cat_label, f"{base_top10}/2021/docs/en/{fname}", "List of Mapped CWEs", True))
        for cat_label, fname in _OWASP_API_2023_OFFICIAL_FILES:
            owasp_specs.append(("api2023", cat_label, f"{base_api}/{fname}", "### External", False))

        def _fetch_owasp_doc(spec: Tuple[str, str, str, str, bool]) -> Tuple[str, List[str]]:
            std_key, cat_label, url, marker, require_nonempty = spec
            resp = resilient_get(url, headers=headers, timeout=timeout, session=_get_thread_session())
            resp.raise_for_status()
            cwes = _extract_owasp_doc_cwes(resp.text, marker)
            if require_nonempty and not cwes:
                raise ValueError(f"OWASP {std_key} category '{cat_label}' parsed 0 CWEs from {url}")
            return url, cwes

        fetched_owasp: Dict[str, List[str]] = {}
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(_fetch_owasp_doc, spec) for spec in owasp_specs]
            for fut in as_completed(futures):
                url, cwes = fut.result()
                fetched_owasp[url] = cwes

        owasp_2025_cats: Dict[str, Dict[str, Any]] = {}
        owasp_2025_map: Dict[str, List[str]] = {}
        for cat_label, fname in _OWASP_2025_OFFICIAL_FILES:
            url = f"{base_top10}/2025/docs/en/{fname}"
            cwes = fetched_owasp[url]
            prev_cat = dict((existing_json.get("owasp_2025_categories") or {}).get(cat_label) or {})
            prev_cat.update({"official_name": cat_label, "source_url": url, "cwes": cwes})
            owasp_2025_cats[cat_label] = prev_cat
            for cid in cwes:
                owasp_2025_map.setdefault(cid, [])
                if cat_label not in owasp_2025_map[cid]:
                    owasp_2025_map[cid].append(cat_label)

        owasp_2021_cats: Dict[str, Dict[str, Any]] = {}
        owasp_2021_map: Dict[str, List[str]] = {}
        for cat_label, fname in _OWASP_2021_OFFICIAL_FILES:
            url = f"{base_top10}/2021/docs/en/{fname}"
            cwes = fetched_owasp[url]
            prev_cat = dict((existing_json.get("owasp_2021_categories") or {}).get(cat_label) or {})
            prev_cat.update({"official_name": cat_label, "source_url": url, "cwes": cwes})
            owasp_2021_cats[cat_label] = prev_cat
            for cid in cwes:
                owasp_2021_map.setdefault(cid, [])
                if cat_label not in owasp_2021_map[cid]:
                    owasp_2021_map[cid].append(cat_label)

        owasp_api_cats: Dict[str, Dict[str, Any]] = {}
        owasp_api_map: Dict[str, List[str]] = {}
        for cat_label, fname in _OWASP_API_2023_OFFICIAL_FILES:
            url = f"{base_api}/{fname}"
            cwes = fetched_owasp[url]
            prev_cat = dict((existing_json.get("owasp_api_2023_categories") or {}).get(cat_label) or {})
            prev_cat.update({"official_name": cat_label, "source_url": url, "cwes": cwes})
            owasp_api_cats[cat_label] = prev_cat
            for cid in cwes:
                owasp_api_map.setdefault(cid, [])
                if cat_label not in owasp_api_map[cid]:
                    owasp_api_map[cid].append(cat_label)

        logger.info(
            "[CWE/OWASP Sync] Fetched 30 OWASP docs (2025=%d CWEs, 2021=%d CWEs, API2023=%d CWEs).",
            len(owasp_2025_map),
            len(owasp_2021_map),
            len(owasp_api_map),
        )

        # 3. Collect union of all mapped CWEs + existing weaknesses and refresh from MITRE CWE API v1
        all_cwe_ids = sorted(
            set(owasp_2025_map.keys())
            | set(owasp_2021_map.keys())
            | set(owasp_api_map.keys())
            | set((existing_json.get("weaknesses") or {}).keys()),
            key=lambda x: int(x.split("-")[1]),
        )

        # Only fetch CWEs from MITRE API that are missing or when CWE release version changed
        version_changed = cwe_ver != existing_ver
        weaknesses: Dict[str, Dict[str, Any]] = {}
        existing_weaknesses = existing_json.get("weaknesses") or {}
        ids_to_fetch: List[str] = []
        for cid in all_cwe_ids:
            if not version_changed and cid in existing_weaknesses:
                rec = dict(existing_weaknesses[cid])
                rec["owasp_2025"] = list(owasp_2025_map.get(cid) or [])
                rec["owasp_2021"] = list(owasp_2021_map.get(cid) or [])
                rec["owasp_api_2023"] = list(owasp_api_map.get(cid) or [])
                weaknesses[cid] = rec
            else:
                ids_to_fetch.append(cid)

        # Pre-split known MITRE Categories from Weaknesses so `/weakness/{nums}` batches
        # do not fail with HTTP 404 and fall back to hundreds of single-ID requests.
        category_ids: List[str] = [
            cid
            for cid in ids_to_fetch
            if str((existing_weaknesses.get(cid) or {}).get("abstraction") or "").strip().lower() == "category"
        ]
        category_id_set: Set[str] = set(category_ids)
        weakness_ids: List[str] = [cid for cid in ids_to_fetch if cid not in category_id_set]
        weakness_batches = [weakness_ids[i : i + 25] for i in range(0, len(weakness_ids), 25)]

        logger.info(
            "[CWE/OWASP Sync] Fetching %d weaknesses (%d batches) and %d categories in parallel...",
            len(weakness_ids),
            len(weakness_batches),
            len(category_ids),
        )

        def _apply_single_fallback(cid: str) -> None:
            single = fetch_mitre_cwe(cid, timeout=timeout, session=_get_thread_session())
            if single:
                weaknesses[cid] = {
                    "cwe_id": cid,
                    "name": single["name"],
                    "abstraction": single.get("abstraction"),
                    "status": single.get("status"),
                    "description": single.get("description"),
                    "mapping_usage": single.get("mapping_usage"),
                    "mapping_rationale": single.get("mapping_rationale"),
                    "remediation": single.get("remediation"),
                    "source_url": single.get("source_url"),
                    "owasp_2025": list(owasp_2025_map.get(cid) or []),
                    "owasp_2021": list(owasp_2021_map.get(cid) or []),
                    "owasp_api_2023": list(owasp_api_map.get(cid) or []),
                }
            elif cid in existing_weaknesses:
                rec = dict(existing_weaknesses[cid])
                rec["owasp_2025"] = list(owasp_2025_map.get(cid) or [])
                rec["owasp_2021"] = list(owasp_2021_map.get(cid) or [])
                rec["owasp_api_2023"] = list(owasp_api_map.get(cid) or [])
                weaknesses[cid] = rec

        def _fetch_weakness_batch(
            batch_ids: List[str],
        ) -> Tuple[Dict[str, Dict[str, Any]], List[str], List[str]]:
            remaining = list(batch_ids)
            fetched_records: Dict[str, Dict[str, Any]] = {}
            found_in_chunk: Set[str] = set()
            discovered_cats: List[str] = []
            sess = _get_thread_session()
            while remaining:
                nums = ",".join(c.split("-")[1] for c in remaining)
                r_w = resilient_get(
                    f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{nums}",
                    headers=headers,
                    timeout=timeout,
                    session=sess,
                )
                if r_w.status_code == 200:
                    for w in (r_w.json().get("Weaknesses") or []):
                        cid = f"CWE-{w['ID']}"
                        found_in_chunk.add(cid)
                        fetched_records[cid] = _format_mitre_weakness_record(
                            w, owasp_2025_map, owasp_2021_map, owasp_api_map
                        )
                    break
                if r_w.status_code == 404 and "category endpoint" in (r_w.text or "").lower():
                    m = re.search(r"cwe\s*\((\d+)\)\s*not found", r_w.text or "", re.IGNORECASE)
                    if m:
                        cat_cid = f"CWE-{int(m.group(1))}"
                        if cat_cid in remaining:
                            remaining.remove(cat_cid)
                            if cat_cid not in category_id_set and cat_cid not in discovered_cats:
                                discovered_cats.append(cat_cid)
                            continue
                break
            missing_ids = [cid for cid in remaining if cid not in found_in_chunk]
            return fetched_records, discovered_cats, missing_ids

        discovered_category_ids: List[str] = []
        missing_weakness_ids: List[str] = []
        if weakness_batches:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(_fetch_weakness_batch, batch) for batch in weakness_batches]
                for fut in as_completed(futures):
                    recs, disc_cats, miss_ids = fut.result()
                    weaknesses.update(recs)
                    for cat_cid in disc_cats:
                        if cat_cid not in discovered_category_ids:
                            discovered_category_ids.append(cat_cid)
                    missing_weakness_ids.extend(miss_ids)

        for cid in missing_weakness_ids:
            _apply_single_fallback(cid)

        # 3b. Batch fetch known + newly discovered Category IDs via `/category/{nums}`
        all_category_ids = list(category_ids) + discovered_category_ids
        category_batches = [all_category_ids[i : i + 25] for i in range(0, len(all_category_ids), 25)]

        def _fetch_category_batch(
            batch_ids: List[str],
        ) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
            nums = ",".join(c.split("-")[1] for c in batch_ids)
            r_c = resilient_get(
                f"https://cwe-api.mitre.org/api/v1/cwe/category/{nums}",
                headers=headers,
                timeout=timeout,
                session=_get_thread_session(),
            )
            fetched_records: Dict[str, Dict[str, Any]] = {}
            found_cats: Set[str] = set()
            if r_c.status_code == 200:
                for c in (r_c.json().get("Categories") or []):
                    cid = f"CWE-{c['ID']}"
                    found_cats.add(cid)
                    fetched_records[cid] = _format_mitre_category_record(
                        c, owasp_2025_map, owasp_2021_map, owasp_api_map
                    )
            missing = [cid for cid in batch_ids if cid not in found_cats]
            return fetched_records, missing

        missing_category_ids: List[str] = []
        if category_batches:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(_fetch_category_batch, batch) for batch in category_batches]
                for fut in as_completed(futures):
                    recs, miss_ids = fut.result()
                    weaknesses.update(recs)
                    missing_category_ids.extend(miss_ids)

        for cid in missing_category_ids:
            _apply_single_fallback(cid)

        logger.info(
            "[CWE/OWASP Sync] Collected %d MITRE CWE definitions; validating and writing atomically...",
            len(weaknesses),
        )

        # 4. Strict integrity validation BEFORE atomic disk/DB swap
        if len(owasp_2025_cats) != 10:
            raise ValueError(f"Expected 10 OWASP 2025 categories, got {len(owasp_2025_cats)}")
        if len(owasp_2021_cats) != 10:
            raise ValueError(f"Expected 10 OWASP 2021 categories, got {len(owasp_2021_cats)}")
        if len(owasp_api_cats) != 10:
            raise ValueError(f"Expected 10 OWASP API 2023 categories, got {len(owasp_api_cats)}")
        if len(owasp_2025_map) < 200 or len(owasp_2021_map) < 150 or len(owasp_api_map) < 15:
            raise ValueError(
                f"OWASP CWE map integrity threshold failed: 2025={len(owasp_2025_map)}, "
                f"2021={len(owasp_2021_map)}, api2023={len(owasp_api_map)}"
            )
        if len(weaknesses) < 250:
            raise ValueError(f"Weaknesses integrity threshold failed: count={len(weaknesses)} < 250")

        new_meta = dict(existing_json.get("metadata") or {})
        new_meta.update({
            "cwe_content_version": cwe_ver,
            "cwe_content_date": cwe_date,
            "total_weaknesses_bundled": len(weaknesses),
            "owasp_2025_cwe_count": len(owasp_2025_map),
            "owasp_2021_cwe_count": len(owasp_2021_map),
            "owasp_api_2023_cwe_count": len(owasp_api_map),
            "last_atomic_sync_at": now_iso,
        })

        new_payload = {
            "metadata": new_meta,
            "owasp_2025_categories": owasp_2025_cats,
            "owasp_2021_categories": owasp_2021_cats,
            "owasp_api_2023_categories": owasp_api_cats,
            "owasp_2025_cwe_map": owasp_2025_map,
            "owasp_2021_cwe_map": owasp_2021_map,
            "owasp_api_2023_cwe_map": owasp_api_map,
            "weaknesses": weaknesses,
        }

        # 5. Atomic file replacement (tmp sibling + atomic_replace) + in-memory reload + DB upsert
        data_path: Path = cwe_kb._DATA_FILE
        atomic_write_json(data_path, new_payload, indent=2, ensure_ascii=False)

        cwe_kb.reload_official_dataset()
        seeded_count = seed_cwe_definitions_to_db(db)
        logger.info(
            "[CWE/OWASP Sync] Atomic swap & DB seed complete: v%s (%d definitions).",
            cwe_ver,
            seeded_count,
        )

        return {
            "status": "VERIFIED",
            "cwe_version": cwe_ver,
            "cwe_date": cwe_date,
            "version_changed": version_changed,
            "weaknesses_synced": seeded_count,
            "owasp_2025_cwes": len(owasp_2025_map),
            "owasp_2021_cwes": len(owasp_2021_map),
            "owasp_api_2023_cwes": len(owasp_api_map),
            "synced_at": now_iso,
        }
    except Exception as exc:
        existing_meta = db.query(EnrichmentSyncMetadata).filter(
            EnrichmentSyncMetadata.source_name == "mitre_cwe"
        ).first()
        fail_status = "STALE" if (existing_meta and existing_meta.last_successful_sync) else "ERROR"
        _record_sync_metadata(
            db=db,
            source_name="mitre_cwe",
            source_url="https://cwe-api.mitre.org/api/v1/",
            status=fail_status,
            last_error=str(exc),
            succeeded=False,
        )
        db.commit()
        raise
    finally:
        for sess in created_sessions:
            try:
                sess.close()
            except Exception:
                pass


def ensure_cwe_definition(
    db: Session,
    cwe_id: Optional[str],
    fetch_remote: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Resolves official MITRE CWE metadata (Name, Description, Abstraction, Status,
    MappingNotes.Usage, Direct OWASP mappings) from:
      1. PostgreSQL `cwe_definitions`
      2. Official bundled MITRE CWE v4.21 dataset
      3. MITRE CWE REST API v1 (`cwe-api.mitre.org`)

    STRICT RULE: NEVER performs ChildOf parent-walking to force an OWASP category.
    If a CWE is not directly mapped in official OWASP 2025/2021/API 2023 lists,
    its OWASP lists remain empty ([]).
    """
    norm_cwe = normalize_cwe_id(cwe_id)
    if not norm_cwe:
        return None

    row = db.query(CWEDefinition).filter(CWEDefinition.cwe_id == norm_cwe).first()
    if row:
        result = {
            "cwe_id": row.cwe_id,
            "name": row.name,
            "description": row.description,
            "abstraction": row.abstraction,
            "status": row.status,
            "cwe_version": row.cwe_version,
            "mapping_usage": row.mapping_usage,
            "mapping_rationale": row.mapping_rationale,
            "owasp_2025": list(row.owasp_2025 or []),
            "owasp_2021": list(row.owasp_2021_list or ([row.owasp_2021] if row.owasp_2021 else [])),
            "owasp_api_2023": list(row.owasp_api_2023_list or ([row.owasp_api_2023] if row.owasp_api_2023 else [])),
            "remediation": row.remediation,
            "source_url": row.source_url,
            "source": row.source,
        }
        cache_cwe_metadata_in_memory(result)
        return result

    kb_meta = get_cwe_metadata(norm_cwe)
    if kb_meta:
        now_utc = datetime.now(timezone.utc)
        ow25 = list(kb_meta.get("owasp_2025") or [])
        ow21 = list(kb_meta.get("owasp_2021") or [])
        ow_api = list(kb_meta.get("owasp_api_2023") or [])
        row = CWEDefinition(
            cwe_id=norm_cwe,
            name=str(kb_meta["name"])[:500],
            description=kb_meta.get("description"),
            abstraction=kb_meta.get("abstraction"),
            status=kb_meta.get("status"),
            cwe_version=cwe_kb.CWE_CONTENT_VERSION,
            mapping_usage=kb_meta.get("mapping_usage"),
            mapping_rationale=kb_meta.get("mapping_rationale"),
            owasp_2025=ow25,
            owasp_2021=ow21[0][:120] if ow21 else None,
            owasp_2021_list=ow21,
            owasp_api_2023=ow_api[0][:120] if ow_api else None,
            owasp_api_2023_list=ow_api,
            remediation=kb_meta.get("remediation"),
            parent_cwe_ids=[],
            source="mitre_cwe_official",
            source_url=kb_meta.get("source_url"),
            updated_at=now_utc,
        )
        db.add(row)
        db.flush()
        return ensure_cwe_definition(db, norm_cwe, fetch_remote=False)

    if not fetch_remote:
        return None

    try:
        remote = fetch_mitre_cwe(norm_cwe)
    except Exception as exc:
        logger.debug("MITRE CWE API lookup failed for %s: %s", norm_cwe, exc)
        return None

    if not remote:
        return None

    ow_direct = resolve_owasp_for_cwes([norm_cwe], is_api_context=True)
    now_utc = datetime.now(timezone.utc)
    row = CWEDefinition(
        cwe_id=norm_cwe,
        name=remote["name"],
        description=remote.get("description"),
        abstraction=remote.get("abstraction"),
        status=remote.get("status"),
        cwe_version=cwe_kb.CWE_CONTENT_VERSION,
        mapping_usage=remote.get("mapping_usage"),
        mapping_rationale=remote.get("mapping_rationale"),
        owasp_2025=ow_direct["owasp_2025_categories"],
        owasp_2021=ow_direct["owasp_historical_2021"][:120] if ow_direct["owasp_historical_2021"] else None,
        owasp_2021_list=ow_direct["owasp_2021_categories"],
        owasp_api_2023=ow_direct["owasp_api_2023"][:120] if ow_direct["owasp_api_2023"] else None,
        owasp_api_2023_list=ow_direct["owasp_api_2023_categories"],
        remediation=remote.get("remediation"),
        parent_cwe_ids=remote.get("parent_cwe_ids") or [],
        source="mitre_cwe_api",
        source_url=remote.get("source_url"),
        updated_at=now_utc,
    )
    db.add(row)
    db.flush()
    return ensure_cwe_definition(db, norm_cwe, fetch_remote=False)


# ==============================================================================
# 2. Atomic CISA KEV Full-Mirror Synchronization (Additions, Updates & Withdrawals)
# ==============================================================================
def sync_cisa_kev_to_db(
    db: Session,
    kev_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Atomically mirrors the official CISA KEV JSON feed into `cisa_kev_entries`:
      1. Validates feed schema and exact count BEFORE touching database state.
      2. Upserts all current entries as `is_active = True`.
      3. Detects and marks withdrawn/removed KEV entries as `is_active = False`
         with `removed_at = now_utc` (preserving audit history).
      4. Updates `vulnerability_catalog` tri-state `is_cisa_kev` (True for active KEV,
         False for CVE rows verified NOT in KEV — including revoking withdrawn KEVs!)
         WITHOUT ever altering CVSS or EPSS values.
      5. Records full sync telemetry in `enrichment_sync_metadata['cisa_kev']`.
    """
    now_utc = datetime.now(timezone.utc)
    try:
        data = kev_payload if kev_payload is not None else fetch_cisa_kev_feed()
    except Exception as exc:
        existing_meta = db.query(EnrichmentSyncMetadata).filter(
            EnrichmentSyncMetadata.source_name == "cisa_kev"
        ).first()
        fail_status = "STALE" if (existing_meta and existing_meta.last_successful_sync) else "ERROR"
        _record_sync_metadata(
            db=db,
            source_name="cisa_kev",
            source_url=CISA_KEV_FEED_URL,
            status=fail_status,
            last_error=str(exc),
            succeeded=False,
        )
        db.commit()
        raise

    entries = data.get("entries") or []
    declared_count = data.get("declared_count")
    if not entries or (declared_count is not None and len(entries) != int(declared_count)):
        raise ValueError("Refusing atomic KEV swap: empty or mismatched entry count.")

    catalog_version = data.get("catalog_version")
    date_released = data.get("date_released")
    source_url = data.get("source_url") or CISA_KEV_FEED_URL

    db_rows: List[Dict[str, Any]] = []
    kev_by_cve: Dict[str, Dict[str, Any]] = {}
    for e in entries:
        cid = str(e.get("cve_id") or "").strip().upper()
        if not cid or not _CVE_RE.match(cid):
            continue
        row = {
            "cve_id": cid,
            "vendor_project": e.get("vendor_project"),
            "product": e.get("product"),
            "vulnerability_name": e.get("vulnerability_name"),
            "short_description": e.get("short_description"),
            "required_action": e.get("required_action"),
            "date_added": e.get("date_added"),
            "due_date": e.get("due_date"),
            "known_ransomware_campaign_use": e.get("known_ransomware_campaign_use") or "Unknown",
            "cwe_ids": e.get("cwe_ids") or [],
            "notes": e.get("notes"),
            "catalog_version": e.get("catalog_version") or catalog_version,
            "date_released": e.get("date_released") or date_released,
            "source_url": e.get("source_url") or source_url,
            "is_active": True,
            "removed_at": None,
            "synced_at": now_utc,
        }
        db_rows.append(row)
        kev_by_cve[cid] = row

    active_kev_ids = set(kev_by_cve.keys())

    # Atomic upsert of all active KEV entries
    _upsert_rows(
        db=db,
        model_cls=CISAKEVEntry,
        rows=db_rows,
        pk_cols=["cve_id"],
        update_cols=[
            "vendor_project",
            "product",
            "vulnerability_name",
            "short_description",
            "required_action",
            "date_added",
            "due_date",
            "known_ransomware_campaign_use",
            "cwe_ids",
            "notes",
            "catalog_version",
            "date_released",
            "source_url",
            "is_active",
            "removed_at",
            "synced_at",
        ],
    )

    # Mark withdrawn entries atomically without deleting historical audit trail
    withdrawn_count = 0
    existing_active_rows = (
        db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(True)).all()
    )
    for row_obj in existing_active_rows:
        if row_obj.cve_id not in active_kev_ids:
            row_obj.is_active = False
            row_obj.removed_at = now_utc
            withdrawn_count += 1

    # Propagate authoritative KEV tri-state onto ALL CVE rows in vulnerability_catalog
    updated_kev_true = 0
    updated_kev_false = 0
    all_cve_catalog = (
        db.query(VulnerabilityCatalog)
        .filter(VulnerabilityCatalog.cve_id.isnot(None))
        .all()
    )
    now_iso = now_utc.isoformat()
    for cat in all_cve_catalog:
        kev = kev_by_cve.get(cat.cve_id)
        prov = dict(cat.source_provenance or {})
        if kev:
            cat.is_cisa_kev = True
            cat.kev_status = "VERIFIED"
            cat.kev_checked_at = now_utc
            cat.cisa_kev_date_added = kev.get("date_added")
            cat.cisa_kev_due_date = kev.get("due_date")
            cat.cisa_ransomware_use = kev.get("known_ransomware_campaign_use")
            if not cat.standard_remediation and kev.get("required_action"):
                cat.standard_remediation = kev["required_action"]
            if not cat.cwe_id and kev.get("cwe_ids"):
                cat.cwe_id = kev["cwe_ids"][0]
                cat.cwe_ids = kev["cwe_ids"]
                cat.cwe_status = "VERIFIED"
            prov["cisa_kev"] = {
                "source_name": "CISA KEV",
                "source_url": source_url,
                "source_version": catalog_version,
                "source_record_id": cat.cve_id,
                "source_published_at": kev.get("date_added"),
                "source_last_modified": date_released,
                "fetched_at": now_iso,
                "last_successful_sync": now_iso,
                "verification_status": "VERIFIED",
                "due_date_note": "CISA BOD 22-01 federal remediation deadline (informational reference, not universal SLA).",
            }
            cat.source_provenance = prov
            updated_kev_true += 1
        else:
            # Verified NOT in active CISA KEV (also revokes any previously withdrawn KEV!)
            cat.is_cisa_kev = False
            cat.kev_status = "VERIFIED"
            cat.kev_checked_at = now_utc
            cat.cisa_kev_date_added = None
            cat.cisa_kev_due_date = None
            cat.cisa_ransomware_use = None
            prov["cisa_kev"] = {
                "source_name": "CISA KEV",
                "source_url": source_url,
                "source_version": catalog_version,
                "source_record_id": cat.cve_id,
                "source_published_at": None,
                "source_last_modified": date_released,
                "fetched_at": now_iso,
                "last_successful_sync": now_iso,
                "verification_status": "VERIFIED",
                "in_kev": False,
            }
            cat.source_provenance = prov
            updated_kev_false += 1

    _record_sync_metadata(
        db=db,
        source_name="cisa_kev",
        source_url=source_url,
        source_version=catalog_version,
        source_published_at=date_released,
        record_count=len(db_rows),
        status="VERIFIED",
        succeeded=True,
        details={
            "withdrawn_entries": withdrawn_count,
            "updated_catalog_kev_true": updated_kev_true,
            "updated_catalog_kev_false": updated_kev_false,
        },
    )
    db.commit()
    return {
        "status": "VERIFIED",
        "catalog_version": catalog_version,
        "date_released": date_released,
        "synced_entries": len(db_rows),
        "withdrawn_entries": withdrawn_count,
        "updated_catalog_entries": updated_kev_true,
        "verified_non_kev_entries": updated_kev_false,
        "synced_at": now_iso,
    }


# ==============================================================================
# 3. Independent Daily FIRST.org EPSS Synchronization (Monotonic Date Guard)
# ==============================================================================
def _is_older_epss_date(incoming_date: Optional[str], existing_date: Optional[str]) -> bool:
    """Returns True strictly if incoming ISO date (YYYY-MM-DD) is strictly older than existing."""
    if not incoming_date or not existing_date:
        return False
    return str(incoming_date)[:10] < str(existing_date)[:10]


def sync_epss_for_catalog(
    db: Session,
    cve_ids: Optional[Iterable[str]] = None,
    epss_payload: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Independently synchronizes FIRST.org EPSS scores/percentiles for cataloged CVEs:
      - Never allows an older `epss_date` to overwrite a newer `epss_date`.
      - Never writes 0.0 for missing CVEs (marks `UNAVAILABLE`).
      - On network failure, preserves existing valid EPSS scores and marks `STALE`.
    """
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()

    if cve_ids is not None:
        clean_cves = list(dict.fromkeys(
            str(c).strip().upper() for c in cve_ids if _CVE_RE.match(str(c or "").strip())
        ))
        catalog_rows = (
            db.query(VulnerabilityCatalog)
            .filter(VulnerabilityCatalog.cve_id.in_(clean_cves))
            .all()
            if clean_cves
            else []
        )
    else:
        catalog_rows = (
            db.query(VulnerabilityCatalog)
            .filter(
                VulnerabilityCatalog.cve_id.isnot(None),
                VulnerabilityCatalog.enrichment_status.notin_(("REJECTED", "QUARANTINED_TEST")),
            )
            .all()
        )
        clean_cves = [r.cve_id for r in catalog_rows if r.cve_id]

    if not clean_cves:
        return {"status": "VERIFIED", "requested": 0, "updated": 0, "unavailable": 0, "skipped_older": 0}

    try:
        epss_map = epss_payload if epss_payload is not None else fetch_epss_batch(clean_cves)
    except Exception as exc:
        # Preserve existing valid EPSS values; mark previously verified scores as STALE
        for row in catalog_rows:
            if row.epss_score is not None:
                row.epss_status = "STALE"
            else:
                row.epss_status = "ERROR"
        existing_meta = db.query(EnrichmentSyncMetadata).filter(
            EnrichmentSyncMetadata.source_name == "first_epss"
        ).first()
        fail_status = "STALE" if (existing_meta and existing_meta.last_successful_sync) else "ERROR"
        _record_sync_metadata(
            db=db,
            source_name="first_epss",
            source_url=FIRST_EPSS_API_URL,
            status=fail_status,
            last_error=str(exc),
            succeeded=False,
        )
        db.commit()
        raise

    updated = 0
    unavailable = 0
    skipped_older = 0
    latest_date: Optional[str] = None
    source_version: Optional[str] = None

    for row in catalog_rows:
        cid = row.cve_id
        prov = dict(row.source_provenance or {})
        epss = epss_map.get(cid)
        if epss:
            inc_date = epss.get("epss_date")
            if _is_older_epss_date(inc_date, row.epss_date):
                skipped_older += 1
                continue
            row.epss_score = epss["epss_score"]
            row.epss_percentile = epss["epss_percentile"]
            row.epss_date = inc_date
            row.epss_fetched_at = now_utc
            row.epss_status = "VERIFIED"
            if inc_date and (latest_date is None or inc_date > latest_date):
                latest_date = inc_date
            source_version = epss.get("source_version") or source_version
            prov["first_epss"] = {
                "source_name": "FIRST EPSS",
                "source_url": epss.get("source_url") or f"{FIRST_EPSS_API_URL}?cve={cid}",
                "source_version": epss.get("source_version") or "1.0",
                "source_record_id": cid,
                "source_published_at": inc_date,
                "source_last_modified": inc_date,
                "fetched_at": epss.get("fetched_at") or now_iso,
                "last_successful_sync": now_iso,
                "verification_status": "VERIFIED",
            }
            row.source_provenance = prov
            updated += 1
        else:
            if row.epss_score is None:
                row.epss_status = "UNAVAILABLE"
            row.epss_fetched_at = now_utc
            prov["first_epss"] = {
                "source_name": "FIRST EPSS",
                "source_url": f"{FIRST_EPSS_API_URL}?cve={cid}",
                "source_version": source_version or "1.0",
                "source_record_id": cid,
                "fetched_at": now_iso,
                "last_successful_sync": now_iso,
                "verification_status": "UNAVAILABLE",
            }
            row.source_provenance = prov
            unavailable += 1

    _record_sync_metadata(
        db=db,
        source_name="first_epss",
        source_url=FIRST_EPSS_API_URL,
        source_version=source_version or "1.0",
        source_published_at=latest_date,
        record_count=updated,
        status="VERIFIED",
        succeeded=True,
        details={"requested": len(clean_cves), "updated": updated, "unavailable": unavailable, "skipped_older": skipped_older},
    )
    db.commit()
    return {
        "status": "VERIFIED",
        "requested": len(clean_cves),
        "updated": updated,
        "unavailable": unavailable,
        "skipped_older": skipped_older,
        "latest_epss_date": latest_date,
        "synced_at": now_iso,
    }


# ==============================================================================
# 4. On-Demand & Periodic CVE Reference Enrichment (NVD v2 + CVE Program v5 + EPSS + KEV)
# ==============================================================================
def find_cves_needing_enrichment(
    db: Session,
    cve_ids: Iterable[str],
    ttl_days: int = NVD_ANALYZED_TTL_DAYS,
    incomplete_ttl_hours: int = NVD_INCOMPLETE_TTL_HOURS,
) -> List[str]:
    """
    Identifies CVEs needing official reference synchronization, using faster
    re-checking for NVD incomplete records (`Received`, `Awaiting Analysis`,
    `Undergoing Analysis`, `PENDING`, `PARTIAL`, `ERROR`) than for `Analyzed` CVEs.
    """
    clean: List[str] = []
    for raw in cve_ids:
        c = str(raw or "").strip().upper()
        if _CVE_RE.match(c) and c not in clean:
            clean.append(c)
    if not clean:
        return []

    now_utc = datetime.now(timezone.utc)
    analyzed_cutoff = now_utc - timedelta(days=max(1, ttl_days))
    incomplete_cutoff = now_utc - timedelta(hours=max(1, incomplete_ttl_hours))

    existing = (
        db.query(VulnerabilityCatalog)
        .filter(VulnerabilityCatalog.cve_id.in_(clean))
        .all()
    )
    by_cve = {row.cve_id: row for row in existing if row.cve_id}

    needed: List[str] = []
    for cve in clean:
        row = by_cve.get(cve)
        if row is None:
            needed.append(cve)
            continue
        status_up = (row.enrichment_status or "PENDING").upper()
        if status_up == "QUARANTINED_TEST":
            continue
        if status_up in ("PENDING", "ERROR", "STALE"):
            needed.append(cve)
            continue
        last_at = row.last_enriched_at
        if last_at is None:
            needed.append(cve)
            continue
        if last_at.tzinfo is None:
            last_at = last_at.replace(tzinfo=timezone.utc)

        v_stat = (row.vuln_status or "").strip().lower()
        is_incomplete = status_up in ("PARTIAL", "UNAVAILABLE") or v_stat in _INCOMPLETE_NVD_STATUSES
        cutoff = incomplete_cutoff if is_incomplete else analyzed_cutoff
        if last_at < cutoff:
            needed.append(cve)

    return needed


def _acquire_cve_lock(cve_id: str, ttl_seconds: int = 120):
    """Best-effort Redis distributed lock preventing concurrent duplicate CVE fetches."""
    r_client = _get_redis_client()
    if r_client is None:
        return None
    try:
        lock = r_client.lock(f"yemenscan:lock:enrich:{cve_id}", timeout=ttl_seconds, blocking=False)
        if lock.acquire(blocking=False):
            return lock
        return False
    except Exception:
        return None


def _release_cve_lock(lock) -> None:
    if lock and lock is not False:
        try:
            lock.release()
        except Exception:
            pass


def _refresh_scan_stats_summary(db: Session, scan_ids: Set[str]) -> None:
    """Recomputes stats_summary effective severity counts on affected scan_sessions."""
    for sid in scan_ids:
        sess = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
        if not sess:
            continue
        from core.vuln_normalizer import compute_scan_stats_from_db

        stats = compute_scan_stats_from_db(db, sid)
        summary = dict(sess.stats_summary or {})
        summary.update(stats)
        summary["total_vulnerabilities"] = stats["vulnerability_count"]
        summary["last_enriched_at"] = datetime.now(timezone.utc).isoformat()
        sess.stats_summary = summary


def _recalibrate_linked_findings(
    db: Session,
    cat: VulnerabilityCatalog,
    affected_scan_ids: Set[str],
) -> None:
    """
    Propagates official reference updates to linked `VulnerabilityFindings`
    across BOTH direct `catalog_id` AND `FindingCVELink`:
      - NEVER overwrites `finding.scanner_severity` (preserves original tool severity).
      - Updates `finding.effective_severity` and `finding.severity_source` ONLY
        when the finding's primary CVE has a VERIFIED official CVSS rating.
      - Never averages/merges scores for multi-CVE findings.
    """
    direct_findings = (
        db.query(VulnerabilityFindings)
        .filter(VulnerabilityFindings.catalog_id == cat.id)
        .all()
    )
    linked_ids = [
        lnk.finding_id
        for lnk in db.query(FindingCVELink).filter(FindingCVELink.catalog_id == cat.id).all()
    ]
    all_findings_map: Dict[int, VulnerabilityFindings] = {f.id: f for f in direct_findings}
    if linked_ids:
        extra = (
            db.query(VulnerabilityFindings)
            .filter(VulnerabilityFindings.id.in_(linked_ids))
            .all()
        )
        for f in extra:
            all_findings_map[f.id] = f

    for f in all_findings_map.values():
        affected_scan_ids.add(f.scan_id)
        # Only recalibrate effective_severity when this catalog is the finding's primary catalog
        if f.catalog_id == cat.id and f.status in ("open", "confirmed"):
            _prov_cvss = (cat.source_provenance or {}).get("cvss", {}) if isinstance(cat.source_provenance, dict) else {}
            _eff = resolve_effective_severity(
                scanner_severity=f.scanner_severity or f.severity,
                tool_source=f.source,
                cvss_status=cat.cvss_status,
                cvss_severity=cat.cvss_severity,
                cvss_version=cat.cvss_version,
                cvss_source=cat.cvss_source,
                has_internal_conflict=bool(_prov_cvss.get("has_internal_conflict", False)),
            )
            f.effective_severity = _eff["effective_severity"]
            _compat = _eff["effective_severity"].lower()
            f.severity = "info" if _compat == "informational" else _compat
            f.severity_source = _eff["severity_source"]


def enrich_cve_batch(
    db: Session,
    cve_ids: Iterable[str],
    force_refresh: bool = False,
    ttl_days: int = NVD_ANALYZED_TTL_DAYS,
) -> Dict[str, Any]:
    """
    Enriches a batch of validated CVE IDs EXCLUSIVELY from official sources:
      1. Local PostgreSQL `cisa_kev_entries` atomic mirror (tri-state True/False/None).
      2. FIRST.org EPSS API v1 batch request (monotonic date guard; never 0.0 on miss).
      3. NIST NVD API v2.0 + MITRE CVE Services v5 (all official CVSS v2.0/v3.0/v3.1/v4.0
         assessments retained verbatim, validated without local math, selected by
         documented authority policy).
      4. MITRE CWE v4.21 + REST API v1 (direct OWASP 2025 & 2021 lookup; ZERO ChildOf traversal).
      5. Never overwrites existing verified official data with NULL on transient failure.
    """
    candidates = [str(c or "").strip().upper() for c in cve_ids if _CVE_RE.match(str(c or "").strip())]
    candidates = list(dict.fromkeys(candidates))
    if not candidates:
        return {"requested": 0, "enriched": 0, "skipped": 0, "rejected": 0, "failed": 0, "details": {}}

    to_process = candidates if force_refresh else find_cves_needing_enrichment(db, candidates, ttl_days=ttl_days)
    skipped = len(candidates) - len(to_process)
    if not to_process:
        return {"requested": len(candidates), "enriched": 0, "skipped": skipped, "rejected": 0, "failed": 0, "details": {}}

    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()

    # 1. Check whether official CISA KEV mirror is synced
    kev_sync_meta = db.query(EnrichmentSyncMetadata).filter(
        EnrichmentSyncMetadata.source_name == "cisa_kev"
    ).first()
    kev_rows = (
        db.query(CISAKEVEntry)
        .filter(CISAKEVEntry.cve_id.in_(to_process), CISAKEVEntry.is_active.is_(True))
        .all()
    )
    kev_map = {k.cve_id: k for k in kev_rows}
    kev_mirror_ready = bool(
        (kev_sync_meta and kev_sync_meta.last_successful_sync is not None)
        or db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(True)).first() is not None
    )

    # 2. Batch query FIRST.org EPSS API
    epss_map: Dict[str, Dict[str, Any]] = {}
    epss_api_failed = False
    try:
        epss_map = fetch_epss_batch(to_process)
    except Exception as exc:
        epss_api_failed = True
        logger.warning("EPSS batch fetch failed (%s); preserving existing EPSS values.", exc)

    enriched_count = 0
    rejected_count = 0
    failed_count = 0
    affected_scan_ids: Set[str] = set()
    details: Dict[str, str] = {}

    for cve_id in to_process:
        lock = _acquire_cve_lock(cve_id)
        if lock is False:
            skipped += 1
            details[cve_id] = "locked_by_peer"
            continue

        try:
            cat = db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.cve_id == cve_id).first()
            if cat is None:
                cat = VulnerabilityCatalog(
                    cve_id=cve_id,
                    cve_ids=[cve_id],
                    title=cve_id,
                    enrichment_status="PENDING",
                    cvss_status="PENDING",
                    cwe_status="PENDING",
                    epss_status="PENDING",
                    kev_status="PENDING",
                )
                db.add(cat)
                db.flush()

            prov = dict(cat.source_provenance or {})
            nvd_data: Optional[Dict[str, Any]] = None
            mitre_data: Optional[Dict[str, Any]] = None
            fetch_errors: List[str] = []
            sources_succeeded: List[str] = []
            sources_failed: List[str] = []

            # NIST NVD and MITRE CVE Program are complementary official sources:
            # ALWAYS query BOTH independently on enrichment/refresh so official CNA/ADP
            # assessments (including CVSS v4.0) are never skipped just because NVD returned
            # a CVSS v3.1 score or CWE.
            try:
                nvd_data = fetch_nvd_cve(cve_id)
                sources_succeeded.append("nist_nvd_v2")
            except Exception as exc:
                fetch_errors.append(f"nvd:{exc}")
                sources_failed.append("nist_nvd_v2")
                prov["nist_nvd"] = {
                    **(prov.get("nist_nvd") if isinstance(prov.get("nist_nvd"), dict) else {}),
                    "source_name": "NIST NVD",
                    "source_record_id": cve_id,
                    "fetched_at": now_iso,
                    "verification_status": "ERROR",
                    "last_error": str(exc)[:500],
                }
                logger.warning("NVD fetch failed for %s: %s", cve_id, exc)

            try:
                mitre_data = fetch_mitre_cve(cve_id)
                sources_succeeded.append("mitre_cve_v5")
            except Exception as exc:
                fetch_errors.append(f"mitre_cve:{exc}")
                sources_failed.append("mitre_cve_v5")
                prov["mitre_cve"] = {
                    **(prov.get("mitre_cve") if isinstance(prov.get("mitre_cve"), dict) else {}),
                    "source_name": "MITRE CVE Program",
                    "source_record_id": cve_id,
                    "fetched_at": now_iso,
                    "verification_status": "ERROR",
                    "last_error": str(exc)[:500],
                }
                logger.warning("MITRE CVE v5 fetch failed for %s: %s", cve_id, exc)

            prov["enrichment_completeness"] = {
                "sources_queried": ["nist_nvd_v2", "mitre_cve_v5"],
                "sources_succeeded": sources_succeeded,
                "sources_failed": sources_failed,
                "complete": bool(not sources_failed),
                "checked_at": now_iso,
            }

            # Apply CISA KEV tri-state (only if mirror is synced; never overwrite with False if unsynced)
            kev = kev_map.get(cve_id)
            if kev:
                cat.is_cisa_kev = True
                cat.kev_status = "VERIFIED"
                cat.kev_checked_at = now_utc
                cat.cisa_kev_date_added = kev.date_added
                cat.cisa_kev_due_date = kev.due_date
                cat.cisa_ransomware_use = kev.known_ransomware_campaign_use
                prov["cisa_kev"] = {
                    "source_name": "CISA KEV",
                    "source_url": kev.source_url or CISA_KEV_FEED_URL,
                    "source_version": kev.catalog_version,
                    "source_record_id": cve_id,
                    "source_published_at": kev.date_added,
                    "source_last_modified": kev.date_released,
                    "fetched_at": now_iso,
                    "last_successful_sync": now_iso,
                    "verification_status": "VERIFIED",
                }
            elif kev_mirror_ready:
                cat.is_cisa_kev = False
                cat.kev_status = "VERIFIED"
                cat.kev_checked_at = now_utc
                cat.cisa_kev_date_added = None
                cat.cisa_kev_due_date = None
                cat.cisa_ransomware_use = None
                prov["cisa_kev"] = {
                    "source_name": "CISA KEV",
                    "source_url": CISA_KEV_FEED_URL,
                    "source_version": kev_sync_meta.source_version if kev_sync_meta else None,
                    "source_record_id": cve_id,
                    "fetched_at": now_iso,
                    "last_successful_sync": now_iso,
                    "verification_status": "VERIFIED",
                    "in_kev": False,
                }
            else:
                if cat.kev_checked_at is None:
                    cat.is_cisa_kev = None
                    cat.kev_status = "PENDING"

            # Apply FIRST EPSS (monotonic date guard; preserve valid score as STALE on API failure)
            epss = epss_map.get(cve_id)
            if epss:
                if not _is_older_epss_date(epss.get("epss_date"), cat.epss_date):
                    cat.epss_score = epss["epss_score"]
                    cat.epss_percentile = epss["epss_percentile"]
                    cat.epss_date = epss["epss_date"]
                    cat.epss_fetched_at = now_utc
                    cat.epss_status = "VERIFIED"
                    prov["first_epss"] = {
                        "source_name": "FIRST EPSS",
                        "source_url": epss.get("source_url") or f"{FIRST_EPSS_API_URL}?cve={cve_id}",
                        "source_version": epss.get("source_version") or "1.0",
                        "source_record_id": cve_id,
                        "source_published_at": epss.get("epss_date"),
                        "source_last_modified": epss.get("epss_date"),
                        "fetched_at": epss.get("fetched_at") or now_iso,
                        "last_successful_sync": now_iso,
                        "verification_status": "VERIFIED",
                    }
            elif epss_api_failed:
                cat.epss_status = "STALE" if cat.epss_score is not None else "ERROR"
            else:
                if cat.epss_score is None:
                    cat.epss_status = "UNAVAILABLE"
                cat.epss_fetched_at = now_utc

            # Handle case where BOTH NVD and MITRE CVE failed or returned 404
            if nvd_data is None and mitre_data is None:
                # CRITICAL: NEVER overwrite previously verified official CVSS/CWE with NULL on transient failure!
                had_verified_cvss = cat.cvss_status in ("VERIFIED", "STALE") and cat.cvss_score is not None
                if fetch_errors:
                    cat.enrichment_status = "STALE" if had_verified_cvss else ("PARTIAL" if (kev or epss) else "ERROR")
                    if had_verified_cvss:
                        # Keep last known official CVSS untouched; mark explicitly stale
                        cat.cvss_status = "STALE"
                        if isinstance(prov.get("cvss"), dict):
                            prov["cvss"] = {**prov["cvss"], "verification_status": "STALE"}
                    cat.enrichment_error = "; ".join(fetch_errors)[:1000]
                else:
                    # Confirmed 404 from both NVD and MITRE CVE
                    cat.enrichment_status = "UNAVAILABLE"
                    if not had_verified_cvss:
                        cat.cvss_status = "UNAVAILABLE"
                        cat.cwe_status = "UNAVAILABLE"
                    cat.enrichment_error = "CVE record not found in NIST NVD or MITRE CVE Program"
                cat.risk_priority = None
                cat.source_provenance = prov
                cat.last_enriched_at = now_utc
                if fetch_errors and had_verified_cvss:
                    _recalibrate_linked_findings(db, cat, affected_scan_ids)
                failed_count += 1
                details[cve_id] = cat.enrichment_status
                db.commit()
                continue

            if nvd_data and nvd_data.get("provenance"):
                prov["nist_nvd"] = nvd_data["provenance"]
            if mitre_data and mitre_data.get("provenance"):
                prov["mitre_cve"] = mitre_data["provenance"]

            primary = nvd_data or mitre_data
            secondary = mitre_data if nvd_data is not None else None

            # Handle Official REJECTED CVE (clears withdrawn reference scores accurately)
            is_rejected = bool(primary.get("is_rejected") or (secondary and secondary.get("is_rejected")))
            if is_rejected:
                cat.vuln_status = "Rejected"
                cat.is_disputed = False
                cat.enrichment_status = "REJECTED"
                cat.enrichment_source = primary.get("source")
                cat.enrichment_error = None
                cat.cvss_score = None
                cat.cvss_vector = None
                cat.cvss_version = None
                cat.cvss_severity = None
                cat.cvss_source = None
                cat.cvss_source_type = None
                cat.cvss_status = "NOT_APPLICABLE"
                cat.cvss_assessments = []
                cat.cwe_id = None
                cat.cwe_ids = []
                cat.cwe_status = "NOT_APPLICABLE"
                cat.owasp_category = None
                cat.owasp_api_category = None
                cat.owasp_2025_categories = []
                cat.owasp_2021_categories = []
                cat.owasp_api_2023_categories = []
                cat.owasp_status = "NOT_APPLICABLE"
                cat.risk_priority = None
                cat.source_provenance = prov
                cat.last_enriched_at = now_utc
                _recalibrate_linked_findings(db, cat, affected_scan_ids)
                rejected_count += 1
                details[cve_id] = "REJECTED"
                db.commit()
                continue

            cat.is_disputed = bool(
                primary.get("is_disputed") or (secondary and secondary.get("is_disputed"))
            )
            cat.vuln_status = primary.get("vuln_status") or (secondary.get("vuln_status") if secondary else None) or cat.vuln_status

            # Combine ALL published official CVSS assessments from NVD + MITRE CVE (CNA/ADP)
            combined_assessments: List[Dict[str, Any]] = []
            if nvd_data:
                combined_assessments.extend(nvd_data.get("cvss_assessments") or [])
            if mitre_data:
                combined_assessments.extend(mitre_data.get("cvss_assessments") or [])

            selection = select_preferred_cvss_assessment(combined_assessments)
            selected = selection.get("selected")

            if selected is not None:
                cat.cvss_score = selected["cvss_score"]
                cat.cvss_vector = str(selected["cvss_vector"])[:255] if selected.get("cvss_vector") else None
                cat.cvss_version = selected.get("cvss_version")
                cat.cvss_severity = selected.get("cvss_severity")
                cat.cvss_source = str(selected.get("cvss_source") or "")[:120] or None
                cat.cvss_source_type = selected.get("cvss_source_type")
                cat.cvss_reference_url = selected.get("cvss_reference_url")
                cat.cvss_last_modified = selected.get("cvss_last_modified")
                cat.cvss_fetched_at = now_utc
                cat.cvss_status = selection["cvss_status"]
                cat.cvss_assessments = selection["assessments"]
                cat.severity = cat.cvss_severity.lower() if cat.cvss_severity else cat.severity
                prov["cvss"] = {
                    "source_name": cat.cvss_source,
                    "source_type": cat.cvss_source_type,
                    "source_url": cat.cvss_reference_url,
                    "source_version": f"CVSS v{cat.cvss_version}" if cat.cvss_version else None,
                    "source_record_id": cve_id,
                    "source_last_modified": cat.cvss_last_modified,
                    "fetched_at": now_iso,
                    "last_successful_sync": now_iso,
                    "verification_status": cat.cvss_status,
                    "selection_policy": CVSS_SELECTION_POLICY,
                    "assessment_count": len(selection["assessments"]),
                    "score_metric_type": selected.get("score_metric_type") or "base",
                    "has_conflict": selection["has_conflict"],
                    "has_internal_conflict": selection["has_internal_conflict"],
                    "conflict_details": selection["conflict_details"],
                    "internal_conflict_details": selection["internal_conflict_details"],
                    "has_source_divergence": selection["has_source_divergence"],
                    "source_divergence_details": selection["source_divergence_details"],
                }
            else:
                # Official retraction or not yet scored by NVD/CNA/ADP
                cat.cvss_score = None
                cat.cvss_vector = None
                cat.cvss_version = None
                cat.cvss_severity = None
                cat.cvss_source = None
                cat.cvss_source_type = None
                cat.cvss_assessments = selection["assessments"]
                cat.cvss_status = (
                    "CONFLICT"
                    if selection["cvss_status"] == "CONFLICT"
                    else ("PENDING" if (cat.vuln_status or "").lower() in _INCOMPLETE_NVD_STATUSES else "UNAVAILABLE")
                )
                cat.cvss_fetched_at = now_utc

            # Official CWEs: NVD > MITRE CVE > CISA KEV (strictly excluding NVD-CWE-noinfo / Other)
            raw_official_cwes: List[str] = list((nvd_data or {}).get("cwe_ids") or [])
            cwe_origin_sources: List[str] = ["nist_nvd_v2"] if raw_official_cwes else []
            for c in ((mitre_data or {}).get("cwe_ids") or []):
                if c not in raw_official_cwes:
                    raw_official_cwes.append(c)
                    if "mitre_cve_v5" not in cwe_origin_sources:
                        cwe_origin_sources.append("mitre_cve_v5")
            if not raw_official_cwes and kev and kev.cwe_ids:
                for c in kev.cwe_ids:
                    norm = normalize_cwe_id(c)
                    if norm and norm not in raw_official_cwes:
                        raw_official_cwes.append(norm)
                if raw_official_cwes:
                    cwe_origin_sources.append("cisa_kev")

            placeholders: List[str] = list((nvd_data or {}).get("nvd_cwe_placeholders") or [])
            for ph in ((mitre_data or {}).get("nvd_cwe_placeholders") or []):
                if ph not in placeholders:
                    placeholders.append(ph)

            cat.nvd_cwe_placeholders = placeholders

            # Resolve MITRE CWE definitions BEFORE evaluating MappingNotes.Usage so valid
            # MITRE CWEs outside the local bundle are fetched/cached instead of left unverified.
            for raw_cid in raw_official_cwes:
                norm_cid = normalize_cwe_id(raw_cid)
                if norm_cid and norm_cid not in CWE_CATALOG:
                    try:
                        ensure_cwe_definition(db, norm_cid, fetch_remote=True)
                    except Exception:
                        pass

            # Evaluate MITRE MappingNotes.Usage policy across ALL official candidate CWEs
            # (Allowed & context-corroborated Allowed-with-Review approved; Discouraged/Prohibited
            # retained in provenance but NOT auto-approved as final VERIFIED OWASP drivers)
            cwe_origin_label = "+".join(cwe_origin_sources) if cwe_origin_sources else None
            cve_context_text = " ".join(
                str(part).strip()
                for part in (
                    (nvd_data or {}).get("description"),
                    (mitre_data or {}).get("description"),
                    cat.title,
                    kev.vulnerability_name if kev else None,
                )
                if part and str(part).strip()
            )
            cwe_policy = evaluate_cwe_mapping_policy(
                raw_official_cwes,
                mapping_source=cwe_origin_label,
                trust_allowed_with_review=True,
                context_text=cve_context_text,
                mapping_method="official_cve_catalog",
            )
            cwe_ids = list(cwe_policy["approved_cwe_ids"])
            primary_cwe = cwe_policy["cwe_id"]
            cwe_meta = ensure_cwe_definition(db, primary_cwe, fetch_remote=True) if primary_cwe else None
            # Also ensure definitions for any additional approved CWEs
            for extra_cwe in cwe_ids[1:]:
                ensure_cwe_definition(db, extra_cwe, fetch_remote=False)

            if primary_cwe:
                cat.cwe_id = primary_cwe[:50]
                cat.cwe_ids = cwe_ids
                cat.cwe_status = "VERIFIED" if cwe_meta else cwe_policy["cwe_status"]
                prov["mitre_cwe"] = {
                    "source_name": "MITRE CWE",
                    "source_url": (cwe_meta or {}).get("source_url") or f"https://cwe.mitre.org/data/definitions/{primary_cwe.split('-')[1]}.html",
                    "source_version": cwe_kb.CWE_CONTENT_VERSION,
                    "source_record_id": primary_cwe,
                    "source_last_modified": cwe_kb.CWE_CONTENT_DATE,
                    "fetched_at": now_iso,
                    "last_successful_sync": now_iso,
                    "verification_status": cat.cwe_status,
                    "cwe_status_mitre": (cwe_meta or {}).get("status"),
                    "cwe_mapping_usage": cwe_policy["cwe_mapping_usage"],
                    "mapping_usage": (cwe_meta or {}).get("mapping_usage"),
                    "cwe_mapping_source": cwe_origin_label,
                    "cwe_mapping_method": "official_cve_catalog",
                    "scanner_cwe_ids": raw_official_cwes,
                    "cwe_review_notes": cwe_policy["cwe_review_notes"],
                    "cwe_assessments": cwe_policy["cwe_assessments"],
                }
            else:
                cat.cwe_id = None
                cat.cwe_ids = []
                if cwe_policy["cwe_status"] in ("DISCOURAGED", "PROHIBITED", "NEEDS_REVIEW"):
                    cat.cwe_status = cwe_policy["cwe_status"]
                    prov["mitre_cwe"] = {
                        "source_name": "MITRE CWE",
                        "source_version": cwe_kb.CWE_CONTENT_VERSION,
                        "source_last_modified": cwe_kb.CWE_CONTENT_DATE,
                        "fetched_at": now_iso,
                        "verification_status": cat.cwe_status,
                        "cwe_mapping_usage": cwe_policy["cwe_mapping_usage"],
                        "cwe_mapping_source": cwe_origin_label,
                        "cwe_mapping_method": "official_cve_catalog",
                        "scanner_cwe_ids": raw_official_cwes,
                        "cwe_review_notes": cwe_policy["cwe_review_notes"],
                        "cwe_assessments": cwe_policy["cwe_assessments"],
                    }
                else:
                    cat.cwe_status = "PENDING" if (cat.vuln_status or "").lower() in _INCOMPLETE_NVD_STATUSES else "UNAVAILABLE"

            # Direct Official OWASP Mapping (Web 2025 + Web 2021; API 2023 stored separately for API-context rendering)
            ow_web = resolve_owasp_for_cwes(cwe_ids, is_api_context=False)
            ow_api = resolve_owasp_for_cwes(cwe_ids, is_api_context=True)
            cat.owasp_2025_categories = ow_web["owasp_2025_categories"]
            cat.owasp_2021_categories = ow_web["owasp_2021_categories"]
            cat.owasp_api_2023_categories = ow_api["owasp_api_2023_categories"]
            cat.owasp_category = ow_web["owasp_primary"][:255] if ow_web["owasp_primary"] else None
            # Note: Do NOT blindly set owasp_api_category globally on catalog; findings serialize it ONLY when is_api_context=True
            cat.owasp_api_category = ow_api["owasp_api_2023"][:255] if ow_api["owasp_api_2023"] else None
            cat.owasp_mapping_version = ow_web["owasp_mapping_version"]
            cat.owasp_mapping_source = ow_web["owasp_mapping_source"]
            if ow_web["owasp_2025_categories"] or ow_web["owasp_2021_categories"]:
                cat.owasp_status = "VERIFIED"
            elif (cat.vuln_status or "").lower() in _INCOMPLETE_NVD_STATUSES:
                cat.owasp_status = "PENDING"
            else:
                cat.owasp_status = "UNMAPPED"

            # Description, Remediation & Official References
            desc = (nvd_data or {}).get("description") or (mitre_data or {}).get("description")
            if desc:
                cat.description = desc

            refs: List[str] = []
            for r in (
                ((nvd_data or {}).get("reference_links") or [])
                + ((mitre_data or {}).get("reference_links") or [])
                + list(cat.reference_links or [])
            ):
                if r and r not in refs:
                    refs.append(r)
                    if len(refs) >= 30:
                        break
            if refs:
                cat.reference_links = refs

            if kev and kev.required_action:
                cat.standard_remediation = kev.required_action
            elif not cat.standard_remediation and cwe_meta and cwe_meta.get("remediation"):
                cat.standard_remediation = cwe_meta["remediation"]

            sources_used: List[str] = []
            if nvd_data:
                sources_used.append("nist_nvd_v2")
            if mitre_data:
                sources_used.append("mitre_cve_v5")
            if kev:
                sources_used.append("cisa_kev")
            if epss:
                sources_used.append("first_epss")

            # Compute overall catalog verification status transparently
            if cat.cvss_status == "CONFLICT":
                cat.enrichment_status = "CONFLICT"
            elif cat.cvss_status == "VERIFIED" and (not fetch_errors):
                cat.enrichment_status = "VERIFIED"
            elif cat.cvss_status == "VERIFIED" or cat.cwe_status == "VERIFIED" or kev or epss:
                cat.enrichment_status = "PARTIAL"
            else:
                cat.enrichment_status = "PENDING" if (cat.vuln_status or "").lower() in _INCOMPLETE_NVD_STATUSES else "UNAVAILABLE"

            cat.risk_priority = None
            cat.enrichment_source = "+".join(sources_used) if sources_used else None
            cat.enrichment_error = "; ".join(fetch_errors)[:1000] if fetch_errors else None
            cat.source_provenance = prov
            cat.last_enriched_at = now_utc

            _recalibrate_linked_findings(db, cat, affected_scan_ids)
            enriched_count += 1
            details[cve_id] = cat.enrichment_status
            db.commit()

        except Exception as exc:
            db.rollback()
            failed_count += 1
            details[cve_id] = f"ERROR:{exc}"
            logger.error("Error enriching CVE %s: %s", cve_id, exc)
        finally:
            _release_cve_lock(lock)

    if nvd_records_ok := sum(1 for v in details.values() if v in ("VERIFIED", "PARTIAL", "REJECTED")):
        try:
            _record_sync_metadata(
                db=db,
                source_name="nist_nvd",
                source_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
                source_version="NVD API v2.0",
                record_count=nvd_records_ok,
                status="VERIFIED",
                succeeded=True,
            )
            db.commit()
        except Exception:
            db.rollback()

    if epss_map and not epss_api_failed:
        try:
            latest_epss_date: Optional[str] = None
            epss_ver: Optional[str] = None
            for ev in epss_map.values():
                if not isinstance(ev, dict):
                    continue
                d_val = ev.get("epss_date")
                if d_val and (latest_epss_date is None or str(d_val)[:10] > latest_epss_date):
                    latest_epss_date = str(d_val)[:10]
                if not epss_ver and ev.get("source_version"):
                    epss_ver = str(ev["source_version"])
            _record_sync_metadata(
                db=db,
                source_name="first_epss",
                source_url=FIRST_EPSS_API_URL,
                source_version=epss_ver or "1.0",
                source_published_at=latest_epss_date,
                record_count=len(epss_map),
                status="VERIFIED",
                succeeded=True,
                details={
                    "source_trigger": "enrich_cve_batch",
                    "requested": len(to_process),
                    "updated": len(epss_map),
                },
            )
            db.commit()
        except Exception:
            db.rollback()

    if affected_scan_ids:
        try:
            _refresh_scan_stats_summary(db, affected_scan_ids)
            db.commit()
        except Exception as stats_err:
            db.rollback()
            logger.warning("Failed to refresh scan_sessions stats_summary: %s", stats_err)

    return {
        "requested": len(candidates),
        "enriched": enriched_count,
        "skipped": skipped,
        "rejected": rejected_count,
        "failed": failed_count,
        "details": details,
    }
