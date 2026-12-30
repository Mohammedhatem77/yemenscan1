"""
Data Ingestion Service for YemenScan.

Provides functions to parse, correlate, and persist scan results into
the normalized relational database schema (PostgreSQL).
"""

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

# Ensure root directory is in sys.path when executed directly or imported
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from sqlalchemy.orm import Session
from models import (
    User,
    Targets,
    ScanSessions,
    Assets,
    VulnerabilityCatalog,
    FindingCVELink,
    VulnerabilityFindings,
    SystemSettings,
)
from core.vuln_normalizer import normalize_vulnerability
from core.log_sanitizer import install_operational_log_sanitizer, redact_target_ref

logger = logging.getLogger("yemenscan.db_service")
install_operational_log_sanitizer(logger)
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _sanitize_pg_text(value: Optional[str]) -> Optional[str]:
    """Strips PostgreSQL-illegal NUL bytes (\\x00) and lone UTF-16 surrogates from text."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    if "\x00" in text:
        text = text.replace("\x00", "")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = text.encode("utf-8", errors="replace").decode("utf-8")
    return text


def _sanitize_pg_json(value: Any) -> Any:
    """Recursively strips PostgreSQL-illegal NUL bytes and surrogates from JSON/JSONB structures."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _sanitize_pg_text(value)
    if isinstance(value, bytes):
        return _sanitize_pg_text(value.decode("utf-8", errors="replace"))
    if isinstance(value, dict):
        return {
            (_sanitize_pg_text(k) if isinstance(k, str) else k): _sanitize_pg_json(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_pg_json(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return [_sanitize_pg_json(v) for v in sorted(value, key=lambda x: str(x))]
    return _sanitize_pg_text(str(value))


def create_target_and_session(
    db: Session,
    domain: str,
    scan_id: str,
    owner_id: Optional[int] = None,
    preserve_status_if_exists: bool = False,
    commit: bool = True,
    *,
    initial_status: str = "running",
    current_stage: str = "running",
    stats_summary: Optional[Dict[str, Any]] = None,
) -> Tuple[Targets, ScanSessions]:
    """
    Creates or retrieves the owner-scoped Target `(owner_id, domain_name)` and
    registers a ScanSessions record bound strictly to `owner_id`.
    When `preserve_status_if_exists=True`, preserves existing `started_at` and terminal status.

    IAM.2.2 & IAM.2.3 Guarantees:
    - Requires a valid positive `owner_id`; unowned scans/targets are rejected.
    - Never shares or links a Target row owned by a different user.
    - Rejects attempts to overwrite an existing ScanSession belonging to another owner.
    """
    if owner_id is None:
        raise ValueError("Valid owner_id is required to register a target and scan session.")
    try:
        owner_id_int = int(owner_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("owner_id must be a positive integer.") from exc
    if owner_id_int <= 0:
        raise ValueError("owner_id must be a positive integer.")

    try:
        clean_domain = (domain or "").strip().lower()
        if "://" in clean_domain:
            clean_domain = urlparse(clean_domain).netloc or clean_domain
        clean_domain = clean_domain.split("/")[0].split(":")[0].rstrip(".") or "standalone-target"

        now_utc = datetime.now(timezone.utc)

        # 1. Strictly owner-scoped Target lookup/create (prevents cross-user domain collision)
        target = (
            db.query(Targets)
            .filter(Targets.owner_id == owner_id_int, Targets.domain_name == clean_domain)
            .first()
        )
        if not target:
            logger.info("Creating new owner-scoped Target record (%s, owner_id=%s)", redact_target_ref(clean_domain), owner_id_int)
            target = Targets(
                domain_name=clean_domain,
                last_scanned_at=now_utc,
                created_at=now_utc,
                owner_id=owner_id_int,
            )
            db.add(target)
            db.flush()
        else:
            logger.info("Found existing owner-scoped Target id=%d (%s, owner_id=%s)", target.id, redact_target_ref(clean_domain), owner_id_int)
            target.last_scanned_at = now_utc

        # 2. Check or create ScanSession with strict cross-owner collision guard
        scan_session = (
            db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        )
        if not scan_session:
            logger.info("Creating new ScanSession record: %s (Target ID: %d, owner_id=%s)", scan_id, target.id, owner_id_int)
            scan_session = ScanSessions(
                scan_id=scan_id,
                target_id=target.id,
                owner_id=owner_id_int,
                status=initial_status,
                current_stage=current_stage,
                progress=0,
                stats_summary=stats_summary,
                started_at=now_utc,
                completed_at=None,
            )
            db.add(scan_session)
        else:
            if scan_session.owner_id is not None and int(scan_session.owner_id) != owner_id_int:
                raise PermissionError(
                    f"Cross-owner scan_id collision rejected for scan_id={scan_id!r}."
                )
            logger.info("Updating existing ScanSession record: %s", scan_id)
            scan_session.owner_id = owner_id_int
            scan_session.target_id = target.id
            if scan_session.started_at is None:
                scan_session.started_at = now_utc
            if stats_summary is not None:
                merged_summary = dict(scan_session.stats_summary) if isinstance(scan_session.stats_summary, dict) else {}
                merged_summary.update(stats_summary)
                scan_session.stats_summary = merged_summary
            if not preserve_status_if_exists:
                scan_session.status = initial_status
                scan_session.current_stage = current_stage
                scan_session.started_at = now_utc
                scan_session.completed_at = None

        if commit:
            db.commit()
            db.refresh(target)
            db.refresh(scan_session)
        else:
            db.flush()
        return target, scan_session

    except Exception as exc:
        if commit:
            db.rollback()
        logger.error("Failed in create_target_and_session for %s / %s: %s", redact_target_ref(domain), scan_id, exc)
        raise exc


def resolve_execution_owner_id(
    db: Session,
    scan_id: Optional[str] = None,
    authorization_mode: Optional[str] = None,
    bind_session_if_unset: bool = False,
) -> Optional[int]:
    """
    Resolves a trusted server-side `owner_id` for sequential Nuclei execution:
      1. If `scan_id` exists in `ScanSessions` with a non-null `owner_id`, ALWAYS verifies
         and returns that bound active user's ID (never overrides real ownership).
      2. Strictly in `development` mode with local lab enabled (`YEMENSCAN_ALLOW_LOCAL_LAB=true`)
         for a `local_lab` scan ONLY, resolves the explicitly configured server-side
         `YEMENSCAN_DEV_EXECUTION_OWNER_ID` against an active row in `users` (and optionally
         binds an unowned dev `ScanSessions` row).
      3. Returns `None` (Fail-Closed) in production or when any check fails.
    """
    scan_session = None
    if scan_id:
        scan_session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if scan_session is not None and scan_session.owner_id is not None:
            owner_row = (
                db.query(User)
                .filter(User.id == scan_session.owner_id, User.is_active.is_(True))
                .first()
            )
            return int(owner_row.id) if owner_row is not None else None

    env_mode = os.getenv("YEMENSCAN_ENV", "production").strip().lower()
    allow_lab = os.getenv("YEMENSCAN_ALLOW_LOCAL_LAB", "false").strip().lower() in ("true", "1", "yes")
    auth_mode_clean = str(authorization_mode or "").strip().lower()
    if env_mode != "development" or not allow_lab or auth_mode_clean != "local_lab":
        return None

    raw_dev_owner = os.getenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "").strip()
    if not raw_dev_owner:
        return None
    try:
        dev_uid = int(raw_dev_owner)
    except ValueError:
        return None
    if dev_uid <= 0:
        return None

    dev_user = db.query(User).filter(User.id == dev_uid, User.is_active.is_(True)).first()
    if dev_user is None:
        return None

    if bind_session_if_unset and scan_session is not None and scan_session.owner_id is None:
        scan_session.owner_id = int(dev_user.id)
        db.commit()

    return int(dev_user.id)


def _extract_port(url_str: str, default_port: Optional[str] = None) -> Optional[str]:
    """Helper to extract port from URL or fallback."""
    if default_port and str(default_port).strip():
        return str(default_port).strip()
    try:
        parsed = urlparse(url_str)
        if parsed.port:
            return str(parsed.port)
        if parsed.scheme == "https":
            return "443"
        if parsed.scheme == "http":
            return "80"
    except Exception:
        pass
    return None


def save_discovered_assets(
    db: Session,
    scan_id: str,
    active_urls_data: List[Union[Dict[str, Any], str]],
    api_endpoints_data: List[Union[Dict[str, Any], str]],
    commit: bool = True,
) -> List[Assets]:
    """
    Process HTTPX (web alive) and Kiterunner (API endpoints) outputs and save them to the Assets table.
    Eliminates duplicates per scan_id and handles tech_stack metadata as JSONB.

    :param db: Active SQLAlchemy Session
    :param scan_id: Unique scan identifier
    :param active_urls_data: List of HTTPX result dicts or URL strings
    :param api_endpoints_data: List of Kiterunner result dicts or URL strings
    :return: List of Assets saved or updated
    """
    try:
        active_urls_data = active_urls_data or []
        api_endpoints_data = api_endpoints_data or []

        # Load existing assets for this scan_id to allow safe deduplication/updates
        existing_assets = {
            asset.url: asset
            for asset in db.query(Assets).filter(Assets.scan_id == scan_id).all()
        }

        saved_assets: List[Assets] = []

        # 1. Process active_urls_data (general web assets)
        for item in active_urls_data:
            status_code = None
            if isinstance(item, str):
                url = item.strip()
                if not url:
                    continue
                port = _extract_port(url)
                tech_stack = {}
            elif isinstance(item, dict):
                url = item.get("url") or item.get("input", "")
                url = url.strip()
                if not url:
                    continue
                port = _extract_port(url, str(item.get("port", "")))
                raw_sc = item.get("status_code")
                if raw_sc is not None:
                    try:
                        status_code = int(raw_sc)
                    except (ValueError, TypeError):
                        status_code = None
                tech_stack = {
                    "title": item.get("title"),
                    "webserver": item.get("webserver"),
                    "tech": item.get("tech", []),
                    "status_code": status_code,
                    "content_length": item.get("content_length"),
                    "cpe": item.get("cpe", []),
                    # Scope & Third-Party Guard fields
                    "scope_tag": item.get("scope_tag", "in_scope_full"),
                    "is_third_party": bool(item.get("is_third_party", False)),
                    "provider": item.get("provider", "Self-Hosted (Local / On-Premise)"),
                    "hosting_type": item.get("hosting_type", "self_hosted"),
                    "cname": item.get("cname", []),
                    "asn": item.get("asn", {}),
                    "cdn": bool(item.get("cdn", False)),
                    "cdn_name": item.get("cdn_name"),
                    "has_redirect": bool(item.get("has_redirect", False)),
                    "redirect_type": item.get("redirect_type"),
                    "redirect_url": item.get("redirect_url"),
                    "location": item.get("location"),
                    "final_url": item.get("final_url"),
                    "scope_badge": item.get("scope_badge"),
                }
                # Filter out None values
                tech_stack = {k: v for k, v in tech_stack.items() if v is not None}
            else:
                continue

            # Clamp URL to max 2048 chars and strip PostgreSQL-illegal NUL bytes
            url = (_sanitize_pg_text(url) or "")[:2048]
            tech_stack = _sanitize_pg_json(tech_stack)

            if url in existing_assets:
                asset = existing_assets[url]
                if port and not asset.open_ports:
                    asset.open_ports = port
                if status_code is not None and not asset.status_code:
                    asset.status_code = status_code
                if not asset.asset_type:
                    asset.asset_type = "web_service"
                if tech_stack:
                    current_stack = asset.tech_stack or {}
                    current_stack.update(tech_stack)
                    asset.tech_stack = _sanitize_pg_json(current_stack)
            else:
                asset = Assets(
                    scan_id=scan_id,
                    url=url,
                    open_ports=port,
                    tech_stack=tech_stack,
                    is_api=False,
                    asset_type="web_service",
                    status_code=status_code,
                )
                db.add(asset)
                existing_assets[url] = asset
            saved_assets.append(asset)

        # 2. Process api_endpoints_data (API endpoints)
        for item in api_endpoints_data:
            status_code = None
            classification = None
            if isinstance(item, str):
                url = item.strip()
                if not url:
                    continue
                port = _extract_port(url)
                tech_stack = {"type": "api_endpoint"}
            elif isinstance(item, dict):
                url = item.get("url") or ""
                url = url.strip()
                if not url:
                    continue
                raw_cls = item.get("classification")
                classification = str(raw_cls).strip() if raw_cls is not None else None
                if classification == "Rejected":
                    continue
                port = _extract_port(url, str(item.get("port", "")))
                raw_sc = item.get("status_code")
                if raw_sc is not None:
                    try:
                        status_code = int(raw_sc)
                    except (ValueError, TypeError):
                        status_code = None
                is_uncertain_api = classification == "Uncertain"
                tech_stack = {
                    "origin": item.get("origin"),
                    "method": item.get("method"),
                    "path": item.get("path"),
                    "method": item.get("method"),
                    "status_code": status_code,
                    "content_type": item.get("content_type"),
                    "content_length": item.get("content_length", 0),
                    "discovery_source": item.get("discovery_source") or item.get("source"),
                    "classification": classification,
                    "confirmed_api": False if is_uncertain_api else True,
                    "confidence": item.get("confidence"),
                    "classification_reason": item.get("classification_reason"),
                    "is_swagger_or_doc": item.get("is_swagger_or_doc", False),
                    "is_auth_endpoint": item.get("is_auth_endpoint", False),
                    "is_actuator": item.get("is_actuator", False),
                }
                tech_stack = {k: v for k, v in tech_stack.items() if v is not None}
            else:
                continue

            # Clamp URL to max 2048 chars and strip PostgreSQL-illegal NUL bytes
            url = (_sanitize_pg_text(url) or "")[:2048]
            tech_stack = _sanitize_pg_json(tech_stack)
            is_confirmed_api = classification != "Uncertain"
            target_asset_type = "api_endpoint" if is_confirmed_api else "api_candidate_uncertain"

            if url in existing_assets:
                asset = existing_assets[url]
                if is_confirmed_api:
                    asset.is_api = True
                    asset.asset_type = "api_endpoint"
                elif not asset.is_api:
                    asset.asset_type = target_asset_type
                if status_code is not None:
                    asset.status_code = status_code
                if tech_stack:
                    current_stack = asset.tech_stack or {}
                    current_stack.update(tech_stack)
                    asset.tech_stack = _sanitize_pg_json(current_stack)
            else:
                asset = Assets(
                    scan_id=scan_id,
                    url=url,
                    open_ports=port,
                    tech_stack=tech_stack,
                    is_api=is_confirmed_api,
                    asset_type=target_asset_type,
                    status_code=status_code,
                )
                db.add(asset)
                existing_assets[url] = asset
            saved_assets.append(asset)

        if commit:
            db.commit()
        else:
            db.flush()
        logger.info("Successfully persisted %d assets for scan_id: %s", len(saved_assets), scan_id)
        return saved_assets

    except Exception as exc:
        if commit:
            db.rollback()
        logger.error("Failed to save assets for scan_id %s: %s", scan_id, exc)
        raise exc


def _get_classification(data: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to extract classification dict whether at root level or nested inside info."""
    classif = data.get("classification")
    if isinstance(classif, dict):
        return classif
    info = data.get("info")
    if isinstance(info, dict):
        classif = info.get("classification")
        if isinstance(classif, dict):
            return classif
    return {}


def _parse_cve(data: Dict[str, Any]) -> Optional[str]:
    """Helper to extract CVE ID from varied vulnerability dictionary formats."""
    # Check direct keys
    for key in ("cve_id", "cve", "cve-id"):
        val = data.get(key)
        if isinstance(val, list) and val:
            return str(val[0]).strip().upper()
        if isinstance(val, str) and val.strip():
            return val.strip().upper()

    # Check classification (root or nested)
    classif = _get_classification(data)
    if classif:
        val = classif.get("cve-id") or classif.get("cve_id")
        if isinstance(val, list) and val:
            return str(val[0]).strip().upper()
        if isinstance(val, str) and val.strip():
            return val.strip().upper()

    # Try regex on id, title, or description
    search_space = f"{data.get('id', '')} {data.get('title', '')} {data.get('description', '')}"
    match = re.search(r"\b(CVE-\d{4}-\d{4,7})\b", search_space, re.IGNORECASE)
    if match:
        return match.group(1).upper()

    return None


def _parse_cwe(data: Dict[str, Any]) -> Optional[str]:
    """Helper to extract CWE ID from vulnerability dictionary."""
    for key in ("cwe_id", "cwe", "cwe-id"):
        val = data.get(key)
        if isinstance(val, list) and val:
            return str(val[0]).strip().upper()
        if isinstance(val, str) and val.strip():
            return val.strip().upper()

    classif = _get_classification(data)
    if classif:
        val = classif.get("cwe-id") or classif.get("cwe_id")
        if isinstance(val, list) and val:
            return str(val[0]).strip().upper()
        if isinstance(val, str) and val.strip():
            return val.strip().upper()

    search_space = f"{data.get('id', '')} {data.get('title', '')} {data.get('category', '')}"
    match = re.search(r"\b(CWE-\d+)\b", search_space, re.IGNORECASE)
    if match:
        return match.group(1).upper()

    return None


def _parse_cvss(data: Dict[str, Any]) -> Tuple[Optional[float], Optional[str]]:
    """Helper to extract CVSS score and vector."""
    score = None
    vector = None

    # Score (explicit None check so CVSS 0.0 is never dropped)
    raw_score = data.get("cvss_score") if data.get("cvss_score") is not None else data.get("cvss-score")
    classif = _get_classification(data)
    if raw_score is None and classif:
        raw_score = classif.get("cvss-score") if classif.get("cvss-score") is not None else classif.get("cvss_score")
        vector = classif.get("cvss-metrics") or classif.get("cvss_vector")

    if raw_score is not None:
        try:
            score = float(raw_score)
        except (ValueError, TypeError):
            score = None

    if not vector:
        vector = data.get("cvss_vector") or data.get("cvss-metrics")
        if not vector and classif:
            vector = classif.get("cvss-metrics") or classif.get("cvss_vector")

    return score, str(vector) if vector else None


def _parse_owasp(data: Dict[str, Any]) -> Optional[str]:
    """Helper to extract OWASP category."""
    if data.get("owasp_category"):
        return str(data["owasp_category"])

    category = data.get("category")
    if category and "OWASP" in str(category):
        return str(category)

    classif = _get_classification(data)
    if classif:
        owasp = classif.get("owasp-top10") or classif.get("owasp") or classif.get("owasp_category")
        if isinstance(owasp, list) and owasp:
            return str(owasp[0]).strip()
        if isinstance(owasp, str) and owasp.strip():
            return owasp.strip()

    return str(category) if category else None


def _build_non_cve_catalog_identity_key(
    vuln_data: Dict[str, Any],
    norm: Dict[str, Any],
) -> str:
    """
    Constructs a deterministic, tool-aware catalog identity key for non-CVE findings
    based strictly on structured scanner identity (template ID / rule / Wapiti module
    + category) — NEVER on title alone and NEVER on CWE similarity.
    Prevents unrelated rules sharing a generic title from contaminating each other's
    CWE or OWASP records in `vulnerability_catalog`.
    """
    source_raw = str(vuln_data.get("source") or vuln_data.get("tool") or "").strip().lower()
    sources_list = [str(s).strip().lower() for s in (vuln_data.get("sources") or [])]
    src_ev = vuln_data.get("source_evidence") if isinstance(vuln_data.get("source_evidence"), dict) else {}

    is_nuclei = "nuclei" in source_raw or "nuclei" in sources_list or bool(vuln_data.get("template_id") or vuln_data.get("template-id"))
    is_wapiti = "wapiti" in source_raw or "wapiti" in sources_list or str(vuln_data.get("id") or "").startswith("WAP-")

    base_key: Optional[str] = None
    if is_nuclei:
        tid = str(
            vuln_data.get("template_id")
            or vuln_data.get("template-id")
            or vuln_data.get("source_rule")
            or vuln_data.get("id")
            or ""
        ).strip().lower()
        if tid:
            base_key = f"nuclei:{tid}"

    if not base_key and is_wapiti:
        w_mod = str(vuln_data.get("wapiti_module") or src_ev.get("module") or "").strip().lower()
        w_cat = str(vuln_data.get("wapiti_category") or vuln_data.get("source_rule") or "").strip().lower()
        if w_cat:
            base_key = f"wapiti:{w_mod}:{w_cat}"

    if not base_key:
        rule = str(
            vuln_data.get("source_rule")
            or vuln_data.get("template_id")
            or vuln_data.get("template-id")
            or vuln_data.get("wapiti_category")
            or ""
        ).strip().lower()
        tool_slug = re.sub(r"[^a-z0-9]+", "_", source_raw).strip("_") or "scanner"
        if rule:
            base_key = f"{tool_slug}:{rule}"
        else:
            title_fallback = str(norm.get("title") or vuln_data.get("title") or "unknown").strip().lower()
            base_key = f"{tool_slug}:title:{title_fallback}"

    # Evidence-dependent rules (CSP, cookie flags, git-config, EOL) vary in CWE/status
    # per concrete HTTP/cookie evidence; scope their catalog key by evidence outcome so
    # different targets/cookies never cross-contaminate one another.
    if any(tok in base_key for tok in ("git-config", "content security policy", ":csp:", "cookie", "-eol")):
        ev_bucket = (norm.get("cwe_id") or norm.get("cwe_status") or "unmapped").strip().lower()
        return f"{base_key}:ev:{ev_bucket}"

    return base_key


def get_or_create_catalog_entry(
    db: Session,
    vuln_data: Dict[str, Any],
    norm: Optional[Dict[str, Any]] = None,
    override_cve_id: Optional[str] = None,
) -> VulnerabilityCatalog:
    """
    Finds or creates a master record in `vulnerability_catalog`.
    POLICY:
      - For CVE records: uses atomic PostgreSQL `ON CONFLICT (cve_id) DO NOTHING`
        followed by `SELECT`, preventing race conditions across concurrent workers
        AND guaranteeing that scanner ingestion NEVER overwrites verified official
        NIST NVD / MITRE CVE / FIRST EPSS / CISA KEV fields!
      - Never writes fabricated CVSS scores, default vectors, or `risk_priority`.
      - Supports `override_cve_id` so multi-CVE findings create an independent
        catalog row for every CVE without merging or averaging scores.
    """
    if norm is None:
        norm = normalize_vulnerability(vuln_data, db=db)

    cve_id = str(override_cve_id).strip().upper() if override_cve_id else norm.get("cve_id")
    is_secondary_cve = bool(override_cve_id and override_cve_id != norm.get("cve_id"))
    cve_ids = [cve_id] if cve_id else []

    cwe_id = None if is_secondary_cve else norm.get("cwe_id")
    cwe_ids = [] if is_secondary_cve else (norm.get("cwe_ids") or ([cwe_id] if cwe_id else []))
    cwe_status = "PENDING" if is_secondary_cve else (norm.get("cwe_status") or "UNAVAILABLE")

    # Authoritative CVSS/EPSS/KEV fields only (scanner hints are NEVER promoted here)
    cvss_score = None if is_secondary_cve else norm.get("cvss_score")
    cvss_vector = None if is_secondary_cve else norm.get("cvss_vector")
    cvss_version = None if is_secondary_cve else norm.get("cvss_version")
    cvss_severity = None if is_secondary_cve else norm.get("cvss_severity")
    cvss_source = None if is_secondary_cve else norm.get("cvss_source")
    cvss_source_type = None if is_secondary_cve else norm.get("cvss_source_type")
    cvss_reference_url = None if is_secondary_cve else norm.get("cvss_reference_url")
    cvss_last_modified = None if is_secondary_cve else norm.get("cvss_last_modified")
    cvss_status = "PENDING" if is_secondary_cve else (norm.get("cvss_status") or ("PENDING" if cve_id else "UNAVAILABLE"))
    cvss_assessments = [] if is_secondary_cve else (norm.get("cvss_assessments") or [])

    owasp_category = None if is_secondary_cve else norm.get("owasp_category")
    owasp_api_category = None if is_secondary_cve else norm.get("owasp_api_category")
    owasp_2025_categories = [] if is_secondary_cve else (norm.get("owasp_2025_categories") or [])
    owasp_2021_categories = [] if is_secondary_cve else (norm.get("owasp_2021_categories") or [])
    owasp_api_2023_categories = [] if is_secondary_cve else (norm.get("owasp_api_2023_categories") or [])
    owasp_mapping_version = norm.get("owasp_mapping_version")
    owasp_mapping_source = None if is_secondary_cve else norm.get("owasp_mapping_source")
    owasp_status = "PENDING" if is_secondary_cve else (norm.get("owasp_status") or "UNAVAILABLE")

    catalog_severity = (
        cvss_severity.lower()
        if cvss_severity
        else (norm.get("effective_severity") or "unknown").lower()[:20]
    )
    title = (cve_id if is_secondary_cve else norm.get("title", "Unknown Vulnerability"))[:500]
    description = "" if is_secondary_cve else norm.get("description", "")
    remediation = "" if is_secondary_cve else norm.get("standard_remediation", "")

    # Tri-state KEV (True / False / None)
    is_cisa_kev = None if is_secondary_cve else norm.get("is_cisa_kev")
    kev_status = "PENDING" if is_secondary_cve else (norm.get("kev_status") or ("PENDING" if cve_id else "NOT_APPLICABLE"))
    cisa_kev_date_added = None if is_secondary_cve else norm.get("cisa_kev_date_added")
    cisa_kev_due_date = None if is_secondary_cve else norm.get("cisa_kev_due_date")
    cisa_ransomware_use = None if is_secondary_cve else norm.get("cisa_ransomware_use")

    epss_score = None if is_secondary_cve else norm.get("epss_score")
    epss_percentile = None if is_secondary_cve else norm.get("epss_percentile")
    epss_date = None if is_secondary_cve else norm.get("epss_date")
    epss_status = "PENDING" if is_secondary_cve else (norm.get("epss_status") or ("PENDING" if cve_id else "NOT_APPLICABLE"))

    enrichment_status = (
        "PENDING"
        if is_secondary_cve
        else (norm.get("enrichment_status") or ("PENDING" if cve_id else "NOT_APPLICABLE"))
    )
    enrichment_source = None if is_secondary_cve else norm.get("enrichment_source")

    if cve_id:
        cve_id = cve_id[:50]
    if cwe_id:
        cwe_id = cwe_id[:50]
    if cvss_vector:
        cvss_vector = str(cvss_vector)[:255]
    if owasp_category:
        owasp_category = str(owasp_category)[:255]
    if owasp_api_category:
        owasp_api_category = str(owasp_api_category)[:255]

    info = vuln_data.get("info", {}) if isinstance(vuln_data.get("info"), dict) else {}
    raw_refs = (
        vuln_data.get("reference")
        or vuln_data.get("references")
        or vuln_data.get("reference_links")
        or info.get("reference")
        or info.get("references")
    )
    reference_links = None
    if isinstance(raw_refs, list):
        reference_links = [str(r).strip() for r in raw_refs if r]
    elif isinstance(raw_refs, str) and raw_refs.strip():
        reference_links = [raw_refs.strip()]

    title = _sanitize_pg_text(title)
    description = _sanitize_pg_text(description)
    remediation = _sanitize_pg_text(remediation)
    reference_links = _sanitize_pg_json(reference_links)
    cvss_assessments = _sanitize_pg_json(cvss_assessments)

    dialect_name = ""
    try:
        bind = db.get_bind()
        dialect_name = bind.dialect.name if bind is not None else ""
    except Exception:
        dialect_name = ""

    # Atomic concurrency-safe insert for CVE entries on PostgreSQL:
    # ON CONFLICT DO NOTHING guarantees scanner ingestion NEVER clobbers
    # official verified NVD/CVE/EPSS/KEV records already stored in the catalog.
    if cve_id and dialect_name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        stmt = pg_insert(VulnerabilityCatalog).values(
            cve_id=cve_id,
            cve_ids=cve_ids or None,
            cwe_id=cwe_id,
            cwe_ids=cwe_ids or [],
            cwe_status=cwe_status,
            nvd_cwe_placeholders=norm.get("nvd_cwe_placeholders") or [],
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cvss_version=cvss_version,
            cvss_severity=cvss_severity,
            cvss_source=cvss_source,
            cvss_source_type=cvss_source_type,
            cvss_reference_url=cvss_reference_url,
            cvss_last_modified=cvss_last_modified,
            cvss_status=cvss_status,
            cvss_assessments=cvss_assessments,
            owasp_category=owasp_category,
            owasp_api_category=owasp_api_category,
            owasp_2025_categories=owasp_2025_categories,
            owasp_2021_categories=owasp_2021_categories,
            owasp_api_2023_categories=owasp_api_2023_categories,
            owasp_mapping_version=owasp_mapping_version,
            owasp_mapping_source=owasp_mapping_source,
            owasp_status=owasp_status,
            severity=catalog_severity,
            reference_links=reference_links,
            title=title,
            description=description,
            standard_remediation=remediation,
            is_cisa_kev=is_cisa_kev,
            kev_status=kev_status,
            cisa_kev_date_added=cisa_kev_date_added,
            cisa_kev_due_date=cisa_kev_due_date,
            cisa_ransomware_use=cisa_ransomware_use,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            epss_date=epss_date,
            epss_status=epss_status,
            risk_priority=None,
            enrichment_status=enrichment_status,
            enrichment_source=enrichment_source,
        ).on_conflict_do_nothing(index_elements=["cve_id"])
        db.execute(stmt)
        db.flush()
        return db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.cve_id == cve_id).one()

    catalog_entry: Optional[VulnerabilityCatalog] = None
    non_cve_identity_key: Optional[str] = None
    if cve_id:
        catalog_entry = (
            db.query(VulnerabilityCatalog)
            .filter(VulnerabilityCatalog.cve_id == cve_id)
            .first()
        )
    else:
        non_cve_identity_key = _build_non_cve_catalog_identity_key(vuln_data, norm)
        # Match ONLY an existing non-CVE row carrying the EXACT SAME structured rule identity key.
        # NEVER match by `title` alone and NEVER reuse an untagged legacy title-only row.
        if dialect_name == "postgresql":
            catalog_entry = (
                db.query(VulnerabilityCatalog)
                .filter(
                    VulnerabilityCatalog.cve_id.is_(None),
                    VulnerabilityCatalog.source_provenance.op("->>")("catalog_identity_key")
                    == non_cve_identity_key,
                )
                .first()
            )
        else:
            non_cve_candidates = (
                db.query(VulnerabilityCatalog)
                .filter(VulnerabilityCatalog.cve_id.is_(None))
                .all()
            )
            for cand in non_cve_candidates:
                prov = cand.source_provenance if isinstance(cand.source_provenance, dict) else {}
                if prov.get("catalog_identity_key") == non_cve_identity_key:
                    catalog_entry = cand
                    break

    cwe_prov_payload = {
        "cwe_mapping_source": norm.get("cwe_mapping_source"),
        "cwe_mapping_method": norm.get("cwe_mapping_method"),
        "cwe_mapping_usage": norm.get("cwe_mapping_usage"),
        "cwe_review_notes": list(norm.get("cwe_review_notes") or []),
        "scanner_cwe_ids": list(norm.get("scanner_cwe_ids") or []),
        "cwe_assessments": list(norm.get("cwe_assessments") or []),
    }

    if catalog_entry:
        # Never overwrite verified CVE catalog rows during scanner ingestion
        if not catalog_entry.cve_id:
            from core.cwe_owasp_kb import resolve_evidence_based_owasp

            updated = False
            # Keep THIS rule's exact approved CWEs (never cross-contaminating from another rule)
            if list(catalog_entry.cwe_ids or []) != list(cwe_ids or []) or catalog_entry.cwe_id != cwe_id or catalog_entry.cwe_status != cwe_status:
                catalog_entry.cwe_id = cwe_id
                catalog_entry.cwe_ids = list(cwe_ids or [])
                catalog_entry.cwe_status = cwe_status
                updated = True

            # ALWAYS re-derive Two-Path OWASP from this rule's approved CWEs + evidence
            f_cat = norm.get("finding_category") or "vulnerability"
            fresh_ow_web = resolve_evidence_based_owasp(
                vuln_data, catalog_entry.cwe_ids or [], is_api_context=False, finding_category=f_cat
            )
            fresh_ow_api = resolve_evidence_based_owasp(
                vuln_data, catalog_entry.cwe_ids or [], is_api_context=True, finding_category=f_cat
            )
            if (
                list(catalog_entry.owasp_2025_categories or []) != fresh_ow_web["owasp_2025_categories"]
                or list(catalog_entry.owasp_2021_categories or []) != fresh_ow_web["owasp_2021_categories"]
                or list(catalog_entry.owasp_api_2023_categories or []) != fresh_ow_api["owasp_api_2023_categories"]
                or catalog_entry.owasp_mapping_source != fresh_ow_web["owasp_mapping_source"]
                or catalog_entry.owasp_mapping_version != fresh_ow_web["owasp_mapping_version"]
                or catalog_entry.owasp_status != fresh_ow_web["owasp_status"]
            ):
                catalog_entry.owasp_2025_categories = fresh_ow_web["owasp_2025_categories"]
                catalog_entry.owasp_2021_categories = fresh_ow_web["owasp_2021_categories"]
                catalog_entry.owasp_api_2023_categories = fresh_ow_api["owasp_api_2023_categories"]
                catalog_entry.owasp_category = fresh_ow_web["owasp_primary"][:255] if fresh_ow_web["owasp_primary"] else None
                catalog_entry.owasp_api_category = fresh_ow_api["owasp_api_2023"][:255] if fresh_ow_api["owasp_api_2023"] else None
                catalog_entry.owasp_mapping_version = fresh_ow_web["owasp_mapping_version"]
                catalog_entry.owasp_mapping_source = fresh_ow_web["owasp_mapping_source"]
                catalog_entry.owasp_status = fresh_ow_web["owasp_status"]
                updated = True

            if catalog_entry.enrichment_status != enrichment_status or catalog_entry.enrichment_source != enrichment_source:
                catalog_entry.enrichment_status = enrichment_status
                catalog_entry.enrichment_source = enrichment_source
                updated = True

            prov_cur = dict(catalog_entry.source_provenance or {})
            ow_prov_new = {
                "owasp_mapping_version": catalog_entry.owasp_mapping_version,
                "owasp_mapping_source": catalog_entry.owasp_mapping_source,
                "owasp_mapping_method": fresh_ow_web.get("owasp_mapping_method"),
                "owasp_status": catalog_entry.owasp_status,
            }
            if (
                prov_cur.get("cwe") != cwe_prov_payload
                or prov_cur.get("owasp") != ow_prov_new
                or prov_cur.get("catalog_identity_key") != non_cve_identity_key
            ):
                prov_cur["catalog_identity_key"] = non_cve_identity_key
                prov_cur["cwe"] = cwe_prov_payload
                prov_cur["owasp"] = ow_prov_new
                catalog_entry.source_provenance = prov_cur
                updated = True

            if not catalog_entry.standard_remediation and remediation:
                catalog_entry.standard_remediation = remediation
                updated = True
            if not catalog_entry.reference_links and reference_links:
                catalog_entry.reference_links = reference_links
                updated = True
            if updated:
                db.flush()
        return catalog_entry

    initial_provenance: Optional[Dict[str, Any]] = None
    if not cve_id:
        initial_provenance = {
            "catalog_identity_key": non_cve_identity_key,
            "cwe": cwe_prov_payload,
            "owasp": {
                "owasp_mapping_version": owasp_mapping_version,
                "owasp_mapping_source": owasp_mapping_source,
                "owasp_mapping_method": norm.get("owasp_mapping_method"),
                "owasp_status": owasp_status,
            },
        }

    catalog_entry = VulnerabilityCatalog(
        cve_id=cve_id,
        cve_ids=cve_ids or None,
        cwe_id=cwe_id,
        cwe_ids=cwe_ids or [],
        cwe_status=cwe_status,
        nvd_cwe_placeholders=norm.get("nvd_cwe_placeholders") or [],
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_version=cvss_version,
        cvss_severity=cvss_severity,
        cvss_source=cvss_source,
        cvss_source_type=cvss_source_type,
        cvss_reference_url=cvss_reference_url,
        cvss_last_modified=cvss_last_modified,
        cvss_status=cvss_status,
        cvss_assessments=cvss_assessments,
        owasp_category=owasp_category,
        owasp_api_category=owasp_api_category,
        owasp_2025_categories=owasp_2025_categories,
        owasp_2021_categories=owasp_2021_categories,
        owasp_api_2023_categories=owasp_api_2023_categories,
        owasp_mapping_version=owasp_mapping_version,
        owasp_mapping_source=owasp_mapping_source,
        owasp_status=owasp_status,
        severity=catalog_severity,
        reference_links=reference_links,
        title=title,
        description=description,
        standard_remediation=remediation,
        is_cisa_kev=is_cisa_kev,
        kev_status=kev_status,
        cisa_kev_date_added=cisa_kev_date_added,
        cisa_kev_due_date=cisa_kev_due_date,
        cisa_ransomware_use=cisa_ransomware_use,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        epss_date=epss_date,
        epss_status=epss_status,
        risk_priority=None,
        enrichment_status=enrichment_status,
        enrichment_source=enrichment_source,
        source_provenance=_sanitize_pg_json(initial_provenance),
    )
    db.add(catalog_entry)
    db.flush()
    return catalog_entry


def ingest_vulnerabilities(
    db: Session,
    scan_id: str,
    vulnerabilities_list: List[Dict[str, Any]],
    replace_existing: bool = False,
    commit: bool = True,
) -> List[VulnerabilityFindings]:
    """
    Persists vulnerability findings into `vulnerability_findings`, creating
    independent `vulnerability_catalog` rows and `finding_cve_links` for every
    CVE (supporting multi-CVE findings without merging/averaging scores),
    preserving original `scanner_severity` separately from `effective_severity`,
    and scheduling asynchronous official reference enrichment for pending CVEs.
    When `replace_existing=True`, clears prior finding rows for `scan_id` inside the
    same transaction so retries/redeliveries never duplicate findings.
    """
    try:
        if replace_existing:
            existing_ids = [
                row[0]
                for row in db.query(VulnerabilityFindings.id)
                .filter(VulnerabilityFindings.scan_id == scan_id)
                .all()
            ]
            if existing_ids:
                db.query(FindingCVELink).filter(
                    FindingCVELink.finding_id.in_(existing_ids)
                ).delete(synchronize_session=False)
                db.query(VulnerabilityFindings).filter(
                    VulnerabilityFindings.scan_id == scan_id
                ).delete(synchronize_session=False)
                db.flush()

        created_findings: List[VulnerabilityFindings] = []
        observed_cves: List[str] = []

        # Query Stage 2 API assets so OWASP API Security Top 10:2023 is gated on real API context
        # Normalizes default ports (:443 on https, :80 on http) and extracts same-origin API route prefixes.
        def _canonical_url_parts(u: str) -> Tuple[str, Tuple[str, str, int], str]:
            p = urlparse(str(u or "").strip())
            sch = (p.scheme or "").lower()
            host = (p.hostname or "").lower()
            port = p.port or (443 if sch == "https" else (80 if sch == "http" else 0))
            path = (p.path or "/").rstrip("/").lower() or "/"
            default_port = (sch == "https" and port == 443) or (sch == "http" and port == 80)
            netloc_norm = host if (default_port or not port) else f"{host}:{port}"
            canon_url = f"{sch}://{netloc_norm}{'' if path == '/' else path}" if sch and host else str(u or "").strip().rstrip("/").lower()
            return canon_url, (sch, host, port), path

        api_asset_urls = set()
        api_origin_prefixes: Dict[Tuple[str, str, int], List[str]] = {}
        try:
            api_rows = (
                db.query(Assets.url)
                .filter(Assets.scan_id == scan_id, Assets.is_api.is_(True))
                .all()
            )
            for r in api_rows:
                if not r or not r[0]:
                    continue
                raw_u = r[0].strip().rstrip("/").lower()
                api_asset_urls.add(raw_u)
                canon_u, origin_key, path_norm = _canonical_url_parts(raw_u)
                api_asset_urls.add(canon_u)
                m_pref = re.match(r"^(/api(?:/v\d+)?|/v\d+|/graphql|/rest)(?:/|$)", path_norm)
                if m_pref and origin_key[1]:
                    pref = m_pref.group(1)
                    api_origin_prefixes.setdefault(origin_key, [])
                    if pref not in api_origin_prefixes[origin_key]:
                        api_origin_prefixes[origin_key].append(pref)
        except Exception:
            api_asset_urls = set()
            api_origin_prefixes = {}

        for vuln in vulnerabilities_list:
            if not isinstance(vuln, dict):
                continue

            prelim_url = str(
                vuln.get("affected_url")
                or vuln.get("url")
                or vuln.get("matched-at")
                or vuln.get("matched_at")
                or vuln.get("host")
                or ""
            ).strip()
            canon_prelim, prelim_origin, prelim_path = _canonical_url_parts(prelim_url)
            is_api_asset = bool(
                prelim_url
                and (
                    prelim_url.rstrip("/").lower() in api_asset_urls
                    or canon_prelim in api_asset_urls
                )
            )
            has_same_origin_api_prefix = False
            if prelim_origin in api_origin_prefixes:
                for pref in api_origin_prefixes[prelim_origin]:
                    if prelim_path == pref or prelim_path.startswith(pref + "/"):
                        has_same_origin_api_prefix = True
                        break

            norm = normalize_vulnerability(
                vuln,
                db=db,
                is_api_asset=is_api_asset,
                has_same_origin_api_prefix=has_same_origin_api_prefix,
            )
            cve_ids = list(norm.get("cve_ids") or [])

            # Create/link independent VulnerabilityCatalog entries for EVERY CVE
            linked_catalogs: List[Tuple[str, VulnerabilityCatalog]] = []
            if cve_ids:
                for cid in cve_ids:
                    cat_row = get_or_create_catalog_entry(
                        db, vuln, norm=norm, override_cve_id=cid
                    )
                    linked_catalogs.append((cid, cat_row))
                    if cid not in observed_cves:
                        observed_cves.append(cid)
                primary_catalog = linked_catalogs[0][1]
            else:
                primary_catalog = get_or_create_catalog_entry(db, vuln, norm=norm)

            affected_url = (_sanitize_pg_text(norm.get("affected_url") or prelim_url) or "")[:2048]
            scanner_sev = (norm.get("scanner_severity") or "UNKNOWN").upper()[:20]
            eff_sev = (norm.get("effective_severity") or scanner_sev).upper()[:20]
            sev_source = str(norm.get("severity_source") or "scanner_unknown")[:80]

            # Compatibility lowercase column maps effective severity cleanly
            compat_sev = eff_sev.lower()
            if compat_sev == "informational":
                compat_sev = "info"
            elif compat_sev not in {"critical", "high", "medium", "low", "info", "none", "unknown"}:
                compat_sev = "unknown"

            info_dict = vuln.get("info", {}) if isinstance(vuln.get("info"), dict) else {}
            source = str(
                vuln.get("source")
                or vuln.get("tool")
                or vuln.get("engine")
                or info_dict.get("author")
                or "Vulnerability Engine"
            ).strip()[:100]
            status = str(vuln.get("status") or "open").strip()[:50]

            evidence = (
                vuln.get("evidence")
                or vuln.get("curl-command")
                or vuln.get("curl_command")
                or str(vuln.get("extracted-results", ""))
                or ""
            )
            if not isinstance(evidence, str):
                evidence = str(evidence)

            # Preserve original scanner payload strictly separated from official catalog fields
            finding_raw = dict(vuln)
            finding_raw["fingerprint"] = norm.get("fingerprint")
            finding_raw["scanner_severity"] = scanner_sev
            if vuln.get("wapiti_level") is not None:
                finding_raw["wapiti_level"] = vuln.get("wapiti_level")
            elif norm.get("wapiti_level") is not None:
                finding_raw["wapiti_level"] = norm.get("wapiti_level")
            if norm.get("scanner_cvss_score") is not None:
                finding_raw["scanner_cvss_score"] = norm.get("scanner_cvss_score")
            if norm.get("scanner_cvss_vector"):
                finding_raw["scanner_cvss_vector"] = norm.get("scanner_cvss_vector")
            if norm.get("scanner_cvss_version"):
                finding_raw["scanner_cvss_version"] = norm.get("scanner_cvss_version")
            if norm.get("scanner_cvss_source"):
                finding_raw["scanner_cvss_source"] = norm.get("scanner_cvss_source")
            if norm.get("scanner_cvss_reference_url"):
                finding_raw["scanner_cvss_reference_url"] = norm.get("scanner_cvss_reference_url")
            if norm.get("scanner_cvss_trusted") is not None:
                finding_raw["scanner_cvss_trusted"] = norm.get("scanner_cvss_trusted")
            if norm.get("scanner_cvss_display_eligible") is not None:
                finding_raw["scanner_cvss_display_eligible"] = norm.get("scanner_cvss_display_eligible")
            if norm.get("scanner_cvss_validation_status"):
                finding_raw["scanner_cvss_validation_status"] = norm.get("scanner_cvss_validation_status")
            if norm.get("template_version"):
                finding_raw["template_version"] = norm.get("template_version")
            if norm.get("scanner_epss_score") is not None:
                finding_raw["scanner_epss_score"] = norm.get("scanner_epss_score")
            if norm.get("scanner_cwe_ids"):
                finding_raw["scanner_cwe_ids"] = list(norm.get("scanner_cwe_ids") or [])
            if norm.get("cwe_mapping_usage") is not None:
                finding_raw["cwe_mapping_usage"] = norm.get("cwe_mapping_usage")
            if norm.get("cwe_mapping_source") is not None:
                finding_raw["cwe_mapping_source"] = norm.get("cwe_mapping_source")
            if norm.get("cwe_mapping_method") is not None:
                finding_raw["cwe_mapping_method"] = norm.get("cwe_mapping_method")
            if norm.get("cwe_review_notes"):
                finding_raw["cwe_review_notes"] = list(norm.get("cwe_review_notes") or [])
            if norm.get("cwe_assessments"):
                finding_raw["cwe_assessments"] = list(norm.get("cwe_assessments") or [])
            if norm.get("csp_violation_types"):
                finding_raw["csp_violation_types"] = list(norm.get("csp_violation_types") or [])
            if norm.get("owasp_mapping_method") is not None:
                finding_raw["owasp_mapping_method"] = norm.get("owasp_mapping_method")
            if norm.get("owasp_mappings_detail"):
                finding_raw["owasp_mappings_detail"] = list(norm.get("owasp_mappings_detail") or [])
            if norm.get("cve_status") is not None:
                finding_raw["cve_status"] = norm.get("cve_status")
            if norm.get("finding_category") is not None:
                finding_raw["finding_category"] = norm.get("finding_category")
            if norm.get("api_context_basis") is not None:
                finding_raw["api_context_basis"] = norm.get("api_context_basis")

            finding = VulnerabilityFindings(
                scan_id=scan_id,
                catalog_id=primary_catalog.id if primary_catalog else None,
                affected_url=affected_url,
                severity=compat_sev,
                scanner_severity=scanner_sev,
                effective_severity=eff_sev,
                severity_source=sev_source,
                is_api_context=bool(norm.get("is_api_context", False)),
                source=_sanitize_pg_text(source),
                status=_sanitize_pg_text(status),
                evidence=_sanitize_pg_text(evidence),
                raw_output=_sanitize_pg_json(finding_raw),
                discovered_at=datetime.now(timezone.utc),
            )
            db.add(finding)
            db.flush()

            # Persist multi-CVE FindingCVELink join records
            for idx, (cid, cat_row) in enumerate(linked_catalogs):
                db.add(FindingCVELink(
                    finding_id=finding.id,
                    catalog_id=cat_row.id,
                    cve_id=cid,
                    is_primary=(idx == 0),
                ))

            created_findings.append(finding)

        if commit:
            db.commit()
        else:
            db.flush()
        logger.info(
            "Successfully ingested %d vulnerabilities for scan_id: %s (unique CVEs=%d)",
            len(created_findings),
            scan_id,
            len(observed_cves),
        )

        # Trigger asynchronous background NVD/MITRE/EPSS enrichment ONLY for pending/stale CVEs
        if observed_cves and os.getenv("AUTO_CVE_ENRICHMENT", "true").lower() not in ("false", "0", "no"):
            try:
                from core.enrichment_service import find_cves_needing_enrichment
                from core.tasks import dispatch_cve_enrichment

                pending_cves = find_cves_needing_enrichment(db, observed_cves)
                if pending_cves:
                    dispatch_cve_enrichment(pending_cves, scan_id=scan_id)
            except Exception as enrich_err:
                logger.debug("Skipped background CVE enrichment dispatch: %s", enrich_err)

        return created_findings

    except Exception as exc:
        if commit:
            db.rollback()
        logger.error("Failed to ingest vulnerabilities for scan_id %s: %s", scan_id, exc)
        raise exc


def complete_scan_session(
    db: Session,
    scan_id: str,
    status: str = "completed",
    current_stage: Optional[str] = None,
    progress: Optional[int] = None,
    stats_summary: Optional[Dict[str, Any]] = None,
    execution_logs: Optional[Any] = None,
    commit: bool = True,
) -> Optional[ScanSessions]:
    """
    Updates the status of a scan session and sets its completed_at timestamp,
    progress, stage, stats summary, and execution logs.
    """
    try:
        session = (
            db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        )
        if not session:
            logger.warning("ScanSession not found for scan_id: %s", scan_id)
            return None

        now_utc = datetime.now(timezone.utc)
        session.status = status
        session.current_stage = current_stage or status
        if progress is not None:
            session.progress = max(0, min(100, int(progress)))
        elif status in ("completed", "blocked_no_targets"):
            session.progress = 100
        elif status in ("stopped", "cancelled", "failed", "partial", "timed_out", "interrupted"):
            session.progress = max(0, min(99, int(session.progress or 0)))

        if status in ("running", "queued", "pending", "interrupted"):
            session.completed_at = None
        else:
            session.completed_at = now_utc

        # Preserve server-side execution metadata (_exec_spec) across status updates
        preserved_exec_spec = (
            session.stats_summary.get("_exec_spec")
            if isinstance(session.stats_summary, dict)
            else None
        )

        # Compute or save stats_summary
        if stats_summary:
            merged_stats = dict(session.stats_summary or {})
            merged_stats.update(stats_summary)
            # An explicit None means the published attempt has no valid summary: drop any stale one.
            if merged_stats.get("nuclei_execution_summary") is None:
                merged_stats.pop("nuclei_execution_summary", None)
        else:
            # Dynamically compute summary counts from database tables
            all_assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
            in_scope_assets_count = sum(1 for a in all_assets if not (a.tech_stack or {}).get("is_third_party"))
            third_party_assets_count = len(all_assets) - in_scope_assets_count
            from core.vuln_normalizer import compute_scan_stats_from_db

            op_stats = compute_scan_stats_from_db(db, scan_id)
            merged_stats = dict(session.stats_summary or {})
            merged_stats.update({
                "total_assets": len(all_assets),
                "in_scope_assets": in_scope_assets_count,
                "third_party_assets": third_party_assets_count,
                "total_vulnerabilities": op_stats["vulnerability_count"],
                **op_stats,
                "completed_at": now_utc.isoformat(),
            })

        if preserved_exec_spec is not None and "_exec_spec" not in merged_stats:
            merged_stats["_exec_spec"] = preserved_exec_spec
        session.stats_summary = _sanitize_pg_json(merged_stats)

        if execution_logs is not None:
            session.execution_logs = _sanitize_pg_json(execution_logs)

        if commit:
            db.commit()
            db.refresh(session)
        else:
            db.flush()
        logger.info("ScanSession %s marked as %s (progress: %d%%)", scan_id, status, session.progress)
        return session

    except Exception as exc:
        if commit:
            db.rollback()
        logger.error("Failed to complete scan_session %s: %s", scan_id, exc)
        raise exc


def persist_standalone_results_to_db(
    db: Session,
    scan_id: str,
    owner_id: int,
    tool_name: str,
    results: Dict[str, Any],
    *,
    final_status: str = "completed",
) -> Dict[str, Any]:
    """
    Integrity-checked, owner-verified, idempotent persistence of server-produced
    standalone tool results into an existing PostgreSQL `ScanSessions` row (IAM.2.6).

    - Verifies `scan_id` exists in PostgreSQL and belongs strictly to `owner_id`.
    - Never creates forged sessions or modifies `owner_id` / `target_id`.
    - Replaces prior findings for `scan_id` on re-save to remain idempotent.
    """
    from core.scan_access import assert_scan_owner_id

    session_row = assert_scan_owner_id(db, scan_id, owner_id)
    tool_lower = str(tool_name or "").strip().lower()
    if not isinstance(results, dict):
        raise ValueError("Standalone results payload must be a JSON object.")

    assets_saved = 0
    findings_saved = 0
    extra_stats: Dict[str, Any] = {
        "tool": tool_lower,
        "mode": "standalone",
    }

    def _replace_findings_for_scan(findings_list: List[Dict[str, Any]]) -> int:
        existing_findings = (
            db.query(VulnerabilityFindings)
            .filter(VulnerabilityFindings.scan_id == scan_id)
            .all()
        )
        if existing_findings:
            for ef in existing_findings:
                db.delete(ef)
            db.flush()
        capped = [f for f in findings_list if isinstance(f, dict)][:500]
        if not capped:
            return 0
        return len(ingest_vulnerabilities(db, scan_id, capped))

    if tool_lower == "subfinder":
        sub_details = results.get("subdomain_details")
        if isinstance(sub_details, list) and sub_details:
            sub_assets = []
            for entry in sub_details[:500]:
                if not isinstance(entry, dict):
                    continue
                host = str(entry.get("host") or "").strip()
                if not host:
                    continue
                ips = [str(x) for x in (entry.get("resolved_ips") or []) if x]
                srcs = [str(x) for x in (entry.get("sources") or []) if x]
                sub_assets.append({
                    "url": host if "://" in host else f"https://{host}",
                    "title": f"{entry.get('category_label') or 'Subdomain'} (DNS: {entry.get('dns_status') or 'unknown'})",
                    "tech": srcs[:8],
                    "provider": ", ".join(ips[:4]) if ips else "Passive DNS",
                    "hosting_type": "subdomain",
                    "scope_badge": str(entry.get("category_label") or "Subdomain"),
                })
            assets_saved = len(save_discovered_assets(db, scan_id, sub_assets, []))
        else:
            subdomains = results.get("subdomains") or []
            assets_saved = len(save_discovered_assets(db, scan_id, subdomains, []))
        if isinstance(results.get("subdomains_count"), int):
            extra_stats["subdomains_count"] = results["subdomains_count"]
        if results.get("diagnosis_status"):
            extra_stats["diagnosis_status"] = results.get("diagnosis_status")
    elif tool_lower == "naabu":
        port_details = results.get("port_details")
        if isinstance(port_details, list) and port_details:
            port_assets = []
            for entry in port_details[:100]:
                if not isinstance(entry, dict):
                    continue
                host = str(entry.get("host") or "").strip()
                port_val = entry.get("port")
                if not host or port_val is None:
                    continue
                svc = str(entry.get("service") or "TCP")
                risk = str(entry.get("risk_level") or "low")
                ip_val = str(entry.get("ip") or "").strip()
                port_assets.append({
                    "url": f"{host}:{port_val}",
                    "port": str(port_val),
                    "title": f"{svc} ({risk.upper()})",
                    "tech": [t for t in [svc, f"risk:{risk}", ip_val or None] if t],
                    "provider": ip_val or "Open Port",
                    "hosting_type": "open_port",
                    "scope_badge": str(entry.get("exposure_note") or f"{svc} ({risk})"),
                })
            assets_saved = len(save_discovered_assets(db, scan_id, port_assets, []))
        else:
            open_ports = results.get("open_ports") or []
            assets_saved = len(save_discovered_assets(db, scan_id, open_ports[:100], []))
        if isinstance(results.get("open_ports_count"), int):
            extra_stats["open_ports_count"] = results["open_ports_count"]
        if results.get("ports_mode"):
            extra_stats["ports_mode"] = results.get("ports_mode")
    elif tool_lower == "httpx":
        web_targets = results.get("web_targets") or results.get("active_urls") or []
        assets_saved = len(save_discovered_assets(db, scan_id, web_targets[:500], []))
        if isinstance(results.get("total_active_urls"), int):
            extra_stats["live_urls_count"] = results["total_active_urls"]
    elif tool_lower == "kiterunner":
        api_endpoints = results.get("api_endpoints") or []
        assets_saved = len(save_discovered_assets(db, scan_id, [], api_endpoints[:500]))
        if isinstance(results.get("total_api_endpoints"), int):
            extra_stats["api_endpoints_count"] = results["total_api_endpoints"]
    elif tool_lower in ("nuclei", "wapiti"):
        audited_url = str(results.get("target_url") or results.get("target") or "").strip()
        if audited_url:
            up_ver = str(results.get("upstream_version") or "").strip()
            diag_st = str(results.get("diagnosis_status") or f"standalone_{tool_lower}")
            audit_asset = [{
                "url": audited_url if "://" in audited_url else f"https://{audited_url}",
                "title": (
                    f"Nuclei Audit: {up_ver or 'catalog'} ({diag_st})"
                    if tool_lower == "nuclei"
                    else f"Wapiti DAST Audit ({results.get('profile') or 'safe'} / {diag_st})"
                ),
                "webserver": "ProjectDiscovery Nuclei" if tool_lower == "nuclei" else "Wapiti DAST",
                "tech": [t for t in [tool_lower.capitalize(), up_ver or None, diag_st] if t],
                "provider": "Vulnerability Scanner",
                "hosting_type": "nuclei_audit" if tool_lower == "nuclei" else "wapiti_dast_audit",
                "scope_badge": str(results.get("summary") or diag_st)[:240],
            }]
            assets_saved = len(save_discovered_assets(db, scan_id, audit_asset, []))
        findings = results.get("findings") or []
        if isinstance(findings, list):
            findings_saved = _replace_findings_for_scan(findings)
        for k in (
            "repository_version_id",
            "upstream_version",
            "policy_version",
            "template_lifecycle",
            "severity_counts",
            "diagnosis_status",
            "profile",
            "crawled_pages",
            "execution_duration_seconds",
        ):
            if results.get(k) is not None:
                extra_stats[k] = results.get(k)
    elif tool_lower == "origin":
        dom = str(results.get("domain") or results.get("target") or "").strip()
        is_behind_waf = bool(results.get("is_behind_waf", False))
        waf_prov = str(results.get("waf_provider") or ("WAF/CDN" if is_behind_waf else "Direct Hosting"))
        verified_origins = [v for v in (results.get("verified_origins") or []) if isinstance(v, dict)]
        current_ips = [str(ip).strip() for ip in (results.get("current_ips") or []) if str(ip).strip()]
        origin_assets: List[Dict[str, Any]] = []
        seen_origin_ips: set = set()
        for item in verified_origins:
            ip_val = str(item.get("origin_ip") or "").strip()
            if not ip_val or ip_val in seen_origin_ips:
                continue
            seen_origin_ips.add(ip_val)
            srcs = [str(s) for s in (item.get("leak_sources") or []) if s]
            origin_assets.append({
                "url": f"http://{ip_val}",
                "title": f"Verified Origin ({item.get('confidence') or 'HIGH'})",
                "tech": srcs if srcs else [waf_prov],
                "provider": waf_prov,
                "hosting_type": "verified_origin",
                "scope_badge": str(item.get("evidence") or "Verified Origin")[:240],
            })
        for ip_val in current_ips:
            if ip_val in seen_origin_ips:
                continue
            seen_origin_ips.add(ip_val)
            origin_assets.append({
                "url": f"https://{dom}" if dom else f"http://{ip_val}",
                "title": f"WAF/CDN Edge ({ip_val})" if is_behind_waf else f"Direct Server ({ip_val})",
                "tech": [waf_prov],
                "provider": waf_prov,
                "is_third_party": is_behind_waf,
                "hosting_type": "waf_edge" if is_behind_waf else "direct_origin",
                "scope_badge": f"Protected by {waf_prov} ({ip_val})" if is_behind_waf else f"Direct Server IP ({ip_val})",
            })
        if origin_assets:
            assets_saved = len(save_discovered_assets(db, scan_id, origin_assets, []))
        if bool(results.get("waf_bypassed", False)) and verified_origins:
            bypass_findings: List[Dict[str, Any]] = []
            for item in verified_origins:
                ip_val = str(item.get("origin_ip") or "").strip()
                if not ip_val:
                    continue
                srcs = [str(s) for s in (item.get("leak_sources") or []) if s]
                src_note = f" (Leak sources: {', '.join(srcs)})" if srcs else ""
                bypass_findings.append({
                    "title": f"Origin Server IP Exposure / WAF Bypass ({waf_prov})",
                    "severity": "High",
                    "tool": "Origin Recon",
                    "source": "Origin Recon",
                    "category": "Security Misconfiguration",
                    "cwe_id": "CWE-200",
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "affected_url": f"https://{dom}" if dom else f"http://{ip_val}",
                    "url": f"https://{dom}" if dom else f"http://{ip_val}",
                    "description": (
                        f"The origin server IP ({ip_val}) for {dom or 'target'} is directly reachable "
                        f"from the internet, allowing attackers to bypass {waf_prov} WAF protections{src_note}."
                    ),
                    "evidence": f"{item.get('evidence', '')}{src_note}",
                    "remediation": (
                        f"Restrict direct HTTP/HTTPS ingress on origin server {ip_val} at the host/cloud "
                        f"firewall level so only {waf_prov} IP ranges (or Authenticated Origin Pulls / mTLS) "
                        "are permitted, and rotate the exposed origin IP."
                    ),
                })
            if bypass_findings:
                findings_saved = _replace_findings_for_scan(bypass_findings)
        extra_stats.update({
            "is_behind_waf": is_behind_waf,
            "waf_provider": waf_prov,
            "waf_bypassed": bool(results.get("waf_bypassed", False)),
            "diagnosis_status": results.get("diagnosis_status"),
        })
    else:
        raise ValueError(f"Unsupported standalone tool for DB persistence: {tool_lower!r}")

    complete_scan_session(db, scan_id, status=final_status)
    if extra_stats:
        complete_scan_session(db, scan_id, status=final_status, stats_summary=extra_stats)
    return {
        "scan_id": session_row.scan_id,
        "owner_id": int(session_row.owner_id),
        "tool": tool_lower,
        "assets_saved": assets_saved,
        "findings_saved": findings_saved,
        "status": final_status,
    }


def get_or_set_system_setting(
    db: Session,
    key: str,
    default_value: Optional[str] = None,
    description: Optional[str] = None,
) -> str:
    """
    Retrieves a system setting by key. If absent and default_value is provided,
    creates the record with default_value.

    :param db: Active SQLAlchemy Session
    :param key: Configuration key name
    :param default_value: Optional default value if not set
    :param description: Optional description
    :return: Current string value of the setting
    """
    try:
        setting = db.query(SystemSettings).filter(SystemSettings.key == key).first()
        if not setting:
            if default_value is not None:
                setting = SystemSettings(
                    key=key,
                    value=default_value,
                    description=description,
                    updated_at=datetime.now(timezone.utc),
                )
                db.add(setting)
                db.commit()
                db.refresh(setting)
                return default_value
            return ""
        return setting.value or ""
    except Exception as exc:
        logger.warning("Error getting/setting system_settings '%s': %s", key, exc)
        return default_value or ""


_NUCLEI_SUMMARY_COUNT_KEYS = (
    "eligible_templates_count",
    "planned_templates_count",
    "blocked_templates_count",
    "submitted_templates_count",
    "verified_executed_templates_count",
    "verified_errored_templates_count",
    "unverified_execution_templates_count",
    "runtime_blocked_templates_count",
    "matched_templates_count",
    "detected_findings_count",
    "loaded_by_engine_aggregate",
    "planned_pairs_count",
    "submitted_pairs_count",
    "unprocessed_batches_count",
)


def build_nuclei_execution_summary(
    nuclei_meta: Any, attempt_id: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Builds a structured, redaction-safe execution-accounting summary from the original
    Nuclei metadata counters (no re-estimation, no zero-filling of missing values).
    Returns None when the metadata is absent/unusable or belongs to a different attempt.
    Error text is never copied; only record counts are exposed.
    """
    if not isinstance(nuclei_meta, dict):
        return None
    meta_att = nuclei_meta.get("attempt_id")
    if attempt_id and meta_att != attempt_id:
        return None
    summary: Dict[str, Any] = {}
    for key in _NUCLEI_SUMMARY_COUNT_KEYS:
        val = nuclei_meta.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            summary[key] = val
    if isinstance(nuclei_meta.get("execution_evidence_complete"), bool):
        summary["execution_evidence_complete"] = nuclei_meta["execution_evidence_complete"]
    if not summary:
        return None

    errors = nuclei_meta.get("errors")
    total = nuclei_meta.get("total_errors_count")
    if isinstance(errors, list):
        retained = len(errors)
        summary["retained_errors_count"] = retained
        if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
            summary["total_errors_count"] = total
            if total >= retained:
                summary["omitted_errors_count"] = total - retained
                summary["errors_truncated"] = total > retained
            else:
                # Contradictory source data: keep originals, infer neither omission nor truncation.
                logger.warning(
                    "nuclei summary inconsistency: total_errors_count=%d < retained_errors_count=%d",
                    total, retained,
                )
    if isinstance(meta_att, str) and meta_att and len(meta_att) <= 200:
        summary["attempt_id"] = meta_att
    return summary


_NUCLEI_SUMMARY_NONNEG_INT_KEYS = _NUCLEI_SUMMARY_COUNT_KEYS + (
    "retained_errors_count", "total_errors_count", "omitted_errors_count",
)
_NUCLEI_SUMMARY_BOOL_KEYS = ("execution_evidence_complete", "errors_truncated")


def _sanitize_nuclei_summary(cand: Any) -> Optional[Dict[str, Any]]:
    """Allow-list of known summary fields and types; everything else (error text, URLs, secrets) is dropped."""
    if not isinstance(cand, dict):
        return None
    out: Dict[str, Any] = {}
    for key in _NUCLEI_SUMMARY_NONNEG_INT_KEYS:
        val = cand.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            out[key] = val
    for key in _NUCLEI_SUMMARY_BOOL_KEYS:
        if isinstance(cand.get(key), bool):
            out[key] = cand[key]
    att = cand.get("attempt_id")
    if isinstance(att, str) and att and len(att) <= 200:
        out["attempt_id"] = att
    return out or None


def _resolve_attempt_scoped_nuclei_summary(
    session_dir: str, status_stats: Dict[str, Any], attempt_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    """Returns the nuclei summary only if provably produced by `attempt_id`; never borrows other attempts' data."""
    if not attempt_id:
        return _sanitize_nuclei_summary(status_stats.get("nuclei_execution_summary"))
    meta_path = os.path.join(session_dir, "scan_metadata.json")
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as mf:
                smeta = json.load(mf) or {}
            if isinstance(smeta, dict) and smeta.get("attempt_id") == attempt_id:
                cand = smeta.get("nuclei_execution_summary")
                if isinstance(cand, dict) and cand.get("attempt_id") == attempt_id:
                    return _sanitize_nuclei_summary(cand)
        except Exception:
            pass
    cand = status_stats.get("nuclei_execution_summary")
    if isinstance(cand, dict) and cand.get("attempt_id") == attempt_id:
        return _sanitize_nuclei_summary(cand)
    return None


def ingest_scan_from_directory(
    db: Session,
    scan_id: str,
    domain: Optional[str] = None,
    session_dir: Optional[str] = None,
    owner_id: Optional[int] = None,
    attempt_id: Optional[str] = None,
    fencing_token: Optional[int] = None,
    replace_existing_findings: bool = True,
    override_final_status: Optional[str] = None,
    override_stage: Optional[str] = None,
    override_progress: Optional[int] = None,
    published_at: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Atomic single-transaction ingestion pipeline that reads artifact files from a
    scan directory, enforces PostgreSQL ownership authority, verifies optional
    fencing_token ownership, replaces stale findings when `replace_existing_findings=True`,
    and persists everything in one DB commit.
    """
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if not session_dir:
        from core.session import get_session_dir
        session_dir = get_session_dir(scan_id)

    if not os.path.exists(session_dir):
        raise FileNotFoundError(f"Session directory does not exist: {session_dir}")

    # Fencing verification before DB mutation
    if fencing_token is not None:
        from core.scan_lifecycle import ExecutionManifestStore, OwnershipLostError
        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
        cur_tok = int(manifest.get("current_fencing_token") or 0)
        if int(fencing_token) < cur_tok:
            raise OwnershipLostError(
                f"Stale DB ingestion blocked for {scan_id}: token {fencing_token} < {cur_tok}"
            )
        existing_sess = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if existing_sess and isinstance(existing_sess.stats_summary, dict):
            prev_db_tok = int(existing_sess.stats_summary.get("published_fencing_token") or 0)
            if int(fencing_token) < prev_db_tok:
                raise OwnershipLostError(
                    f"Stale DB ingestion blocked for {scan_id}: token {fencing_token} < published DB token {prev_db_tok}"
                )

    # 1. Read status.json to detect domain and final status
    status_file = os.path.join(session_dir, "status.json")
    status_data: Dict[str, Any] = {}
    if os.path.exists(status_file):
        try:
            with open(status_file, "r", encoding="utf-8") as f:
                status_data = json.load(f)
        except Exception as e:
            logger.warning("Could not read %s: %s", status_file, e)

    # 2. Resolve authoritative owner_id from PostgreSQL first (disk metadata cannot override DB)
    existing_session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    resolved_owner_id: Optional[int] = None
    if existing_session is not None:
        if existing_session.owner_id is None:
            raise PermissionError(f"Refusing to ingest legacy unowned scan session {scan_id!r}.")
        resolved_owner_id = int(existing_session.owner_id)
        if owner_id is not None and int(owner_id) != resolved_owner_id:
            raise PermissionError(
                f"Cross-owner ingestion mismatch rejected for scan_id={scan_id!r}."
            )
    else:
        if owner_id is not None:
            resolved_owner_id = int(owner_id)
        else:
            _raw_owner = status_data.get("owner_id")
            try:
                resolved_owner_id = int(_raw_owner) if _raw_owner is not None else None
            except (TypeError, ValueError):
                resolved_owner_id = None

    if resolved_owner_id is None or resolved_owner_id <= 0:
        raise ValueError(f"Refusing to ingest scan {scan_id!r} without a valid owner_id.")

    db_domain = (
        existing_session.target.domain_name
        if existing_session is not None and existing_session.target is not None
        else None
    )
    target_domain = domain or db_domain or status_data.get("target_domain") or "unknown-target.local"

    # Accurately resolve status respecting explicit override, manual stop, timeout, interruption, failure, partial, or completion
    status_val = str(status_data.get("status") or "").strip().lower()
    stage = str(status_data.get("current_stage") or "").strip().lower()
    has_err = bool(status_data.get("has_error", False))

    if override_final_status:
        final_status = str(override_final_status).strip().lower()
        effective_stage = str(override_stage or final_status).strip().lower()
    elif stage in ("stopped", "cancelled") or status_val in ("stopped", "cancelled"):
        final_status = "stopped"
        effective_stage = stage or final_status
    elif stage == "timed_out" or status_val == "timed_out":
        final_status = "timed_out"
        effective_stage = stage or final_status
    elif stage == "interrupted" or status_val == "interrupted":
        final_status = "interrupted"
        effective_stage = stage or final_status
    elif stage == "failed" or status_val == "failed":
        final_status = "failed"
        effective_stage = stage or final_status
    elif stage == "blocked_no_targets" or status_val == "blocked_no_targets":
        final_status = "blocked_no_targets"
        effective_stage = stage or final_status
    elif stage in ("partial", "blocked") or status_val in ("partial", "blocked"):
        final_status = "partial"
        effective_stage = stage or final_status
    elif status_data.get("is_completed") and not has_err:
        final_status = "completed"
        effective_stage = stage or final_status
    elif has_err:
        final_status = "partial"
        effective_stage = stage or final_status
    else:
        final_status = status_val or stage or "completed"
        effective_stage = stage or final_status

    if override_progress is not None:
        progress = max(0, min(100, int(override_progress)))
        if final_status not in ("completed", "blocked_no_targets"):
            progress = min(progress, 99)
    elif final_status in ("completed", "blocked_no_targets"):
        progress = 100
    elif final_status in ("stopped", "cancelled", "partial", "timed_out", "failed", "interrupted"):
        raw_prog = status_data.get("progress_percentage", status_data.get("progress", 0))
        try:
            progress = max(0, min(99, int(raw_prog or 0)))
        except (TypeError, ValueError):
            progress = 0
    else:
        progress = status_data.get("progress_percentage", status_data.get("progress", 0))

    stats_summary = dict(status_data.get("stats") or {}) if isinstance(status_data.get("stats"), dict) else {}
    effective_attempt_id = attempt_id or status_data.get("published_attempt_id") or status_data.get("last_attempt_id") or status_data.get("active_attempt_id")
    effective_token = fencing_token if fencing_token is not None else status_data.get("active_fencing_token")
    if effective_attempt_id:
        stats_summary["published_attempt_id"] = effective_attempt_id
        stats_summary["last_attempt_id"] = effective_attempt_id
    stats_summary.pop("nuclei_execution_summary", None)
    _nuc_sum = _resolve_attempt_scoped_nuclei_summary(
        session_dir, dict(status_data.get("stats") or {}) if isinstance(status_data.get("stats"), dict) else {}, effective_attempt_id
    )
    # None (not absent) tells complete_scan_session to clear any stale previous-attempt summary.
    stats_summary["nuclei_execution_summary"] = _nuc_sum or None
    if effective_token is not None:
        stats_summary["published_fencing_token"] = int(effective_token)
        stats_summary["publication_state"] = "committed"
    if published_at:
        stats_summary["published_at"] = published_at
    if final_status in ("completed", "blocked_no_targets", "stopped", "cancelled", "partial", "timed_out", "failed", "interrupted"):
        stats_summary["active_attempt_id"] = None
        stats_summary["current_tool"] = "none"
        stats_summary["execution_finished"] = True
        stats_summary["scan_completed_fully"] = (final_status == "completed")
    if status_data.get("terminal_reason"):
        stats_summary["terminal_reason"] = status_data.get("terminal_reason")
    if status_data.get("terminal_reason_detail"):
        stats_summary["terminal_reason_detail"] = status_data.get("terminal_reason_detail")
    if status_data.get("cancellation_reason"):
        stats_summary["cancellation_reason"] = status_data.get("cancellation_reason")

    # Privacy-safe passive WAF/CDN and block telemetry (zero raw origin IPs persisted to stats_summary)
    waf_bypass_file = os.path.join(session_dir, "waf_bypass.json")
    if os.path.isfile(waf_bypass_file):
        try:
            with open(waf_bypass_file, "r", encoding="utf-8") as wf:
                waf_data = json.load(wf) or {}
            if isinstance(waf_data, dict) and waf_data.get("status") != "none":
                stats_summary["waf_telemetry"] = {
                    "is_behind_waf": bool(waf_data.get("is_behind_waf", False)),
                    "waf_detected": bool(waf_data.get("waf_detected", False)),
                    "cdn_detected": bool(waf_data.get("cdn_detected", False)),
                    "cdn_provider": str(waf_data["cdn_provider"])[:128] if waf_data.get("cdn_provider") else None,
                    "waf_provider": str(waf_data.get("waf_provider") or "None detected")[:128],
                    "waf_bypassed": False,
                    "origin_exposure_detected": bool(waf_data.get("origin_discovered") or waf_data.get("verified_origins")),
                    "verified_origins_count": len(waf_data.get("verified_origins") or []),
                    "detection_basis": [str(b) for b in (waf_data.get("detection_basis") or [])[:10]],
                    "detection_confidence": str(waf_data.get("detection_confidence") or "none"),
                    "observed_waf_providers": [str(p) for p in (waf_data.get("observed_waf_providers") or [])[:10]],
                    "observed_cdn_providers": [str(p) for p in (waf_data.get("observed_cdn_providers") or [])[:10]],
                    "protected_assets_count": int(waf_data.get("protected_assets_count") or 0),
                    "routing_policy": str(waf_data.get("routing_policy") or "passive_telemetry_only"),
                }
        except Exception:
            pass

    wap_cb_data: Optional[Dict[str, Any]] = None
    wap_meta_file = os.path.join(session_dir, "wapiti_metadata.json")
    if os.path.isfile(wap_meta_file):
        try:
            with open(wap_meta_file, "r", encoding="utf-8") as wmf:
                wmd = json.load(wmf) or {}
            if isinstance(wmd, dict) and isinstance(wmd.get("waf_circuit_breaker"), dict):
                wap_cb_data = dict(wmd["waf_circuit_breaker"])
        except Exception:
            wap_cb_data = None

    waf_suppressed_cnt = 0
    triage_file_p = os.path.join(session_dir, "triage_suppressed.json")
    if os.path.isfile(triage_file_p):
        try:
            with open(triage_file_p, "r", encoding="utf-8") as tf:
                td = json.load(tf) or {}
            if isinstance(td, dict):
                waf_suppressed_cnt = int(td.get("waf_block_suppressed_count") or 0)
        except Exception:
            waf_suppressed_cnt = 0

    if wap_cb_data is not None or waf_suppressed_cnt > 0:
        stats_summary["waf_block_telemetry"] = {
            "waf_circuit_breaker": wap_cb_data,
            "waf_block_suppressed_count": waf_suppressed_cnt,
        }

    execution_logs = status_data.get("logs")

    try:
        # 2. Register Target and ScanSession using authoritative resolved_owner_id without committing prematurely
        target, session = create_target_and_session(
            db,
            target_domain,
            scan_id,
            owner_id=resolved_owner_id,
            preserve_status_if_exists=True,
            commit=False,
        )

        # 3. Read and ingest Assets (active_urls.json & api_endpoints.json)
        active_urls: List[Dict[str, Any]] = []
        active_urls_file = os.path.join(session_dir, "active_urls.json")
        if os.path.exists(active_urls_file):
            try:
                with open(active_urls_file, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                    if content:
                        if content.startswith("["):
                            active_urls = json.loads(content)
                        else:
                            for line in content.splitlines():
                                if line.strip():
                                    active_urls.append(json.loads(line.strip()))
            except Exception as e:
                logger.warning("Error reading active_urls.json: %s", e)

        api_endpoints: List[Dict[str, Any]] = []
        api_endpoints_file = os.path.join(session_dir, "api_endpoints.json")
        if os.path.exists(api_endpoints_file):
            try:
                with open(api_endpoints_file, "r", encoding="utf-8") as f:
                    api_endpoints = json.load(f)
            except Exception as e:
                logger.warning("Error reading api_endpoints.json: %s", e)

        saved_assets = save_discovered_assets(db, scan_id, active_urls, api_endpoints, commit=False)

        # 4. Read and ingest Vulnerabilities atomically
        vulnerabilities: List[Dict[str, Any]] = []
        unified_file = os.path.join(session_dir, "unified_vulnerabilities.json")
        if not os.path.exists(unified_file):
            unified_file = os.path.join(session_dir, "vulnerabilities.json")

        if os.path.exists(unified_file):
            try:
                with open(unified_file, "r", encoding="utf-8") as f:
                    vulnerabilities = json.load(f)
            except Exception as e:
                logger.warning("Error reading vulnerabilities file: %s", e)

        saved_findings = ingest_vulnerabilities(
            db,
            scan_id,
            vulnerabilities,
            replace_existing=replace_existing_findings,
            commit=False,
        )

        # 6. Complete Session & commit entire DB unit atomically
        complete_scan_session(
            db,
            scan_id,
            status=final_status,
            current_stage=effective_stage or final_status,
            progress=progress,
            stats_summary=stats_summary,
            execution_logs=execution_logs,
            commit=True,
        )

        return {
            "scan_id": scan_id,
            "target_id": target.id,
            "domain": target.domain_name,
            "assets_count": len(saved_assets),
            "vulnerabilities_count": len(saved_findings),
            "status": final_status,
            "attempt_id": effective_attempt_id,
            "fencing_token": effective_token,
        }
    except Exception:
        db.rollback()
        raise


# ==============================================================================
# Demonstration / Self-Test Routine
# ==============================================================================
if __name__ == "__main__":
    from database import SessionLocal, Base, engine

    print("=" * 60)
    print(" YemenScan - Data Ingestion Service Verification")
    print("=" * 60)

    # Ensure tables exist (useful for testing against in-memory or fresh DB)
    Base.metadata.create_all(bind=engine)

    with SessionLocal() as db_session:
        sample_domain = "demo-target.local"
        sample_scan_id = f"scan_demo_{int(datetime.now(timezone.utc).timestamp())}"

        print(f"\n[1] Creating Target & Session for {sample_domain} ({sample_scan_id})...")
        target_obj, session_obj = create_target_and_session(db_session, sample_domain, sample_scan_id)
        print(f"    -> Target ID: {target_obj.id}, Session status: {session_obj.status}")

        print("\n[2] Ingesting Sample Assets (HTTPX & Kiterunner)...")
        sample_active_urls = [
            {
                "url": f"https://{sample_domain}:443",
                "port": "443",
                "title": "Demo Portal",
                "webserver": "nginx/1.24",
                "tech": ["Nginx", "Vue.js", "Express"],
            },
            {
                "url": f"http://{sample_domain}:80",
                "port": "80",
                "title": "Redirect",
                "webserver": "nginx/1.24",
                "tech": ["Nginx"],
            },
        ]
        sample_api_endpoints = [
            {
                "url": f"https://{sample_domain}:443/api/v1/auth/login",
                "path": "/api/v1/auth/login",
                "status_code": 200,
                "content_type": "application/json",
                "is_auth_endpoint": True,
            },
            {
                "url": f"https://{sample_domain}:443/api/v1/users",
                "path": "/api/v1/users",
                "status_code": 401,
                "content_type": "application/json",
            },
        ]
        assets = save_discovered_assets(db_session, sample_scan_id, sample_active_urls, sample_api_endpoints)
        print(f"    -> Ingested {len(assets)} assets.")

        print("\n[3] Ingesting Sample Vulnerabilities (Catalog + Findings)...")
        sample_vulns = [
            {
                "id": "cve-2023-45678",
                "title": "Nginx HTTP/2 Rapid Reset Denial of Service",
                "severity": "HIGH",
                "url": f"https://{sample_domain}:443",
                "description": "Stream cancellation leading to resource exhaustion.",
                "remediation": "Update Nginx to version 1.25.3 or higher.",
                "classification": {
                    "cve-id": "CVE-2023-45678",
                    "cwe-id": "CWE-400",
                    "cvss-score": 7.5,
                    "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                    "owasp-top10": "A05:2021-Security Misconfiguration",
                },
                "evidence": "Observed rapid reset frames accepted by server.",
            },
            {
                "id": "WAP-CORS-WILDCARD",
                "title": "Overly Permissive CORS Access-Control-Allow-Origin",
                "severity": "MEDIUM",
                "category": "OWASP A01:2021-Broken Access Control",
                "url": f"https://{sample_domain}:443/api/v1/users",
                "description": "Access-Control-Allow-Origin header is set to wildcard (*).",
                "remediation": "Restrict CORS origin headers to trusted domains.",
                "evidence": "Access-Control-Allow-Origin: *",
            },
        ]
        findings = ingest_vulnerabilities(db_session, sample_scan_id, sample_vulns)
        print(f"    -> Ingested {len(findings)} findings.")

        print("\n[4] Completing Scan Session...")
        completed_session = complete_scan_session(db_session, sample_scan_id, status="completed")
        print(f"    -> Session {completed_session.scan_id} marked as '{completed_session.status}' at {completed_session.completed_at}")

        print("\n[+] Verification completed successfully!\n")
