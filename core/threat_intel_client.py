"""
Authoritative Global Threat Intelligence Clients for YemenScan.

POLICY: Official Reference Data First — Zero Local Score Computation,
Zero Fabricated Values, Zero Target Data Leakage.

Integrates EXCLUSIVELY with official security standards endpoints:
  - NIST NVD API v2.0 (services.nvd.nist.gov)
  - MITRE CVE Services API v5 (cveawg.mitre.org)
  - FIRST.org EPSS API v1 (api.first.org)
  - CISA Known Exploited Vulnerabilities (KEV) Official JSON Feed (cisa.gov)
  - MITRE CWE REST API v1 (cwe-api.mitre.org)

Security & Integrity Guarantees:
  - Outbound requests transmit ONLY validated CVE-YYYY-NNNN or CWE-NNN IDs
    (NEVER target domains, IPs, URLs, or scan evidence).
  - Published CVSS assessments (v2.0, v3.0, v3.1, v4.0) are preserved verbatim
    with full source attribution (NVD Primary/Secondary, CNA, ADP) and validated
    without local score recalculation or modification.
  - CISA KEV downloads verify schema + exact record count before acceptance.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from core.cvss_validator import (
    select_preferred_cvss_assessment,
    validate_published_cvss_assessment,
)
from core.cwe_owasp_kb import (
    is_nvd_cwe_placeholder,
    normalize_cwe_id,
)

logger = logging.getLogger("yemenscan.threat_intel")

CISA_KEV_FEED_URL = os.getenv(
    "CISA_KEV_FEED_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
NVD_API_V2_URL = os.getenv(
    "NVD_API_V2_URL",
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
)
MITRE_CVE_API_URL = os.getenv(
    "MITRE_CVE_API_URL",
    "https://cveawg.mitre.org/api/cve",
)
FIRST_EPSS_API_URL = os.getenv(
    "FIRST_EPSS_API_URL",
    "https://api.first.org/data/v1/epss",
)
MITRE_CWE_API_BASE_URL = os.getenv(
    "MITRE_CWE_API_BASE_URL",
    "https://cwe-api.mitre.org/api/v1/cwe",
)
MITRE_CWE_API_URL = os.getenv(
    "MITRE_CWE_API_URL",
    f"{MITRE_CWE_API_BASE_URL}/weakness",
)

USER_AGENT = "YemenScan-ReferenceEnrichment/3.0 (+https://github.com/yemenscan)"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CWE_RE = re.compile(r"^CWE-(\d{1,5})$", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_LOCAL_RATE_LOCK = threading.Lock()
_LOCAL_NVD_TIMESTAMPS: List[float] = []


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_nvd_api_key() -> Optional[str]:
    """Reads NVD_API_KEY dynamically from environment."""
    key = (os.getenv("NVD_API_KEY") or "").strip()
    return key or None


def build_resilient_http_session(max_retries: int = 3, backoff_factor: float = 0.8) -> requests.Session:
    """
    Creates a requests.Session with HTTP/TLS connection pooling and urllib3 Retry
    backoff for transient upstream failures (e.g., 429/5xx, handshake resets).
    """
    session = requests.Session()
    retry = Retry(
        total=max_retries,
        connect=max_retries,
        read=max_retries,
        status=max_retries,
        backoff_factor=backoff_factor,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET", "HEAD"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def resilient_get(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 30,
    session: Optional[requests.Session] = None,
    attempts: int = 4,
    backoff_base: float = 0.8,
) -> requests.Response:
    """
    Executes a GET request with exponential backoff retries on transient TLS/EOF,
    connection, and timeout failures. Drops stale pooled sockets on the session
    between retries so broken keep-alive TLS connections are never reused.
    Uses `requests.get` when `session` is None to preserve mock compatibility.
    """
    total_attempts = max(1, int(attempts))
    for attempt in range(total_attempts):
        try:
            if session is not None:
                resp = session.get(url, headers=headers, timeout=timeout)
            else:
                resp = requests.get(url, headers=headers, timeout=timeout)
            if session is None and resp.status_code in (429, 500, 502, 503, 504) and attempt < total_attempts - 1:
                time.sleep(min(backoff_base * (2 ** attempt), 8.0))
                continue
            return resp
        except (requests.exceptions.SSLError, requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            if attempt >= total_attempts - 1:
                raise
            if session is not None:
                for adapter in session.adapters.values():
                    try:
                        adapter.close()
                    except Exception:
                        pass
            delay = min(backoff_base * (2 ** attempt), 8.0)
            logger.warning(
                "Transient HTTP/TLS error fetching %s (attempt %d/%d): %s — retrying in %.1fs",
                url,
                attempt + 1,
                total_attempts,
                exc,
                delay,
            )
            time.sleep(delay)
    raise RuntimeError(f"Exhausted {total_attempts} HTTP attempts for {url}")


def _get_redis_client():
    """Returns a Redis client if reachable within fast connect timeout, else None."""
    if os.getenv("YEMENSCAN_DISABLE_REDIS", "").lower() in ("1", "true", "yes"):
        return None
    try:
        import redis
        from core.celery_app import REDIS_URL

        client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.3, socket_timeout=0.8)
        client.ping()
        return client
    except Exception:
        return None


def _acquire_nvd_rate_slot(has_api_key: bool, max_wait_seconds: float = 45.0) -> None:
    """
    Enforces NIST NVD API v2.0 rolling 30-second rate limits:
      - Public (no API key): conservative 4 requests / 30s (official max: 5 / 30s)
      - With API key:        conservative 45 requests / 30s (official max: 50 / 30s)
    Uses Redis distributed sliding window when available, else local lock.
    """
    window_sec = 30.0
    max_requests = 45 if has_api_key else 4
    min_spacing = 0.7 if has_api_key else 6.2
    deadline = time.monotonic() + max_wait_seconds

    r_client = _get_redis_client()
    if r_client is not None:
        key = "yemenscan:ratelimit:nvd_v2"
        while time.monotonic() < deadline:
            now = time.time()
            cutoff = now - window_sec
            try:
                pipe = r_client.pipeline()
                pipe.zremrangebyscore(key, "-inf", cutoff)
                pipe.zcard(key)
                pipe.zrange(key, 0, 0, withscores=True)
                _, current_count, oldest = pipe.execute()

                if current_count < max_requests:
                    newest = r_client.zrange(key, -1, -1, withscores=True)
                    if newest:
                        since_last = now - float(newest[0][1])
                        if since_last < min_spacing:
                            time.sleep(min(min_spacing - since_last, 2.0))
                            continue
                    member = f"{now:.6f}-{os.getpid()}-{threading.get_ident()}"
                    r_client.zadd(key, {member: now})
                    r_client.expire(key, int(window_sec) + 10)
                    return

                sleep_for = 1.0
                if oldest:
                    oldest_ts = float(oldest[0][1])
                    sleep_for = max(0.5, (oldest_ts + window_sec) - now + 0.25)
                time.sleep(min(sleep_for, 5.0))
            except Exception:
                break

    while time.monotonic() < deadline:
        with _LOCAL_RATE_LOCK:
            now = time.monotonic()
            cutoff = now - window_sec
            while _LOCAL_NVD_TIMESTAMPS and _LOCAL_NVD_TIMESTAMPS[0] < cutoff:
                _LOCAL_NVD_TIMESTAMPS.pop(0)

            if len(_LOCAL_NVD_TIMESTAMPS) < max_requests:
                if _LOCAL_NVD_TIMESTAMPS:
                    since_last = now - _LOCAL_NVD_TIMESTAMPS[-1]
                    wait_s = (min_spacing - since_last) if since_last < min_spacing else 0.0
                else:
                    wait_s = 0.0
                if wait_s <= 0.0:
                    _LOCAL_NVD_TIMESTAMPS.append(now)
                    return
            else:
                wait_s = max(0.5, (_LOCAL_NVD_TIMESTAMPS[0] + window_sec) - now + 0.25)

        time.sleep(min(wait_s, 5.0))


def _is_valid_cve(cve_id: str) -> bool:
    return bool(cve_id and _CVE_RE.match(str(cve_id).strip()))


def _extract_valid_cwes_and_placeholders(raw_values: List[str]) -> Tuple[List[str], List[str]]:
    """
    Separates valid MITRE CWE-NNN identifiers from NVD non-weakness placeholders
    (NVD-CWE-noinfo / NVD-CWE-Other) so placeholders are never stored as CWE IDs
    while remaining transparently auditable.
    """
    valid: List[str] = []
    placeholders: List[str] = []
    for val in raw_values:
        s = str(val or "").strip()
        if not s:
            continue
        if is_nvd_cwe_placeholder(s):
            if s not in placeholders:
                placeholders.append(s)
            continue
        norm = normalize_cwe_id(s)
        if norm and norm not in valid:
            valid.append(norm)
    return valid, placeholders


# ==============================================================================
# 1. CISA KEV Official Feed Client (Atomic Full-Mirror Validation)
# ==============================================================================
def fetch_cisa_kev_feed(timeout: int = 30) -> Dict[str, Any]:
    """
    Downloads and strictly validates the official CISA Known Exploited
    Vulnerabilities JSON catalog before allowing atomic database mirror swap.

    Raises ValueError on schema mismatch, empty catalog, or count truncation.
    """
    fetched_at = _utc_now_iso()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    resp = requests.get(CISA_KEV_FEED_URL, headers=headers, timeout=timeout)
    resp.raise_for_status()
    payload = resp.json()

    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Invalid CISA KEV JSON schema: missing 'vulnerabilities' array.")

    raw_vulns = payload["vulnerabilities"]
    declared_count = payload.get("count")
    if declared_count is not None:
        try:
            declared_int = int(declared_count)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid CISA KEV schema: non-integer 'count' ({declared_count!r}).")
        if declared_int <= 0:
            raise ValueError("Refusing to accept empty CISA KEV catalog (count <= 0).")
        if len(raw_vulns) != declared_int:
            raise ValueError(
                f"CISA KEV integrity check failed: declared count={declared_int} "
                f"!= downloaded records={len(raw_vulns)}."
            )
    elif len(raw_vulns) == 0:
        raise ValueError("Refusing to accept empty CISA KEV catalog.")

    catalog_version = str(payload.get("catalogVersion") or "").strip() or None
    date_released = str(payload.get("dateReleased") or "").strip() or None

    entries: List[Dict[str, Any]] = []
    seen_cves = set()

    for item in raw_vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not _is_valid_cve(cve_id) or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)
        raw_cwes = item.get("cwes") if isinstance(item.get("cwes"), list) else []
        cwes, _ = _extract_valid_cwes_and_placeholders([str(c) for c in raw_cwes])
        entries.append({
            "cve_id": cve_id,
            "vendor_project": str(item.get("vendorProject") or "").strip()[:255] or None,
            "product": str(item.get("product") or "").strip()[:255] or None,
            "vulnerability_name": str(item.get("vulnerabilityName") or "").strip()[:500] or None,
            "short_description": str(item.get("shortDescription") or "").strip() or None,
            "required_action": str(item.get("requiredAction") or "").strip() or None,
            "date_added": str(item.get("dateAdded") or "").strip()[:30] or None,
            "due_date": str(item.get("dueDate") or "").strip()[:30] or None,
            "known_ransomware_campaign_use": str(
                item.get("knownRansomwareCampaignUse") or "Unknown"
            ).strip()[:50],
            "cwe_ids": cwes,
            "notes": str(item.get("notes") or "").strip() or None,
            "catalog_version": catalog_version,
            "date_released": date_released,
            "source_url": CISA_KEV_FEED_URL,
        })

    if declared_count is not None and len(entries) == 0:
        raise ValueError("CISA KEV integrity check failed: zero valid CVE entries parsed.")

    return {
        "source_name": "CISA KEV",
        "source_url": CISA_KEV_FEED_URL,
        "catalog_version": catalog_version,
        "date_released": date_released,
        "declared_count": int(declared_count) if declared_count is not None else len(entries),
        "count": len(entries),
        "fetched_at": fetched_at,
        "entries": entries,
    }


# ==============================================================================
# 2. NIST NVD REST API v2.0 Client & Official Parser (ZERO Local Math)
# ==============================================================================
def _extract_all_nvd_cvss_assessments(
    metrics_dict: Dict[str, Any],
    cve_id: str,
    fetched_at: str,
    last_modified: Optional[str],
) -> List[Dict[str, Any]]:
    """
    Extracts and validates ALL published CVSS assessments (v4.0, v3.1, v3.0, v2.0)
    from an NVD CVE metrics container without altering or recalculating any value.
    Preserves exact upstream `source` organization (e.g., nvd@nist.gov vs CNA)
    and `type` (Primary vs Secondary).
    """
    assessments: List[Dict[str, Any]] = []
    ref_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    metric_specs = (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    )

    for metric_key, ver_hint in metric_specs:
        entries = metrics_dict.get(metric_key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cvss_data = entry.get("cvssData")
            if not isinstance(cvss_data, dict):
                continue

            raw_score = cvss_data.get("baseScore")
            raw_vector = cvss_data.get("vectorString")
            raw_version = cvss_data.get("version") or ver_hint
            # NVD v3/v4 stores baseSeverity inside cvssData; NVD v2 stores it on the outer entry
            raw_severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity")
            source_org = str(entry.get("source") or "nvd@nist.gov").strip()
            source_type = str(entry.get("type") or "Primary").strip()

            validated = validate_published_cvss_assessment({
                "cvss_score": raw_score,
                "cvss_vector": raw_vector,
                "cvss_version": raw_version,
                "cvss_severity": raw_severity,
                "score_metric_type": "base",
                "cvss_source": source_org,
                "cvss_source_type": source_type,
                "cvss_reference_url": ref_url,
                "cvss_fetched_at": fetched_at,
                "cvss_last_modified": last_modified,
            })
            assessments.append(validated)

    return assessments


def parse_nvd_cve_item(cve_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Parses a single `cve` object from NIST NVD REST API v2.0 JSON."""
    fetched_at = _utc_now_iso()
    cve_id = str(cve_obj.get("id") or "").strip().upper()
    vuln_status = str(cve_obj.get("vulnStatus") or "").strip() or None
    published_at = str(cve_obj.get("published") or "").strip() or None
    last_modified = str(cve_obj.get("lastModified") or "").strip() or None
    is_rejected = bool(vuln_status and vuln_status.lower() == "rejected")

    # Detect DISPUTED tag in official NVD cveTags array
    is_disputed = False
    for tag_entry in (cve_obj.get("cveTags") or []):
        if isinstance(tag_entry, dict):
            tags = tag_entry.get("tags") or []
            if any(str(t).strip().lower() == "disputed" for t in tags):
                is_disputed = True
                break

    description = None
    for desc in (cve_obj.get("descriptions") or []):
        if isinstance(desc, dict) and str(desc.get("lang", "")).lower() == "en":
            txt = str(desc.get("value") or "").strip()
            if txt:
                description = txt
                break

    metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), dict) else {}
    cvss_assessments = _extract_all_nvd_cvss_assessments(
        metrics_dict=metrics,
        cve_id=cve_id,
        fetched_at=fetched_at,
        last_modified=last_modified,
    )
    cvss_selection = select_preferred_cvss_assessment(cvss_assessments)
    selected = cvss_selection.get("selected")

    # Extract official weaknesses prioritizing Primary > Secondary; exclude NVD placeholders
    weaknesses = cve_obj.get("weaknesses") if isinstance(cve_obj.get("weaknesses"), list) else []
    sorted_weaknesses = sorted(
        [w for w in weaknesses if isinstance(w, dict)],
        key=lambda w: 0 if str(w.get("type", "")).lower() == "primary" else 1,
    )
    raw_cwe_vals: List[str] = []
    for w in sorted_weaknesses:
        for d in (w.get("description") or []):
            if isinstance(d, dict) and str(d.get("lang", "")).lower() == "en":
                raw_cwe_vals.append(str(d.get("value") or ""))
    cwe_ids, cwe_placeholders = _extract_valid_cwes_and_placeholders(raw_cwe_vals)

    refs: List[str] = []
    for r in (cve_obj.get("references") or []):
        if isinstance(r, dict):
            u = str(r.get("url") or "").strip()
            if u and u not in refs:
                refs.append(u)
                if len(refs) >= 25:
                    break

    ref_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    return {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "is_rejected": is_rejected,
        "is_disputed": is_disputed,
        "published_at": published_at,
        "last_modified": last_modified,
        "fetched_at": fetched_at,
        "description": description,
        "cvss_score": selected["cvss_score"] if selected else None,
        "cvss_vector": selected["cvss_vector"] if selected else None,
        "cvss_version": selected["cvss_version"] if selected else None,
        "cvss_severity": selected["cvss_severity"] if selected else None,
        "cvss_source": selected["cvss_source"] if selected else None,
        "cvss_source_type": selected["cvss_source_type"] if selected else None,
        "cvss_reference_url": selected["cvss_reference_url"] if selected else ref_url,
        "cvss_status": cvss_selection["cvss_status"],
        "cvss_assessments": cvss_assessments,
        "cvss_conflict_details": cvss_selection["conflict_details"],
        "cvss_has_internal_conflict": cvss_selection["has_internal_conflict"],
        "cvss_has_source_divergence": cvss_selection["has_source_divergence"],
        "cvss_source_divergence_details": cvss_selection["source_divergence_details"],
        "cwe_ids": cwe_ids,
        "cwe_id": cwe_ids[0] if cwe_ids else None,
        "nvd_cwe_placeholders": cwe_placeholders,
        "reference_links": refs,
        "source": "nist_nvd_v2",
        "provenance": {
            "source_name": "NIST NVD",
            "source_url": ref_url,
            "source_version": "NVD API v2.0",
            "source_record_id": cve_id,
            "source_published_at": published_at,
            "source_last_modified": last_modified,
            "fetched_at": fetched_at,
            "last_successful_sync": fetched_at,
            "verification_status": "REJECTED" if is_rejected else "VERIFIED",
        },
    }


def fetch_nvd_cve(cve_id: str, timeout: int = 15, max_retries: int = 2) -> Optional[Dict[str, Any]]:
    """
    Fetches authoritative CVE record from NIST NVD API v2.0.
    Strictly validates CVE ID before sending request and verifies returned ID match.
    Returns None if not found (404/empty), raises RuntimeError on transient HTTP errors.
    """
    clean_cve = str(cve_id or "").strip().upper()
    if not _is_valid_cve(clean_cve):
        return None

    api_key = get_nvd_api_key()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key

    last_err: Optional[Exception] = None
    for attempt in range(max(1, max_retries + 1)):
        _acquire_nvd_rate_slot(has_api_key=bool(api_key))
        try:
            resp = requests.get(
                NVD_API_V2_URL,
                params={"cveId": clean_cve},
                headers=headers,
                timeout=timeout,
            )
            if resp.status_code == 404:
                return None
            if resp.status_code in (403, 429, 503):
                last_err = RuntimeError(f"NVD API transient HTTP {resp.status_code} for {clean_cve}")
                if attempt < max_retries:
                    time.sleep(min(2.0 * (2 ** attempt), 10.0))
                    continue
                raise last_err
            resp.raise_for_status()

            payload = resp.json()
            vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
            if not isinstance(vulns, list) or not vulns:
                return None

            for item in vulns:
                cve_obj = item.get("cve") if isinstance(item, dict) else None
                if isinstance(cve_obj, dict) and str(cve_obj.get("id", "")).strip().upper() == clean_cve:
                    return parse_nvd_cve_item(cve_obj)
            return None
        except requests.RequestException as exc:
            last_err = exc
            if attempt < max_retries:
                time.sleep(min(1.5 * (2 ** attempt), 8.0))
                continue
            raise

    if last_err:
        raise last_err
    return None


# ==============================================================================
# 3. MITRE CVE Services API v5 Client (Official CVE Program / CNA / ADP)
# ==============================================================================
def parse_mitre_cve_record(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Parses CVE JSON 5.x record from MITRE CVE Services API (cveawg.mitre.org).
    Preserves ALL official CNA and ADP CVSS assessments verbatim without local math.
    """
    if not isinstance(payload, dict):
        return None
    fetched_at = _utc_now_iso()
    meta = payload.get("cveMetadata") if isinstance(payload.get("cveMetadata"), dict) else {}
    cve_id = str(meta.get("cveId") or "").strip().upper()
    if not _is_valid_cve(cve_id):
        return None

    state = str(meta.get("state") or "").strip().upper()
    is_rejected = state == "REJECTED"
    published_at = str(meta.get("datePublished") or "").strip() or None
    last_modified = str(meta.get("dateUpdated") or "").strip() or None
    assigner_org = str(meta.get("assignerShortName") or "CNA").strip()

    containers = payload.get("containers") if isinstance(payload.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adp_list = containers.get("adp") if isinstance(containers.get("adp"), list) else []

    typed_containers: List[Tuple[str, str, Dict[str, Any]]] = []
    if cna:
        cna_org = str(
            (cna.get("providerMetadata") or {}).get("shortName") or assigner_org
        ).strip()
        typed_containers.append(("CNA", cna_org, cna))
    for adp in adp_list:
        if isinstance(adp, dict):
            adp_org = str(
                (adp.get("providerMetadata") or {}).get("shortName")
                or adp.get("title")
                or "ADP"
            ).strip()
            typed_containers.append(("ADP", adp_org, adp))

    is_disputed = False
    for _, _, cont in typed_containers:
        tags = cont.get("tags") or []
        if any(str(t).strip().lower() == "disputed" for t in tags):
            is_disputed = True
            break

    description = None
    for _, _, cont in typed_containers:
        for d in (cont.get("descriptions") or []):
            if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en"):
                txt = str(d.get("value") or "").strip()
                if txt:
                    description = txt
                    break
        if description:
            break

    ref_url = f"https://www.cve.org/CVERecord?id={cve_id}"
    cvss_assessments: List[Dict[str, Any]] = []
    for role_type, org_name, cont in typed_containers:
        cont_updated = str((cont.get("providerMetadata") or {}).get("dateUpdated") or last_modified or "").strip() or None
        for m in (cont.get("metrics") or []):
            if not isinstance(m, dict):
                continue
            for key, ver_hint in (
                ("cvssV4_0", "4.0"),
                ("cvssV3_1", "3.1"),
                ("cvssV3_0", "3.0"),
                ("cvssV2_0", "2.0"),
            ):
                obj = m.get(key)
                if not isinstance(obj, dict):
                    continue
                validated = validate_published_cvss_assessment({
                    "cvss_score": obj.get("baseScore"),
                    "cvss_vector": obj.get("vectorString"),
                    "cvss_version": obj.get("version") or ver_hint,
                    "cvss_severity": obj.get("baseSeverity"),
                    "score_metric_type": "base",
                    "cvss_source": org_name,
                    "cvss_source_type": role_type,
                    "cvss_reference_url": ref_url,
                    "cvss_fetched_at": fetched_at,
                    "cvss_last_modified": cont_updated,
                })
                cvss_assessments.append(validated)

    cvss_selection = select_preferred_cvss_assessment(cvss_assessments)
    selected = cvss_selection.get("selected")

    raw_cwes: List[str] = []
    for _, _, cont in typed_containers:
        for pt in (cont.get("problemTypes") or []):
            if not isinstance(pt, dict):
                continue
            for desc in (pt.get("descriptions") or []):
                if not isinstance(desc, dict):
                    continue
                if desc.get("cweId"):
                    raw_cwes.append(str(desc["cweId"]))
                elif str(desc.get("type", "")).upper() == "CWE" and desc.get("description"):
                    m_cwe = re.search(r"\b(CWE-\d{1,5})\b", str(desc["description"]), re.IGNORECASE)
                    if m_cwe:
                        raw_cwes.append(m_cwe.group(1))
    cwe_ids, cwe_placeholders = _extract_valid_cwes_and_placeholders(raw_cwes)

    refs: List[str] = []
    for _, _, cont in typed_containers:
        for r in (cont.get("references") or []):
            if isinstance(r, dict):
                u = str(r.get("url") or "").strip()
                if u and u not in refs:
                    refs.append(u)
                    if len(refs) >= 25:
                        break

    return {
        "cve_id": cve_id,
        "vuln_status": state or None,
        "is_rejected": is_rejected,
        "is_disputed": is_disputed,
        "published_at": published_at,
        "last_modified": last_modified,
        "fetched_at": fetched_at,
        "description": description,
        "cvss_score": selected["cvss_score"] if selected else None,
        "cvss_vector": selected["cvss_vector"] if selected else None,
        "cvss_version": selected["cvss_version"] if selected else None,
        "cvss_severity": selected["cvss_severity"] if selected else None,
        "cvss_source": selected["cvss_source"] if selected else None,
        "cvss_source_type": selected["cvss_source_type"] if selected else None,
        "cvss_reference_url": ref_url,
        "cvss_status": cvss_selection["cvss_status"],
        "cvss_assessments": cvss_assessments,
        "cvss_conflict_details": cvss_selection["conflict_details"],
        "cvss_has_internal_conflict": cvss_selection["has_internal_conflict"],
        "cvss_has_source_divergence": cvss_selection["has_source_divergence"],
        "cvss_source_divergence_details": cvss_selection["source_divergence_details"],
        "cwe_ids": cwe_ids,
        "cwe_id": cwe_ids[0] if cwe_ids else None,
        "nvd_cwe_placeholders": cwe_placeholders,
        "reference_links": refs,
        "source": "mitre_cve_v5",
        "provenance": {
            "source_name": "MITRE CVE Program",
            "source_url": ref_url,
            "source_version": "CVE JSON 5.x",
            "source_record_id": cve_id,
            "source_published_at": published_at,
            "source_last_modified": last_modified,
            "fetched_at": fetched_at,
            "last_successful_sync": fetched_at,
            "verification_status": "REJECTED" if is_rejected else "VERIFIED",
        },
    }


def fetch_mitre_cve(cve_id: str, timeout: int = 12) -> Optional[Dict[str, Any]]:
    """Fetches CVE JSON 5.x record from official MITRE CVE Services API."""
    clean_cve = str(cve_id or "").strip().upper()
    if not _is_valid_cve(clean_cve):
        return None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    resp = requests.get(f"{MITRE_CVE_API_URL}/{clean_cve}", headers=headers, timeout=timeout)
    if resp.status_code == 404:
        return None
    if resp.status_code in (429, 503):
        raise RuntimeError(f"MITRE CVE API transient HTTP {resp.status_code} for {clean_cve}")
    resp.raise_for_status()
    parsed = parse_mitre_cve_record(resp.json())
    if parsed and parsed.get("cve_id") != clean_cve:
        raise ValueError(
            f"MITRE CVE ID mismatch: requested {clean_cve}, received {parsed.get('cve_id')}"
        )
    return parsed


# ==============================================================================
# 4. FIRST.org EPSS API v1 Batch Client
# ==============================================================================
def fetch_epss_batch(cve_ids: List[str], timeout: int = 15) -> Dict[str, Dict[str, Any]]:
    """
    Batch queries FIRST.org EPSS API for up to 80 CVEs per HTTP GET request.
    Returns mapping:
      cve_id -> {
          "epss_score": float,
          "epss_percentile": float,
          "epss_date": str,
          "fetched_at": str,
          "source_version": str,
          "source_url": str,
      }
    CVEs without an official FIRST EPSS score are omitted (never fabricated as 0.0).
    """
    clean_cves: List[str] = []
    for c in cve_ids:
        cu = str(c or "").strip().upper()
        if _is_valid_cve(cu) and cu not in clean_cves:
            clean_cves.append(cu)

    results: Dict[str, Dict[str, Any]] = {}
    if not clean_cves:
        return results

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    chunk_size = 80
    for i in range(0, len(clean_cves), chunk_size):
        chunk = clean_cves[i : i + chunk_size]
        fetched_at = _utc_now_iso()
        resp = requests.get(
            FIRST_EPSS_API_URL,
            params={"cve": ",".join(chunk)},
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code in (429, 503):
            raise RuntimeError(f"FIRST EPSS API transient HTTP {resp.status_code}")
        resp.raise_for_status()
        payload = resp.json()
        source_version = str(payload.get("version") or "1.0").strip() if isinstance(payload, dict) else "1.0"
        data_rows = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data_rows, list):
            continue
        for row in data_rows:
            if not isinstance(row, dict):
                continue
            cid = str(row.get("cve") or "").strip().upper()
            if not _is_valid_cve(cid) or cid not in chunk:
                continue
            try:
                epss_val = round(float(row["epss"]), 5)
                perc_val = round(float(row["percentile"]), 5)
            except (KeyError, TypeError, ValueError):
                continue
            if not (0.0 <= epss_val <= 1.0 and 0.0 <= perc_val <= 1.0):
                continue
            epss_date = str(row.get("date") or "").strip()[:30] or None
            if epss_date and not _ISO_DATE_RE.match(epss_date):
                epss_date = epss_date[:10]
            results[cid] = {
                "epss_score": epss_val,
                "epss_percentile": perc_val,
                "epss_date": epss_date,
                "fetched_at": fetched_at,
                "source_version": source_version,
                "source_url": f"{FIRST_EPSS_API_URL}?cve={cid}",
            }
        if i + chunk_size < len(clean_cves):
            time.sleep(0.1)

    return results


# ==============================================================================
# 5. MITRE CWE REST API v1 Client (Dynamic Weakness Lookup — No Forced OWASP)
# ==============================================================================
def fetch_mitre_cwe_version(
    timeout: int = 12,
    session: Optional[requests.Session] = None,
) -> Optional[Dict[str, Any]]:
    """Queries official MITRE CWE REST API `/api/v1/cwe/version` for release info."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    resp = resilient_get(
        f"{MITRE_CWE_API_BASE_URL}/version",
        headers=headers,
        timeout=timeout,
        session=session,
    )
    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, dict):
        return None
    return {
        "content_version": str(payload.get("ContentVersion") or "").strip() or None,
        "content_date": str(payload.get("ContentDate") or "").strip() or None,
        "total_weaknesses": payload.get("TotalWeaknesses"),
        "total_categories": payload.get("TotalCategories"),
        "total_views": payload.get("TotalViews"),
        "source_url": f"{MITRE_CWE_API_BASE_URL}/version",
        "fetched_at": _utc_now_iso(),
    }


def fetch_mitre_cwe(
    cwe_id: str,
    timeout: int = 12,
    session: Optional[requests.Session] = None,
) -> Optional[Dict[str, Any]]:
    """
    Fetches official MITRE CWE weakness (or category) metadata including Status
    and MappingNotes.Usage from MITRE CWE REST API v1.
    Never performs parent-child OWASP inference.
    """
    norm_cwe = normalize_cwe_id(cwe_id)
    if not norm_cwe:
        return None
    cwe_num = int(norm_cwe.split("-")[1])
    fetched_at = _utc_now_iso()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

    resp = resilient_get(
        f"{MITRE_CWE_API_URL}/{cwe_num}",
        headers=headers,
        timeout=timeout,
        session=session,
    )
    if resp.status_code == 404:
        # Check whether it is a MITRE CWE Category (e.g., CWE-16)
        cat_resp = resilient_get(
            f"{MITRE_CWE_API_BASE_URL}/category/{cwe_num}",
            headers=headers,
            timeout=timeout,
            session=session,
        )
        if cat_resp.status_code == 404:
            return None
        cat_resp.raise_for_status()
        cat_payload = cat_resp.json()
        cats = cat_payload.get("Categories") if isinstance(cat_payload, dict) else None
        if not isinstance(cats, list) or not cats:
            return None
        c = cats[0]
        mapping_notes = c.get("MappingNotes") or {}
        return {
            "cwe_id": norm_cwe,
            "name": str(c.get("Name") or norm_cwe).strip()[:500],
            "description": str(c.get("Summary") or "").strip() or None,
            "abstraction": "Category",
            "status": str(c.get("Status") or "").strip()[:50] or None,
            "mapping_usage": str(mapping_notes.get("Usage") or "Prohibited").strip()[:50],
            "mapping_rationale": str(mapping_notes.get("Rationale") or "").strip() or None,
            "remediation": None,
            "parent_cwe_ids": [],
            "source_url": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
            "fetched_at": fetched_at,
        }

    resp.raise_for_status()
    payload = resp.json()
    weaknesses = payload.get("Weaknesses") if isinstance(payload, dict) else None
    if not isinstance(weaknesses, list) or not weaknesses:
        return None

    w = weaknesses[0]
    if not isinstance(w, dict):
        return None

    parents: List[str] = []
    for rel in (w.get("RelatedWeaknesses") or []):
        if isinstance(rel, dict) and str(rel.get("Nature", "")).lower() == "childof":
            pid = rel.get("CweID")
            if pid and str(pid).isdigit():
                p_norm = f"CWE-{int(pid)}"
                if p_norm not in parents:
                    parents.append(p_norm)

    mitigations: List[str] = []
    for mit in (w.get("PotentialMitigations") or []):
        if isinstance(mit, dict):
            desc = str(mit.get("Description") or "").strip()
            if desc:
                mitigations.append(desc)
                if len(mitigations) >= 2:
                    break

    mapping_notes = w.get("MappingNotes") or {}
    return {
        "cwe_id": norm_cwe,
        "name": str(w.get("Name") or norm_cwe).strip()[:500],
        "description": str(w.get("Description") or "").strip() or None,
        "abstraction": str(w.get("Abstraction") or "").strip()[:50] or None,
        "status": str(w.get("Status") or "").strip()[:50] or None,
        "mapping_usage": str(mapping_notes.get("Usage") or "").strip()[:50] or None,
        "mapping_rationale": str(mapping_notes.get("Rationale") or "").strip() or None,
        "remediation": " ".join(mitigations) if mitigations else None,
        "parent_cwe_ids": parents,
        "source_url": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
        "fetched_at": fetched_at,
    }
