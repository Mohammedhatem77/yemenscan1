"""
Shared Nuclei Core Utilities and Constants for YemenScan.

This module provides common models, path constants, origin normalization,
JSON output parsers, and execution provenance definitions shared between:
- Sequential Scanning (core/stage3_vulnerabilities.py)
- Independent Standalone Scanning (core/nuclei_standalone.py)
- Template Management & Indexing (core/template_updater.py)

Maintains strict provenance, classification truth, and zero duplicate logic.
"""

import ipaddress
import os
import json
from urllib.parse import urlparse
from typing import List, Dict, Any, Tuple, Optional, Set
import yaml

from core.cvss_validator import normalize_nuclei_severity, validate_scanner_published_cvss
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NUCLEI_TEMPLATES_DIR = os.path.join(BASE_DIR, "nuclei_templates")
NUCLEI_TEMPLATES_OFFICIAL_DIR = os.path.join(BASE_DIR, "nuclei_templates_official")
NUCLEI_RUNTIME_TEMPLATES_DIR = os.path.join(BASE_DIR, "nuclei_runtime_templates")
NUCLEI_RUNTIME_MANIFEST_PATH = os.path.join(BASE_DIR, "nuclei_runtime_manifest.json")

# Versioned Immutable Snapshot Storage Structure
NUCLEI_STORAGE_DIR = os.path.join(BASE_DIR, "storage", "nuclei")
NUCLEI_VERSIONS_DIR = os.path.join(NUCLEI_STORAGE_DIR, "versions")
NUCLEI_STAGING_DIR = os.path.join(NUCLEI_STORAGE_DIR, "staging")
NUCLEI_OFFICIAL_REPO_URL = "https://github.com/projectdiscovery/nuclei-templates.git"

# Pinned Container Image and Versioning Identifiers
NUCLEI_DOCKER_IMAGE = "projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
NUCLEI_ENGINE_VERSION = "v3.11.1"
NUCLEI_ENGINE_DIGEST = "sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
NUCLEI_TEMPLATES_VERSION = "v10.5.1"
NUCLEI_TEMPLATES_COMMIT = "79fb682760ab3d5b0e22afbb44709353cbebf023"
NUCLEI_TEMPLATES_CHECKSUM = "8a8a34ea672e2ee3674092112e5e6934309fc9aa"

# Hardened Headless Browser Execution Defaults (Phase 7.2.1)
NUCLEI_HEADLESS_SECCOMP_PROFILE = os.path.join(BASE_DIR, "core", "security", "nuclei_headless_seccomp.json")
NUCLEI_HEADLESS_BROWSER_PATH = "/usr/bin/chromium"
NUCLEI_HEADLESS_UID_GID = "65534:65534"
NUCLEI_HEADLESS_SHM_SIZE = "1g"
NUCLEI_HEADLESS_MIN_SHM_BYTES = 512 * 1024 * 1024
NUCLEI_HEADLESS_TMPFS_SPEC = "/tmp:rw,nosuid,nodev,noexec,size=512m"
NUCLEI_HEADLESS_MEMORY_LIMIT = "1536m"
NUCLEI_HEADLESS_PIDS_LIMIT = 256
NUCLEI_HEADLESS_CDP_HOST = "127.0.0.1"
NUCLEI_HEADLESS_CDP_PORT = 9222

# Safe default CLI flags for Nuclei
NUCLEI_SAFE_FLAGS: List[str] = [
    "-severity", "medium,high,critical",
    "-pt", "http",
    "-etags", "dos,fuzz,bruteforce,intrusive,local",
    "-dut",
    "-ni",
    "-lna",
    "-iv", "4",
    "-irr",
    "-rl", "10",
    "-c", "5",
    "-bs", "5",
    "-timeout", "5",
    "-retries", "0",
    "-duc",
    "-nc",
    "-silent"
]


def normalize_target_origin(url_str: str) -> Optional[str]:
    """
    Normalizes an HTTP/HTTPS URL into its canonical base origin (scheme://hostname[:port]).
    - Strips whitespace.
    - Lowers scheme and hostname.
    - Strips trailing dots from hostname.
    - Omits default ports (80 for http, 443 for https).
    - Omits paths, query parameters, fragments, userinfo.
    Returns None if invalid.
    """
    if not url_str or not isinstance(url_str, str):
        return None
    raw = url_str.strip()
    if "://" in raw:
        proto = raw.split("://", 1)[0].lower()
        if proto not in ("http", "https"):
            return None
    else:
        try:
            ipaddress.ip_address(raw)
            raw = f"http://[{raw}]" if ":" in raw else f"http://{raw}"
        except ValueError:
            raw = f"http://{raw}"
    try:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "http").lower()
        if scheme not in ("http", "https"):
            return None
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return None
        fmt_host = f"[{hostname}]" if ":" in hostname else hostname
        port = parsed.port
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) or port is None:
            return f"{scheme}://{fmt_host}"
        if port is not None:
            return f"{scheme}://{fmt_host}:{port}"
        return f"{scheme}://{fmt_host}"
    except Exception:
        return None


def normalize_matched_url(matched_url: str) -> str:
    """
    Normalizes a matched URL for deduplication while preserving path/query if present.
    """
    if not matched_url:
        return ""
    try:
        parsed = urlparse(matched_url.strip())
        origin = normalize_target_origin(matched_url)
        if not origin:
            return matched_url.strip()
        path = parsed.path.rstrip("/")
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{origin}{path}{query}"
    except Exception:
        return matched_url.strip()


def parse_nuclei_json_output(
    nuclei_raw_file: str,
    valid_target_origins: Optional[Set[str]] = None
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Parses findings output generated by Nuclei into structured Python dictionaries line-by-line.
    Enforces strict provenance, deduplication on (template_id, norm_url, matcher_name),
    classification truth (CVE/CWE/CVSS strictly from info.classification),
    and exact count invariants: raw_count == valid_count + invalid_count + duplicate_count + out_of_scope_count.
    """
    findings: List[Dict[str, Any]] = []
    counts = {
        "raw_count": 0,
        "valid_count": 0,
        "invalid_count": 0,
        "duplicate_count": 0,
        "out_of_scope_count": 0
    }

    if not os.path.exists(nuclei_raw_file) or os.path.getsize(nuclei_raw_file) == 0:
        return findings, counts

    seen_keys: Set[Tuple[str, str, str]] = set()

    with open(nuclei_raw_file, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue

            counts["raw_count"] += 1

            try:
                record = json.loads(line_str)
            except Exception:
                counts["invalid_count"] += 1
                continue

            if not isinstance(record, dict):
                counts["invalid_count"] += 1
                continue

            template_id = record.get("template-id") or record.get("template_id")
            info = record.get("info")
            matched_at = record.get("matched-at") or record.get("matched_at") or record.get("host")

            if not template_id or not isinstance(info, dict) or not matched_at:
                counts["invalid_count"] += 1
                continue

            template_id = str(template_id).strip()
            matched_at_str = str(matched_at).strip()

            # Strict Provenance Verification
            matched_origin = normalize_target_origin(matched_at_str)
            if not matched_origin:
                counts["invalid_count"] += 1
                continue

            if valid_target_origins is not None and matched_origin not in valid_target_origins:
                counts["out_of_scope_count"] += 1
                continue

            # Deduplication
            matcher_name = str(record.get("matcher-name") or record.get("matcher_name") or "").strip()
            norm_url = normalize_matched_url(matched_at_str)
            dedup_key = (template_id, norm_url, matcher_name)
            if dedup_key in seen_keys:
                counts["duplicate_count"] += 1
                continue
            seen_keys.add(dedup_key)

            # Classification Truth (strictly from info.classification)
            # Note: Scanner-embedded CVSS/EPSS values are preserved strictly as
            # non-authoritative scanner metadata (`scanner_cvss_*`, `scanner_epss_*`).
            # Authoritative CVSS/EPSS come exclusively from NIST NVD, MITRE CVE, and FIRST EPSS.
            classification = info.get("classification")
            cve_id = None
            cve_ids: List[str] = []
            cwe_id = None
            cwe_ids: List[str] = []
            scanner_cvss_score = None
            scanner_cvss_vector = None
            scanner_epss_score = None
            scanner_epss_percentile = None

            if isinstance(classification, dict):
                raw_cve = classification.get("cve-id") or classification.get("cve_id")
                if isinstance(raw_cve, list):
                    cve_ids = [str(c).strip().upper() for c in raw_cve if str(c).strip()]
                elif isinstance(raw_cve, str) and raw_cve.strip():
                    cve_ids = [c.strip().upper() for c in raw_cve.split(",") if c.strip()]
                cve_id = cve_ids[0] if cve_ids else None

                raw_cwe = classification.get("cwe-id") or classification.get("cwe_id")
                if isinstance(raw_cwe, list):
                    cwe_ids = [str(c).strip().upper() for c in raw_cwe if str(c).strip()]
                elif isinstance(raw_cwe, str) and raw_cwe.strip():
                    cwe_ids = [c.strip().upper() for c in raw_cwe.split(",") if c.strip()]
                cwe_id = cwe_ids[0] if cwe_ids else None

                raw_score = (
                    classification.get("cvss-score")
                    if classification.get("cvss-score") is not None
                    else classification.get("cvss_score")
                )
                if raw_score is not None and not isinstance(raw_score, bool):
                    try:
                        scanner_cvss_score = float(raw_score)
                    except (ValueError, TypeError):
                        scanner_cvss_score = None

                raw_metrics = (
                    classification.get("cvss-metrics")
                    or classification.get("cvss_metrics")
                    or classification.get("cvss-vector")
                    or classification.get("cvss_vector")
                )
                if isinstance(raw_metrics, str) and raw_metrics.strip():
                    scanner_cvss_vector = raw_metrics.strip()

                raw_epss = classification.get("epss-score") or classification.get("epss_score")
                if raw_epss is not None:
                    try:
                        scanner_epss_score = float(raw_epss)
                    except (ValueError, TypeError):
                        scanner_epss_score = None

                raw_perc = classification.get("epss-percentile") or classification.get("epss_percentile")
                if raw_perc is not None:
                    try:
                        scanner_epss_percentile = float(raw_perc)
                    except (ValueError, TypeError):
                        scanner_epss_percentile = None

            raw_refs = info.get("reference") or info.get("references")
            ref_list: List[str] = []
            if isinstance(raw_refs, list):
                ref_list = [str(r).strip() for r in raw_refs if str(r).strip()]
            elif isinstance(raw_refs, str) and raw_refs.strip():
                ref_list = [raw_refs.strip()]

            severity = normalize_nuclei_severity(info.get("severity"))
            title = str(info.get("name") or template_id).strip()
            description = str(info.get("description", "")).strip()
            remediation = str(info.get("remediation", "")).strip()
            tags = info.get("tags", [])
            tags_list = tags if isinstance(tags, list) else [str(t).strip() for t in str(tags).split(",") if str(t).strip()]

            template_path = record.get("template-path") or record.get("template_path")
            tpl_cvss_check = validate_scanner_published_cvss(
                scanner_cvss_score,
                scanner_cvss_vector,
                template_id=template_id,
                template_path=template_path,
                template_source="official-nuclei-templates",
                template_version=NUCLEI_TEMPLATES_VERSION,
                templates_commit=NUCLEI_TEMPLATES_COMMIT,
                template_signed=True,
                scanner_severity=severity,
                source="nuclei",
            )

            item = {
                "id": template_id,
                "template_id": template_id,
                "template_path": template_path,
                "template_version": NUCLEI_TEMPLATES_VERSION,
                "title": title,
                "name": title,
                "severity": severity,
                "scanner_severity": severity,
                "source_severity": severity,
                "url": matched_at_str,
                "matched_at": matched_at_str,
                "matcher_name": record.get("matcher-name") or record.get("matcher_name"),
                "extracted_results": record.get("extracted-results") or record.get("extracted_results"),
                "curl_command": record.get("curl-command") or record.get("curl_command"),
                "request": record.get("request"),
                "response": record.get("response"),
                "description": description or f"تم اكتشاف مطابقة للقالب {template_id} على الهدف.",
                "remediation": remediation or "مراجعة إعدادات الأمان وتطبيق التحديثات الموصى بها.",
                "tags": tags_list,
                "references": ref_list,
                "finding_status": "scanner_match",
                "source": "nuclei",
                "template_source": "official-nuclei-templates",
                "templates_version": NUCLEI_TEMPLATES_VERSION,
                "templates_commit": NUCLEI_TEMPLATES_COMMIT,
                "template_signed": True,
                "cve_id": cve_id,
                "cve_ids": cve_ids,
                "cwe_id": cwe_id,
                "cwe_ids": cwe_ids,
                "scanner_cvss_score": tpl_cvss_check["scanner_cvss_score"],
                "scanner_cvss_vector": tpl_cvss_check["scanner_cvss_vector"],
                "scanner_cvss_version": tpl_cvss_check["scanner_cvss_version"],
                "scanner_cvss_source": tpl_cvss_check["scanner_cvss_source"],
                "scanner_cvss_reference_url": tpl_cvss_check["scanner_cvss_reference_url"],
                "scanner_cvss_trusted": tpl_cvss_check["scanner_cvss_trusted"],
                "scanner_cvss_display_eligible": tpl_cvss_check["scanner_cvss_display_eligible"],
                "scanner_cvss_validation_status": tpl_cvss_check["scanner_cvss_validation_status"],
                "scanner_epss_score": scanner_epss_score,
                "scanner_epss_percentile": scanner_epss_percentile,
            }
            findings.append(item)
            counts["valid_count"] += 1
            print(f"[{severity}] {title} -> {matched_at_str}", flush=True)

    return findings, counts


def write_nuclei_template_manifest(session_dir: str) -> Dict[str, Any]:
    """Writes the official immutable template & execution manifest for auditability."""
    manifest = {
        "templates_path": "/opt/nuclei-templates",
        "templates_version": NUCLEI_TEMPLATES_VERSION,
        "templates_commit": NUCLEI_TEMPLATES_COMMIT,
        "templates_tree_checksum": NUCLEI_TEMPLATES_CHECKSUM,
        "signature_verification": "enforced_dut",
        "protocol_scope": ["http"],
        "severities": ["medium", "high", "critical"],
        "excluded_tags": ["dos", "fuzz", "bruteforce", "intrusive", "local"],
        "flags": list(NUCLEI_SAFE_FLAGS),
        "selection_strategy": "adaptive",
        "load_protection": "preventive_controls",
        "preventive_load_controls": True,
        "execution_model": "official_docker_only",
        "docker_image": NUCLEI_DOCKER_IMAGE,
        "engine_version": NUCLEI_ENGINE_VERSION
    }
    manifest_path = os.path.join(session_dir, "nuclei_template_manifest.json")
    try:
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
    return manifest


def get_nuclei_templates_info() -> List[Dict[str, Any]]:
    """Returns metadata for all available Nuclei templates in the library."""
    templates = []
    if not os.path.exists(NUCLEI_TEMPLATES_DIR):
        return templates

    for root, _, files in os.walk(NUCLEI_TEMPLATES_DIR):
        for f in files:
            if f.endswith((".yaml", ".yml")):
                fp = os.path.join(root, f)
                try:
                    with open(fp, "r", encoding="utf-8") as yf:
                        data = yaml.safe_load(yf)
                        if isinstance(data, dict):
                            info = data.get("info", {})
                            rel_category = os.path.basename(root)
                            templates.append({
                                "id": data.get("id", f),
                                "name": info.get("name", f),
                                "severity": normalize_nuclei_severity(info.get("severity")),
                                "author": info.get("author", "YemenScan"),
                                "description": info.get("description", ""),
                                "category": rel_category,
                                "path": os.path.relpath(fp, NUCLEI_TEMPLATES_DIR)
                            })
                except Exception:
                    pass
    return templates
