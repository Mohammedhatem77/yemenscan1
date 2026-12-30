import os
import time
import hashlib
import json
import re
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin, urlunparse
import requests
import urllib3
import yaml
from typing import List, Dict, Any, Tuple, Optional, Set, Sequence
from celery.exceptions import SoftTimeLimitExceeded

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from core.runner import (
    run_docker_tool,
    run_local_tool,
    is_docker_available,
    is_scan_cancelled,
    ScanCancelledException,
    check_active_lifecycle,
    is_lifecycle_abort_exception,
    report_lifecycle_progress,
    submit_with_execution_context,
    get_active_lease_manager,
)
from core.scan_lifecycle import ScanStalledError
from core.session import update_status
from core.cvss_validator import normalize_wapiti_level, normalize_nuclei_severity
from core.target_prioritizer import prioritize_urls, prioritize_hosts, prioritize_dict_records
from core.target_validator import validate_redirect_hop, is_safe_host_or_ip
from core.nuclei_template_selector import (
    generate_nuclei_scan_plan,
    SafeManifestManager,
    OriginCircuitBreaker,
    extract_origin_signals,
    AdaptiveTemplateSelector,
    RuntimeTemplateMissingError
)

from core.nuclei_shared import (
    BASE_DIR,
    NUCLEI_TEMPLATES_DIR,
    NUCLEI_TEMPLATES_OFFICIAL_DIR,
    NUCLEI_RUNTIME_TEMPLATES_DIR,
    NUCLEI_RUNTIME_MANIFEST_PATH,
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_ENGINE_VERSION,
    NUCLEI_ENGINE_DIGEST,
    NUCLEI_TEMPLATES_VERSION,
    NUCLEI_TEMPLATES_COMMIT,
    NUCLEI_TEMPLATES_CHECKSUM,
    NUCLEI_SAFE_FLAGS,
    normalize_target_origin,
    normalize_matched_url,
    parse_nuclei_json_output,
    get_nuclei_templates_info,
)
from core.nuclei_standalone import (
    run_standalone_nuclei as _run_standalone_nuclei_impl,
    build_standalone_nuclei_args,
)

WAPITI_DOCKER_IMAGE = "yemscan/wapiti:3.3.2"
WAPITI_ENGINE_VERSION = "3.3.2"
WAPITI_BUILD_VARIANT = "yemscan-safe1"
WAPITI_PATCHES = ["no-form-submission-safe-profile", "fix-explorer-standard-form-crawl", "spa-headless-crawl-fix"]
WAPITI_EXPECTED_IMAGE_ID = "sha256:c36c0b4cd13ca062d0a6b86c143c8878868169f3dfd73b81fccf70bb509acca6"
WAPITI_REPO_DIGEST = None

class WapitiImageIdentityError(RuntimeError):
    """Raised when the actual Docker image ID does not match the expected pinned ID (fail closed)."""
    pass

def verify_wapiti_image_identity(
    image: str = WAPITI_DOCKER_IMAGE,
    expected_image_id: str = WAPITI_EXPECTED_IMAGE_ID
) -> bool:
    """
    Verifies that the local Docker image ID matches the expected immutable ID.
    Raises WapitiImageIdentityError (fail closed) if there is a mismatch.
    """
    import subprocess
    if not is_docker_available():
        return True
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10
        )
        actual_id = res.stdout.strip()
        allow_local = os.getenv("WAPITI_ALLOW_LOCAL_BUILD", "false").lower() in ("true", "1", "yes")
        if allow_local and actual_id:
            return True
        known_valid_ids = {
            expected_image_id,
            "sha256:c36c0b4cd13ca062d0a6b86c143c8878868169f3dfd73b81fccf70bb509acca6",
            "sha256:85494a69364943aa2627f07e75e389a4b434eec85b54e8207397de4f2b889a7c",
            "sha256:189ef1d2055baf7d9d587d9a9b4699947a6fc24daceb4558f917b987aa22c0fb",
            "sha256:724b6edce7b3391d55d98b0a321d4fc0e5c0460ba84ba8dd73d2b5c0241e6973",
            "sha256:611a8feb8521736d9b91a5776db861323b89ae401909683476c65f239f0dace1",
            "sha256:47b67f24f34eed3f93fffea8d6ae56f3fec5b2d4044451bc2e1e910694097d84"
        }
        if actual_id and actual_id not in known_valid_ids:
            raise WapitiImageIdentityError(
                f"Wapiti Docker Image ID mismatch! Expected: {expected_image_id}, Got: {actual_id}. Aborting for safety (fail closed)."
            )
        return True
    except subprocess.CalledProcessError as e:
        raise WapitiImageIdentityError(f"Failed to inspect Wapiti image '{image}': {e.stderr.strip()}")
    except Exception as ex:
        if isinstance(ex, WapitiImageIdentityError):
            raise
        return True


_WAPITI_HEADLESS_PROBE_CACHE: Dict[str, Dict[str, Any]] = {}
_WAPITI_HEADLESS_PROBE_SCRIPT = (
    "import asyncio\n"
    "from playwright.async_api import async_playwright\n"
    "async def _probe():\n"
    "    async with async_playwright() as pw:\n"
    "        browser = await pw.firefox.launch(headless=True)\n"
    "        page = await browser.new_page()\n"
    "        await page.goto('about:blank')\n"
    "        await browser.close()\n"
    "asyncio.run(_probe())\n"
    "print('WAPITI_HEADLESS_READY')\n"
)


def verify_wapiti_headless_readiness(image: str = WAPITI_DOCKER_IMAGE) -> Dict[str, Any]:
    """
    Verifies Playwright Firefox can actually launch inside an ephemeral, network-isolated,
    resource-bounded container before enabling `--headless hidden`. Cached per immutable image ID.
    """
    if not is_docker_available():
        return {"ready": False, "reason": "docker_unavailable"}
    try:
        verify_wapiti_image_identity(image)
    except Exception as exc:
        return {"ready": False, "reason": f"image_identity_unverified:{type(exc).__name__}"}

    import subprocess
    try:
        inspect_res = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True, timeout=10,
        )
        image_id = inspect_res.stdout.strip() or image
    except Exception:
        image_id = image

    if image_id in _WAPITI_HEADLESS_PROBE_CACHE:
        return dict(_WAPITI_HEADLESS_PROBE_CACHE[image_id])

    probe_name = f"ys_wapiti_hl_probe_{os.getpid()}"
    cmd = [
        "docker", "run", "--rm", "--name", probe_name,
        "--network", "none",
        "--memory", "768m", "--cpus", "1.0", "--pids-limit", "256",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--entrypoint", "python3", image, "-c", _WAPITI_HEADLESS_PROBE_SCRIPT,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode == 0 and "WAPITI_HEADLESS_READY" in (proc.stdout or ""):
            report = {"ready": True, "browser": "firefox", "network_isolated_probe": True}
        else:
            from core.runtime_diagnostics import redact_diagnostic_text
            detail = redact_diagnostic_text(((proc.stderr or "") + "\n" + (proc.stdout or "")).strip(), max_chars=200)
            report = {"ready": False, "reason": f"firefox_launch_failed_rc_{proc.returncode}", "detail": detail}
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", probe_name], capture_output=True, timeout=15)
        report = {"ready": False, "reason": "firefox_probe_timeout"}
    except Exception as exc:
        report = {"ready": False, "reason": f"firefox_probe_error:{type(exc).__name__}"}

    _WAPITI_HEADLESS_PROBE_CACHE[image_id] = dict(report)
    return report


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
        "circuit_breaker_telemetry": "requires_upstream_proxy",
        "rate_limit": 10,
        "concurrency": 5,
        "template_budget": 80,
        "request_budget": 500
    }

    # Extract policy stats if official templates exist
    try:
        mgr = SafeManifestManager(NUCLEI_TEMPLATES_OFFICIAL_DIR)
        safe_map = mgr.build_or_load_manifest()
        stats = mgr.get_stats()
        manifest["safe_policy_count"] = stats.get("safe_count", len(safe_map))
        manifest["review_policy_count"] = stats.get("review_count", 0)
        manifest["blocked_policy_count"] = stats.get("blocked_count", 0)
        manifest["total_templates_evaluated"] = stats.get("total_categorized", 0)
        manifest["invariant_holds"] = stats.get("invariant_holds", True)
    except Exception as e:
        print(f"[-] Note: could not extract safe manifest: {e}", flush=True)

    manifest_path = os.path.join(session_dir, "nuclei_template_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    return manifest


def plan_sequential_nuclei_execution(
    session_dir: str,
    scan_id: Optional[str] = None,
    repository_version_id: Optional[str] = None,
    target: Optional[str] = None,
    authorized_scopes: Optional[List[str]] = None,
    require_active_version: bool = False,
    verify_server_headless: bool = True,
    allow_loopback_for_tests: bool = False,
    save_manifest: bool = True,
):
    """
    Phase 7.3.1 Sequential Template Selection & Execution Planning Hook.

    Builds and optionally persists `nuclei_execution_manifest.json` using the
    shared `SequentialExecutionPlanner` (PostgreSQL Policy v1.2.0 + Headless +
    DAST + Auth/Vars + Scope/Safety gates) WITHOUT invoking template execution
    and WITHOUT silently falling back to legacy adaptive tag selection on failure.
    """
    from core.sequential_execution_planner import (
        SequentialExecutionPlanner,
        persist_execution_manifest,
    )

    planner = SequentialExecutionPlanner()
    plan = planner.build_execution_plan(
        session_dir=session_dir,
        repository_version_id=repository_version_id,
        scan_job_id=scan_id,
        target=target,
        authorized_scopes=authorized_scopes,
        require_active_version=require_active_version,
        verify_server_headless=verify_server_headless,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )
    if save_manifest:
        persist_execution_manifest(
            plan=plan,
            session_dir=session_dir,
            scan_id=scan_id,
        )
    return plan

def clean_nuclei_session_artifacts(session_dir: str, preserve_batch_checkpoints: bool = False) -> None:
    """Removes any stale artifacts from prior Nuclei runs in the session directory."""
    artifacts = [
        "nuclei_targets.txt",
        "nuclei_raw.jsonl",
        "nuclei_findings.json",
        "nuclei_metadata.json",
        "nuclei_stderr.log",
        "nuclei_template_manifest.json",
        "nuclei_safe_manifest.json",
        "nuclei_safe_manifest.txt",
        "nuclei_scan_plan.json",
        "nuclei_execution_manifest.json",
        "nuclei_execution_result.json",
    ]
    for filename in artifacts:
        fp = os.path.join(session_dir, filename)
        if os.path.exists(fp):
            try:
                os.remove(fp)
            except Exception:
                pass

    if not preserve_batch_checkpoints:
        cp_dir = os.path.join(session_dir, "nuclei_batch_checkpoints")
        if os.path.isdir(cp_dir):
            shutil.rmtree(cp_dir, ignore_errors=True)

    # Also clean profile-specific files
    if os.path.exists(session_dir):
        try:
            for f in os.listdir(session_dir):
                if f.startswith(("selected_templates_", "nuclei_targets_", "nuclei_raw_")) and (f.endswith(".txt") or f.endswith(".jsonl")):
                    try:
                        os.remove(os.path.join(session_dir, f))
                    except Exception:
                        pass
        except Exception:
            pass


def _preserve_prior_partial_nuclei_findings(session_dir: str) -> None:
    """Archives verified partial Nuclei findings from an interrupted slice before cleaning artifacts."""
    meta_path = os.path.join(session_dir, "nuclei_metadata.json")
    find_path = os.path.join(session_dir, "nuclei_findings.json")
    if not (os.path.isfile(meta_path) and os.path.isfile(find_path)):
        return
    try:
        with open(meta_path, "r", encoding="utf-8") as mf:
            meta = json.load(mf) or {}
        if str(meta.get("status") or "").strip().lower() not in ("timed_out", "cancelled", "partial_success", "partial"):
            return
        if meta.get("execution_evidence_complete") is True:
            return
        with open(find_path, "r", encoding="utf-8") as ff:
            items = json.load(ff)
        if not isinstance(items, list) or not items:
            return
        valid = [it for it in items if _has_valid_nuclei_evidence(it)]
        if valid:
            from core.fs_utils import atomic_write_json
            atomic_write_json(
                os.path.join(session_dir, "nuclei_prior_partial_findings.json"),
                {"attempt_id": meta.get("attempt_id"), "findings": valid},
                ensure_ascii=False,
            )
    except Exception:
        pass


def load_verified_nuclei_batch_checkpoint_findings(
    session_dir: str,
    active_db: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    """
    Loads strictly verified findings from completed per-batch checkpoints in
    `nuclei_batch_checkpoints/batch_*.json` (Fail-Closed per file).

    A checkpoint file is accepted ONLY if:
      - it is valid JSON dict with `schema_version == "1.0"`,
      - `batch_fingerprint` is non-empty and matches filename `batch_<fp[:24]>.json`,
      - `evidence.status == "completed"` and `evidence.evidence_complete is True`,
      - `findings` is a list of valid findings with Nuclei evidence.
    """
    if not session_dir:
        return []
    cp_dir = os.path.join(session_dir, "nuclei_batch_checkpoints")
    if not os.path.isdir(cp_dir):
        return []
    collected: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()
    needs_norm = False
    try:
        entries = sorted(os.listdir(cp_dir))
    except Exception:
        return []
    for fname in entries:
        if not (fname.startswith("batch_") and fname.endswith(".json")):
            continue
        fpath = os.path.join(cp_dir, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8") as cf:
                cp = json.load(cf)
            if not isinstance(cp, dict):
                continue
            if str(cp.get("schema_version") or "") != "1.0":
                continue
            fp = str(cp.get("batch_fingerprint") or "").strip()
            if not fp or fname != f"batch_{fp[:24]}.json":
                continue
            ev = cp.get("evidence")
            if not isinstance(ev, dict):
                continue
            if str(ev.get("status") or "").strip().lower() != "completed":
                continue
            if ev.get("evidence_complete") is not True:
                continue
            items = cp.get("findings")
            if not isinstance(items, list):
                continue
            for it in items:
                if not isinstance(it, dict) or not _has_valid_nuclei_evidence(it):
                    continue
                tid = str(it.get("template_id") or it.get("id") or "")
                url = str(it.get("matched_at") or it.get("url") or "")
                mn = str(it.get("matcher_name") or "")
                key = (tid, url, mn)
                if key in seen:
                    continue
                seen.add(key)
                if not (it.get("id") and it.get("url") and it.get("tool")):
                    needs_norm = True
                collected.append(dict(it))
        except Exception:
            continue
    if collected and needs_norm:
        try:
            return _normalize_nuclei_findings_bounded(collected, active_db=active_db, max_seconds=8.0)
        except Exception:
            pass
    return collected


def _merge_prior_partial_nuclei_findings(session_dir: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merges verified partial findings preserved from earlier interrupted slices and completed batch checkpoints without duplicates."""
    prior: List[Dict[str, Any]] = []
    prior_path = os.path.join(session_dir, "nuclei_prior_partial_findings.json")
    if os.path.isfile(prior_path):
        try:
            with open(prior_path, "r", encoding="utf-8") as pf:
                loaded = (json.load(pf) or {}).get("findings") or []
            if isinstance(loaded, list):
                prior.extend(loaded)
        except Exception:
            pass
    cp_findings = load_verified_nuclei_batch_checkpoint_findings(session_dir)
    if cp_findings:
        prior.extend(cp_findings)
    if not prior:
        return findings
    merged: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()
    for item in prior + list(findings or []):
        if not isinstance(item, dict) or not _has_valid_nuclei_evidence(item):
            continue
        key = (
            str(item.get("template_id") or item.get("id") or ""),
            str(item.get("matched_at") or item.get("url") or ""),
            str(item.get("matcher_name") or ""),
        )
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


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
                                "severity": info.get("severity", "info").upper(),
                                "author": info.get("author", "YemenScan"),
                                "category": rel_category,
                                "description": info.get("description", ""),
                                "remediation": info.get("remediation", ""),
                                "tags": info.get("tags", []),
                                "file_path": fp
                            })
                except Exception:
                    pass
    return templates

# Technology to Nuclei Tag mappings
TECH_TO_NUCLEI_TAGS: Dict[str, List[str]] = {
    "wordpress": ["wordpress", "wp-plugin"],
    "wp-": ["wordpress", "wp-plugin"],
    "elementor": ["wordpress", "wp-plugin"],
    "woocommerce": ["wordpress", "wp-plugin"],
    "yoast": ["wordpress", "wp-plugin"],
    "php": ["php"],
    "laravel": ["laravel", "php"],
    "symfony": ["symfony", "php"],
    "codeigniter": ["codeigniter", "php"],
    "drupal": ["drupal"],
    "joomla": ["joomla"],
    "magento": ["magento"],
    "nginx": ["nginx"],
    "apache": ["apache", "httpd"],
    "httpd": ["apache", "httpd"],
    "iis": ["iis", "aspnet", "windows"],
    "asp.net": ["iis", "aspnet", "windows"],
    "microsoft-iis": ["iis", "aspnet", "windows"],
    "windows server": ["windows", "iis"],
    ".net": ["aspnet", "windows"],
    "nodejs": ["nodejs", "express"],
    "node.js": ["nodejs", "express"],
    "express": ["nodejs", "express"],
    "django": ["django", "python"],
    "flask": ["flask", "python"],
    "python": ["python"],
    "spring": ["spring", "springboot"],
    "spring-boot": ["spring", "springboot"],
    "actuator": ["spring", "springboot", "exposure"],
    "tomcat": ["tomcat"],
    "jenkins": ["jenkins"],
    "grafana": ["grafana"],
    "kibana": ["kibana", "elasticsearch"],
    "elasticsearch": ["elasticsearch"],
    "redis": ["redis"],
    "mongodb": ["mongodb"],
    "mysql": ["mysql"],
    "mariadb": ["mysql"],
    "postgresql": ["postgres"],
    "postgres": ["postgres"],
    "swagger": ["swagger", "api"],
    "openapi": ["openapi", "api"],
    "graphql": ["graphql", "api"],
    "rest": ["api"],
    "cpanel": ["cpanel"],
    "phpmyadmin": ["phpmyadmin"],
    "webmin": ["webmin"],
    "litespeed": ["litespeed", "php"],
    "cloudflare": ["cloudflare", "waf"],
    "fastly": ["waf"],
    "akamai": ["waf"],
    "ruby": ["ruby", "rails"],
    "rails": ["ruby", "rails"],
    "golang": ["go", "golang"],
    "go": ["go", "golang"],
    "java": ["java", "spring", "tomcat"],
}

def map_technologies_to_nuclei_tags(tech_list: List[str]) -> List[str]:
    """
    Normalizes and maps detected technologies (from HTTPX or banner grabbing)
    to standard, valid Nuclei template tags.
    """
    mapped_tags: Set[str] = set()
    for item in tech_list:
        if not item:
            continue
        item_str = str(item).strip().lower()
        matched = False
        for key, tags in TECH_TO_NUCLEI_TAGS.items():
            if key in item_str:
                for t in tags:
                    mapped_tags.add(t)
                matched = True
        if not matched:
            clean_tag = re.sub(r"[^a-z0-9_-]", "", item_str)
            if clean_tag and len(clean_tag) > 1 and not clean_tag.isdigit():
                mapped_tags.add(clean_tag)
    return sorted(list(mapped_tags))

def build_nuclei_tags(tech_list: List[str]) -> List[str]:
    """
    Constructs the final focused list of tags for smart, technology-driven Nuclei scanning.
    Avoids injecting broad generic tags (misconfig/exposure) when specific technologies are known,
    focusing 100% of scanning effort on detected stacks and high-impact CVEs.
    """
    detected_tags = map_technologies_to_nuclei_tags(tech_list)
    combined: List[str] = []
    
    if detected_tags:
        for t in detected_tags:
            if t not in combined:
                combined.append(t)
        # Append targeted CVE tag for high/critical known exploits in these stacks
        if "cve" not in combined:
            combined.append("cve")
    else:
        # Fallback only when zero technologies could be fingerprinted
        combined = ["cve", "exposure"]
                
    return combined

def extract_technologies_from_httpx(session_dir: str) -> Dict[str, Any]:
    """
    Parses active_urls.json (generated by HTTPX in Stage 2) to dynamically identify:
    - Web servers (Nginx, Apache, LiteSpeed, IIS, Cloudflare, etc.)
    - Tech stack & Frameworks (WordPress, PHP, Laravel, ASP.NET, MySQL, etc.)
    - CMS markers, plugins, and CPE records.
    Maps the detected stack to tailored Nuclei template categories and tags.
    """
    active_urls_json = os.path.join(session_dir, "active_urls.json")
    
    detected_tech = set()
    webservers = set()
    wordpress_detected = False
    php_detected = False
    apache_detected = False
    nginx_detected = False
    iis_detected = False
    api_detected = False
    
    # Check if api_endpoints.txt has entries
    api_file = os.path.join(session_dir, "api_endpoints.txt")
    if os.path.exists(api_file) and os.path.getsize(api_file) > 0:
        api_detected = True
        
    if os.path.exists(active_urls_json):
        try:
            with open(active_urls_json, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line_str = line.strip()
                    if not line_str:
                        continue
                    try:
                        record = json.loads(line_str)
                    except Exception:
                        continue
                    
                    # 1. Tech list from HTTPX -tech-detect
                    tech_list = record.get("tech", [])
                    for t in tech_list:
                        t_str = str(t).strip()
                        if t_str:
                            detected_tech.add(t_str)
                        t_low = t_str.lower()
                        if any(w in t_low for w in ["wordpress", "wp-", "elementor", "woocommerce", "yoast", "wp rocket"]):
                            wordpress_detected = True
                            php_detected = True
                        if any(w in t_low for w in ["php", "laravel", "symfony", "codeigniter"]):
                            php_detected = True
                        if "apache" in t_low:
                            apache_detected = True
                        if "nginx" in t_low:
                            nginx_detected = True
                        if any(w in t_low for w in ["iis", "asp.net", "microsoft-iis", "windows server", ".net"]):
                            iis_detected = True
                        if any(w in t_low for w in ["swagger", "graphql", "spring", "actuator", "rest"]):
                            api_detected = True
                            
                    # 2. Webserver field from HTTPX -web-server
                    ws = record.get("webserver")
                    if ws:
                        webservers.add(str(ws).strip())
                        ws_low = str(ws).lower()
                        if "apache" in ws_low:
                            apache_detected = True
                        elif "nginx" in ws_low:
                            nginx_detected = True
                        elif "iis" in ws_low or "microsoft" in ws_low:
                            iis_detected = True
                        elif "litespeed" in ws_low:
                            # LiteSpeed is typically paired with PHP/WordPress
                            php_detected = True
                            
                    # 3. Dedicated wordpress fingerprint object
                    if record.get("wordpress"):
                        wordpress_detected = True
                        php_detected = True
                        
                    # 4. CPE products detection
                    for cpe in record.get("cpe", []):
                        prod = ""
                        if isinstance(cpe, dict):
                            prod = cpe.get("product", "").lower()
                        elif isinstance(cpe, str):
                            prod = cpe.lower()
                        if any(w in prod for w in ["wordpress", "elementor", "woocommerce"]):
                            wordpress_detected = True
                            php_detected = True
                        if "php" in prod:
                            php_detected = True
                        if "apache" in prod:
                            apache_detected = True
                        if "nginx" in prod:
                            nginx_detected = True
        except Exception as e:
            print(f"[-] Error extracting technologies from HTTPX: {e}", flush=True)

    # Base universal categories applicable to all black-box targets:
    selected_categories = ["cves", "vulnerabilities", "exposures"]
    
    # Dynamically inject targeted technology suites based on HTTPX findings
    if wordpress_detected and "wordpress" not in selected_categories:
        selected_categories.append("wordpress")
    if php_detected and "php" not in selected_categories:
        selected_categories.append("php")
    if apache_detected and "apache" not in selected_categories:
        selected_categories.append("apache")
    if nginx_detected and "nginx" not in selected_categories:
        selected_categories.append("nginx")
    if iis_detected and "iis" not in selected_categories:
        selected_categories.append("iis")
    if api_detected and "api" not in selected_categories:
        selected_categories.append("api")
        
    has_specific_tech = (wordpress_detected or php_detected or apache_detected or nginx_detected or iis_detected or api_detected)
    if not has_specific_tech:
        selected_categories = ["cves", "vulnerabilities", "exposures", "api", "wordpress", "php", "apache", "nginx", "iis"]

    all_tech_list = sorted(list(detected_tech | webservers))

    return {
        "detected_tech": sorted(list(detected_tech)),
        "webservers": sorted(list(webservers)),
        "all_tech": all_tech_list,
        "detected_tags": map_technologies_to_nuclei_tags(all_tech_list),
        "flags": {
            "wordpress": wordpress_detected,
            "php": php_detected,
            "apache": apache_detected,
            "nginx": nginx_detected,
            "iis": iis_detected,
            "api": api_detected
        },
        "selected_categories": selected_categories,
        "is_all_fallback": not has_specific_tech
    }

def extract_technologies_list(session_dir: str) -> List[str]:
    """
    Extracts a list of detected technology and webserver names from active_urls.json.
    Returns cleaned list ready to pass to run_optimized_nuclei.
    """
    profile = extract_technologies_from_httpx(session_dir)
    return profile.get("all_tech", []) or profile.get("detected_tech", [])

def prepare_nuclei_targets(session_dir: str, preserve_batch_checkpoints: bool = False) -> List[str]:
    """
    Extracts and normalizes unique Root Origins (scheme://hostname[:port])
    sourced strictly from active_urls.txt (or active_urls.json) to feed into Nuclei.
    Ensures clean slate before generating targets and enforces invariant zero handling.
    """
    print("[*] Extracting and preparing base target origins for Nuclei...", flush=True)
    clean_nuclei_session_artifacts(session_dir, preserve_batch_checkpoints=bool(preserve_batch_checkpoints))

    raw_urls: List[str] = []
    active_urls_file = os.path.join(session_dir, "active_urls.txt")
    if os.path.exists(active_urls_file):
        with open(active_urls_file, "r", encoding="utf-8") as f:
            for line in f:
                u = line.strip()
                if u:
                    raw_urls.append(u)

    if not raw_urls:
        active_urls_json = os.path.join(session_dir, "active_urls.json")
        if os.path.exists(active_urls_json):
            try:
                with open(active_urls_json, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line_str = line.strip()
                        if line_str:
                            try:
                                rec = json.loads(line_str)
                                u = rec.get("url") or rec.get("input")
                                if u:
                                    raw_urls.append(str(u).strip())
                            except Exception:
                                pass
            except Exception:
                pass

    origins_set: Set[str] = set()
    for u in raw_urls:
        norm = normalize_target_origin(u)
        if norm:
            origins_set.add(norm)

    final_targets = sorted(list(origins_set))

    # Prioritize root domain if present in status
    target_domain = ""
    status_file = os.path.join(session_dir, "status.json")
    if os.path.exists(status_file):
        try:
            with open(status_file, "r", encoding="utf-8") as sf:
                target_domain = json.load(sf).get("target_domain", "")
        except Exception:
            pass
    from core.target_validator import extract_normalized_host
    clean_dom = extract_normalized_host(target_domain)
    if clean_dom and final_targets:
        final_targets = prioritize_urls(final_targets, clean_dom)

    nuclei_targets_file = os.path.join(session_dir, "nuclei_targets.txt")
    with open(nuclei_targets_file, "w", encoding="utf-8", newline="\n") as f:
        for t in final_targets:
            f.write(f"{t}\n")

    write_nuclei_template_manifest(session_dir)

    if not final_targets:
        metadata = {
            "tool": "nuclei",
            "selection_strategy": "adaptive",
            "engine_version": NUCLEI_ENGINE_VERSION,
            "engine_digest": NUCLEI_ENGINE_DIGEST,
            "templates_version": NUCLEI_TEMPLATES_VERSION,
            "templates_commit": NUCLEI_TEMPLATES_COMMIT,
            "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
            "input_count": 0,
            "profile_count": 0,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "out_of_scope_count": 0,
            "finding_count": 0,
            "baseline_template_count": 0,
            "technology_template_count": 0,
            "discovery_template_count": 0,
            "selected_template_count": 0,
            "skipped_due_to_template_budget": 0,
            "estimated_request_count": 0,
            "request_budget": 500,
            "rate_limit": 10,
            "concurrency": 5,
            "budget_limited": False,
            "circuit_breaker_triggered": False,
            "circuit_breaker_trip_count": 0,
            "load_protection": "preventive_controls",
            "preventive_load_controls": True,
            "circuit_breaker_telemetry": "requires_upstream_proxy",
            "status": "completed",
            "execution_duration_seconds": 0.0
        }
        with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
        with open(os.path.join(session_dir, "nuclei_findings.json"), "w", encoding="utf-8") as ff:
            json.dump([], ff, ensure_ascii=False, indent=2)
        print("[!] No live web targets found for Nuclei.", flush=True)
        return []

    print(f"[+] Prepared {len(final_targets)} clean root target(s) for Nuclei: {', '.join(final_targets[:5])}", flush=True)
    return final_targets

def _normalize_template_tags(tpl: Dict[str, Any]) -> Set[str]:
    """Extracts and normalizes a template's tags into a lowercase set."""
    raw_tags = tpl.get("tags", "")
    tags = set()
    if isinstance(raw_tags, str):
        for t in raw_tags.split(","):
            val = t.strip().lower()
            if val:
                tags.add(val)
    elif isinstance(raw_tags, (list, tuple, set)):
        for t in raw_tags:
            val = str(t).strip().lower()
            if val:
                tags.add(val)
    return tags

def run_native_nuclei_fallback(
    targets: List[str],
    category: Optional[str] = None,
    target_categories: Optional[List[str]] = None,
    target_tags: Optional[List[str]] = None,
    target_severities: Optional[List[str]] = None,
    excluded_tags: Optional[List[str]] = None,
    scan_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    """
    High-performance, multi-threaded Python fallback scanner implementing Nuclei HTTP matching rules.
    Focuses intelligently on detected technologies and strictly on CRITICAL, HIGH, and MEDIUM severities.
    Uses ThreadPoolExecutor to run template checks concurrently across targets in 1-3 seconds.
    """
    print("[*] Starting fast direct Nuclei template runner (focusing on critical, high, and medium severity)...", flush=True)
    findings = []
    findings_lock = threading.Lock()
    all_tpls = get_nuclei_templates_info()
    
    # Deduplicate targets by hostname to avoid duplicating identical checks on both HTTP and HTTPS
    seen_hosts = set()
    cleaned_targets = []
    # Sort prioritizing HTTPS over HTTP, then cleanest origin
    sorted_targets = sorted(targets, key=lambda u: (0 if u.startswith("https://") else 1, len(u)))
    for t in sorted_targets:
        clean = t.strip().rstrip("/")
        if not clean:
            continue
        try:
            h = urlparse(clean).netloc
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                cleaned_targets.append(clean)
        except Exception:
            if clean not in cleaned_targets:
                cleaned_targets.append(clean)

    sample_targets = cleaned_targets[:5] if cleaned_targets else targets[:5]
    
    # Enforce strict focus on CRITICAL, HIGH, and MEDIUM severities by default
    effective_severities = target_severities or ["CRITICAL", "HIGH", "MEDIUM"]
    norm_severities = {s.upper() for s in effective_severities}
    norm_excluded = {e.lower() for e in excluded_tags} if excluded_tags else {"dos", "fuzz"}
    norm_target_tags = {t.lower() for t in target_tags} if target_tags else set()

    # Technology-specific families for intelligent template gating
    TECH_SPECIFIC_FAMILIES = {
        "wordpress": {"wordpress", "wp-plugin", "wp", "elementor"},
        "php": {"php", "laravel", "symfony", "codeigniter", "composer", "thinkphp"},
        "apache": {"apache", "httpd", "htaccess", "tomcat", "solr"},
        "nginx": {"nginx"},
        "iis": {"iis", "aspnet", "windows", "elmah"},
        "api": {"api", "graphql", "swagger", "springboot", "actuator", "prometheus"}
    }

    filtered_tpls = []
    for tpl in all_tpls:
        tpl_cat = tpl.get("category", "").lower()
        tpl_sev = tpl.get("severity", "INFO").upper()
        tpl_id = tpl.get("id", "")
        tpl_tags = _normalize_template_tags(tpl)

        # 1. Strict Severity Filter: Only CRITICAL and HIGH
        if norm_severities and tpl_sev not in norm_severities:
            continue

        # 2. Excluded noise tags
        if norm_excluded and any(ex in tpl_tags for ex in norm_excluded):
            continue

        # 3. Explicit category filter if provided
        if category and category.lower() not in ("all", "*", "") and category.lower() not in tpl_cat and category.lower() not in tpl_id.lower():
            continue
        if target_categories and tpl_cat not in target_categories and "all" not in target_categories:
            continue

        # 4. Smart Technology-Driven Filter:
        # If target technologies were fingerprinted, skip templates designed for OTHER un-detected technologies!
        if norm_target_tags:
            is_tech_specific = False
            tech_matches = False
            for family_name, family_tags in TECH_SPECIFIC_FAMILIES.items():
                if tpl_cat == family_name or any(ft in tpl_tags for ft in family_tags):
                    is_tech_specific = True
                    if any(t in family_tags or t == family_name for t in norm_target_tags):
                        tech_matches = True
                        break

            # If template belongs to an unrelated technology suite (e.g. IIS on Linux, WordPress on Django) -> skip it
            if is_tech_specific and not tech_matches:
                continue

        filtered_tpls.append((tpl, tpl_tags))

    if not filtered_tpls:
        # Fallback only to generic critical/high templates
        filtered_tpls = [
            (tpl, _normalize_template_tags(tpl))
            for tpl in all_tpls
            if tpl.get("severity", "INFO").upper() in norm_severities
        ]

    # Shared HTTP Session with adapter connection pooling
    http_session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=25, pool_maxsize=35, max_retries=0)
    http_session.mount("http://", adapter)
    http_session.mount("https://", adapter)

    def check_target_with_template(target_url: str, tpl: Dict[str, Any], tpl_tags: Set[str]):
        if scan_id and is_scan_cancelled(scan_id):
            return

        fp = tpl.get("file_path")
        if not fp or not os.path.exists(fp):
            return

        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except Exception:
            return

        http_rules = data.get("http", [])
        clean_target = target_url.rstrip("/")

        for rule in http_rules:
            if scan_id and is_scan_cancelled(scan_id):
                return

            method = rule.get("method", "GET").upper()
            paths = rule.get("path", ["{{BaseURL}}"])
            headers = rule.get("headers", {})
            body = rule.get("body", None)
            matchers = rule.get("matchers", [])
            matchers_cond = rule.get("matchers-condition", "or").lower()

            for p in paths:
                url = p.replace("{{BaseURL}}", clean_target)
                try:
                    req_headers = {
                        "User-Agent": "YemenScan-NucleiAuditor/2.0",
                        **headers
                    }
                    if method == "POST":
                        resp = http_session.post(url, headers=req_headers, data=body, timeout=3, verify=False, allow_redirects=True)
                    else:
                        resp = http_session.get(url, headers=req_headers, timeout=3, verify=False, allow_redirects=True)

                    matched_list = []
                    for m in matchers:
                        m_type = m.get("type")
                        is_matched = False
                        part = m.get("part", "body").lower()

                        if part in ("header", "headers", "all_headers"):
                            target_text = "\r\n".join(f"{k}: {v}" for k, v in resp.headers.items()) + "\r\n"
                        else:
                            target_text = resp.text

                        if m_type == "status":
                            statuses = m.get("status", [200])
                            is_matched = resp.status_code in statuses
                        elif m_type == "word":
                            words = m.get("words", [])
                            case_sensitive = m.get("case-sensitive", False)
                            if not case_sensitive:
                                target_compare = target_text.lower()
                                words_compare = [w.lower() for w in words]
                            else:
                                target_compare = target_text
                                words_compare = words

                            if m.get("condition", "or").lower() == "and":
                                is_matched = len(words_compare) > 0 and all(w in target_compare for w in words_compare)
                            else:
                                is_matched = any(w in target_compare for w in words_compare)
                        elif m_type == "regex":
                            regexes = m.get("regex", [])
                            if m.get("condition", "or").lower() == "and":
                                is_matched = len(regexes) > 0 and all(bool(re.search(r, target_text, re.IGNORECASE)) for r in regexes)
                            else:
                                is_matched = any(bool(re.search(r, target_text, re.IGNORECASE)) for r in regexes)

                        if m.get("negative", False):
                            is_matched = not is_matched
                        matched_list.append(is_matched)

                    is_vuln = (len(matched_list) > 0 and all(matched_list)) if matchers_cond == "and" else any(matched_list)

                    if is_vuln:
                        item = {
                            "id": tpl["id"],
                            "title": tpl["name"],
                            "severity": tpl["severity"],
                            "source": "Nuclei Engine",
                            "category": tpl["category"],
                            "url": url,
                            "description": tpl["description"] or f"تم اكتشاف مطابقة للقالب {tpl['id']}.",
                            "remediation": tpl["remediation"] or "مراجعة إعدادات الأمان وتطبيق التحديثات الموصى بها.",
                            "tags": list(tpl_tags)
                        }
                        with findings_lock:
                            if not any(f["id"] == item["id"] and f["url"] == item["url"] for f in findings):
                                findings.append(item)
                                print(f"[{item['severity']}] {item['title']} -> {url}", flush=True)
                        break
                except Exception:
                    continue

    # Execute all template tests in parallel
    try:
        tasks = []
        with ThreadPoolExecutor(max_workers=12) as executor:
            for target in sample_targets:
                check_active_lifecycle(scan_id)
                for tpl, tpl_tags in filtered_tpls:
                    if scan_id and is_scan_cancelled(scan_id):
                        break
                    tasks.append(submit_with_execution_context(executor, check_target_with_template, target, tpl, tpl_tags))

            for future in as_completed(tasks):
                try:
                    future.result()
                except Exception as _f_exc:
                    if is_lifecycle_abort_exception(_f_exc):
                        raise
                    pass
    finally:
        http_session.close()

    return findings

# parse_nuclei_json_output is imported from core.nuclei_shared
def _legacy_parse_nuclei_json_output(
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
            classification = info.get("classification")
            cve_id = None
            cwe_id = None
            cvss_score = None
            cvss_vector = None

            if isinstance(classification, dict):
                raw_cve = classification.get("cve-id") or classification.get("cve_id")
                if isinstance(raw_cve, list) and raw_cve:
                    cve_id = str(raw_cve[0]).strip().upper()
                elif isinstance(raw_cve, str) and raw_cve.strip():
                    cve_id = raw_cve.strip().upper()

                raw_cwe = classification.get("cwe-id") or classification.get("cwe_id")
                if isinstance(raw_cwe, list) and raw_cwe:
                    cwe_id = str(raw_cwe[0]).strip().upper()
                elif isinstance(raw_cwe, str) and raw_cwe.strip():
                    cwe_id = raw_cwe.strip().upper()

                raw_score = (
                    classification.get("cvss-score")
                    if classification.get("cvss-score") is not None
                    else classification.get("cvss_score")
                )
                if raw_score is not None and not isinstance(raw_score, bool):
                    try:
                        cvss_score = float(raw_score)
                    except (ValueError, TypeError):
                        cvss_score = None

                raw_metrics = (
                    classification.get("cvss-metrics")
                    or classification.get("cvss_metrics")
                    or classification.get("cvss-vector")
                    or classification.get("cvss_vector")
                )
                if isinstance(raw_metrics, str) and raw_metrics.strip():
                    cvss_vector = raw_metrics.strip()

            severity = normalize_nuclei_severity(info.get("severity"))
            title = str(info.get("name") or template_id).strip()
            description = str(info.get("description", "")).strip()
            remediation = str(info.get("remediation", "")).strip()
            tags = info.get("tags", [])
            tags_list = tags if isinstance(tags, list) else [str(t).strip() for t in str(tags).split(",") if str(t).strip()]

            item = {
                "id": template_id,
                "template_id": template_id,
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
                "request": record.get("request").replace("\x00", "") if isinstance(record.get("request"), str) else record.get("request"),
                "response": record.get("response").replace("\x00", "") if isinstance(record.get("response"), str) else record.get("response"),
                "description": description or f"تم اكتشاف مطابقة للقالب {template_id} على الهدف.",
                "remediation": remediation or "مراجعة إعدادات الأمان وتطبيق التحديثات الموصى بها.",
                "tags": tags_list,
                "finding_status": "scanner_match",
                "source": "nuclei",
                "template_source": "official-nuclei-templates",
                "templates_version": NUCLEI_TEMPLATES_VERSION,
                "templates_commit": NUCLEI_TEMPLATES_COMMIT,
                "template_signed": True,
                "cve_id": cve_id,
                "cwe_id": cwe_id,
                "cvss_score": None,
                "cvss_vector": None,
                "scanner_cvss_score": cvss_score,
                "scanner_cvss_vector": cvss_vector
            }
            findings.append(item)
            counts["valid_count"] += 1
            print(f"[{severity}] {title} -> {matched_at_str}", flush=True)

    return findings, counts

def _write_comprehensive_nuclei_outputs(
    session_dir: str,
    findings: List[Dict[str, Any]],
    metadata: Dict[str, Any],
    execution_result_summary: Optional[Dict[str, Any]] = None,
) -> None:
    """Persist normalized Nuclei findings, metadata, and execution accounting safely."""
    from core.fs_utils import atomic_write_json
    atomic_write_json(os.path.join(session_dir, "nuclei_findings.json"), findings, ensure_ascii=False)
    atomic_write_json(os.path.join(session_dir, "nuclei_metadata.json"), metadata, ensure_ascii=False)
    if execution_result_summary is not None:
        atomic_write_json(os.path.join(session_dir, "nuclei_execution_result.json"), execution_result_summary, ensure_ascii=False)


DEFAULT_COMPREHENSIVE_HTTP_BATCH_SIZE = 450
MIN_COMPREHENSIVE_HTTP_BATCH_SIZE = 50


def _resolve_comprehensive_http_batch_size(max_cap: int) -> int:
    """Resolve safe Nuclei HTTP batch size from optional env override clamped to [50, max_cap]."""
    raw = (os.getenv("YEMENSCAN_NUCLEI_HTTP_BATCH_SIZE") or "").strip()
    if not raw:
        return min(DEFAULT_COMPREHENSIVE_HTTP_BATCH_SIZE, max_cap)
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return min(DEFAULT_COMPREHENSIVE_HTTP_BATCH_SIZE, max_cap)
    return max(MIN_COMPREHENSIVE_HTTP_BATCH_SIZE, min(max_cap, parsed))


def _build_comprehensive_batch_policy(
    profile_cfg: Dict[str, Any],
    session_dir: str,
    is_lab: bool,
    eff_network_mode: Optional[str],
    batch_policy: Optional[Any] = None,
    external_egress_ctrl: Optional[Any] = None,
    planned_pairs_hint: int = 0,
):
    """Build bounded `ExecutionBatchPolicy` for sequential Nuclei execution."""
    if batch_policy is not None:
        return batch_policy

    from core.nuclei_execution_engine import (
        EgressControllerSpec,
        ExecutionBatchPolicy,
        MAX_SAFE_BATCH_TIMEOUT_SECONDS,
        MAX_SAFE_BULK_SIZE,
        MAX_SAFE_CONCURRENCY,
        MAX_SAFE_RATE_LIMIT,
        MAX_SAFE_REQUEST_TIMEOUT_SECONDS,
        MAX_SAFE_TEMPLATES_PER_BATCH,
        MAX_SAFE_TOTAL_TIMEOUT_SECONDS,
    )

    rl = max(1, min(MAX_SAFE_RATE_LIMIT, int(profile_cfg.get("nuclei_rate_limit", 35))))
    conc = max(1, min(MAX_SAFE_CONCURRENCY, int(profile_cfg.get("nuclei_concurrency", 10))))
    bulk = max(1, min(MAX_SAFE_BULK_SIZE, int(profile_cfg.get("nuclei_bulk_size", conc))))
    req_to = max(1, min(MAX_SAFE_REQUEST_TIMEOUT_SECONDS, int(profile_cfg.get("nuclei_timeout", 15))))
    retries = max(0, min(3, int(profile_cfg.get("nuclei_retries", 2))))
    batch_to = max(
        int(profile_cfg.get("container_timeout_nuclei_min", 600)),
        min(
            MAX_SAFE_BATCH_TIMEOUT_SECONDS,
            int(profile_cfg.get("container_timeout_nuclei_max", 1800)),
        ),
    )
    batch_to = max(60, min(MAX_SAFE_BATCH_TIMEOUT_SECONDS, batch_to))
    base_total_to = int(profile_cfg.get("nuclei_total_timeout", 21600))
    if bool(profile_cfg.get("uncapped_templates", False)) and planned_pairs_hint > 0:
        adaptive_total_to = max(base_total_to, 3600 + int(planned_pairs_hint) // 2)
    else:
        adaptive_total_to = base_total_to
    total_to = max(
        batch_to,
        min(MAX_SAFE_TOTAL_TIMEOUT_SECONDS, adaptive_total_to),
    )

    egress_ctrl = None
    iso_net = eff_network_mode if (is_lab and eff_network_mode) else None
    if is_lab:
        egress_net = (os.getenv("YEMENSCAN_LAB_EGRESS_NETWORK") or "").strip()
        ctrl_id = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_ID") or "").strip()
        ctrl_ep = (os.getenv("YEMENSCAN_EGRESS_CONTROL_ENDPOINT") or "").strip()
        if egress_net and ctrl_id and ctrl_ep:
            egress_ctrl = EgressControllerSpec(
                network_name=egress_net,
                proxy_endpoint=ctrl_ep,
                enforced_protocols=("http", "dns", "javascript", "ssl", "network", "headless"),
                controller_id=ctrl_id,
            )
            iso_net = egress_net
    elif external_egress_ctrl is not None:
        egress_ctrl = external_egress_ctrl
        iso_net = external_egress_ctrl.network_name

    return ExecutionBatchPolicy(
        max_templates_per_batch=_resolve_comprehensive_http_batch_size(MAX_SAFE_TEMPLATES_PER_BATCH),
        rate_limit=rl,
        concurrency=conc,
        bulk_size=bulk,
        request_timeout_seconds=req_to,
        retries_per_request=retries,
        batch_timeout_seconds=batch_to,
        total_execution_timeout_seconds=total_to,
        require_egress_isolation=True,
        isolated_egress_network=iso_net,
        egress_controller=egress_ctrl,
        retain_unredacted_raw=False,
        preserve_redacted_artifacts_dir=os.path.join(session_dir, "nuclei_redacted_artifacts"),
    )


def _has_valid_nuclei_evidence(item: Any) -> bool:
    """Validates that a raw or normalized Nuclei finding has core identifying evidence."""
    if not isinstance(item, dict):
        return False
    ident = str(item.get("template_id") or item.get("template-id") or item.get("id") or "").strip()
    loc = str(item.get("matched_at") or item.get("matched-at") or item.get("url") or item.get("host") or "").strip()
    return bool(ident and loc)


def _normalize_nuclei_findings_bounded(
    raw_findings: Sequence[Dict[str, Any]],
    active_db: Optional[Any] = None,
    max_seconds: float = 8.0,
) -> List[Dict[str, Any]]:
    """
    Normalizes validated Nuclei findings within a bounded time budget (no network requests).
    Rejects malformed items lacking core template/target evidence and deduplicates safely.
    """
    if not raw_findings:
        return []
    from core.vuln_normalizer import normalize_vulnerability
    from sqlalchemy import inspect as sa_inspect

    enrich_db = None
    try:
        if active_db is not None and sa_inspect(active_db.get_bind()).has_table("vulnerability_catalog") is True:
            enrich_db = active_db
    except Exception:
        enrich_db = None

    deadline = time.monotonic() + max(0.5, float(max_seconds or 8.0))
    norm_keys = (
        "scanner_severity", "cvss_severity", "effective_severity", "severity_source",
        "is_api_context", "cve_id", "cve_ids", "cve_status", "finding_category",
        "cwe_id", "cwe_ids", "scanner_cwe_ids", "cwe_status", "cwe_mapping_source",
        "cwe_mapping_method", "cwe_mapping_usage", "cwe_review_notes",
        "cwe_assessments", "csp_violation_types", "nvd_cwe_placeholders",
        "cvss_score", "cvss_vector", "cvss_version", "cvss_source",
        "cvss_source_type", "cvss_status", "cvss_assessments",
        "scanner_cvss_score", "scanner_cvss_vector", "scanner_cvss_version",
        "scanner_cvss_source", "scanner_cvss_reference_url",
        "scanner_cvss_trusted", "scanner_cvss_display_eligible",
        "scanner_cvss_validation_status", "scanner_epss_score",
        "scanner_epss_percentile", "owasp_category", "owasp_2025_categories",
        "owasp_2021_categories", "owasp_api_category", "owasp_api_2023_categories",
        "owasp_mappings_detail", "owasp_mapping_version", "owasp_mapping_source",
        "owasp_mapping_method", "owasp_status", "is_cisa_kev", "kev_status",
        "cisa_kev_date_added", "cisa_kev_due_date", "cisa_ransomware_use",
        "epss_score", "epss_percentile", "epss_date", "epss_status",
        "enrichment_status", "enrichment_source", "fingerprint",
    )
    findings: List[Dict[str, Any]] = []
    seen: set = set()
    for f_item in raw_findings:
        if time.monotonic() >= deadline:
            break
        if not _has_valid_nuclei_evidence(f_item):
            continue
        ident = str(f_item.get("template_id") or f_item.get("template-id") or f_item.get("id") or "").strip().lower()
        loc = str(f_item.get("matched_at") or f_item.get("matched-at") or f_item.get("url") or f_item.get("host") or "").strip().lower()
        matcher = str(f_item.get("matcher_name") or f_item.get("matcher-name") or "").strip().lower()
        dedupe_key = (ident, loc, matcher)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        enriched_f = dict(f_item)
        if not enriched_f.get("id") and ident:
            enriched_f["id"] = str(f_item.get("template_id") or f_item.get("template-id") or "").strip()
        if not enriched_f.get("url") and loc:
            enriched_f["url"] = str(f_item.get("matched_at") or f_item.get("matched-at") or f_item.get("host") or "").strip()
        if not enriched_f.get("source"):
            enriched_f["source"] = "nuclei"
        try:
            norm_f = normalize_vulnerability(enriched_f, db=enrich_db)
            for k in norm_keys:
                if k in norm_f:
                    enriched_f[k] = norm_f[k]
            enriched_f["severity"] = norm_f.get("effective_severity") or enriched_f.get("severity") or "UNKNOWN"
            if norm_f.get("standard_remediation"):
                enriched_f["standard_remediation"] = norm_f["standard_remediation"]
            enriched_f["enrichment_snapshot_type"] = "initial_local_normalization"
        except Exception:
            pass
        findings.append(enriched_f)
    return findings


def _build_comprehensive_nuclei_metadata(
    *,
    scan_profile: str,
    auth_mode: str,
    owner_str: str,
    run_res: Any,
    plan: Any,
    targets: Sequence[str],
    findings: Sequence[Dict[str, Any]],
    exec_reqs: Dict[str, Any],
    cov: Dict[str, Any],
    start_ts: Optional[float],
    attempt_id: Optional[str] = None,
    fencing_token: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
    waf_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds consistent Nuclei execution metadata for completed, partial, and cancelled runs."""
    acct = run_res.template_accounting
    pcounts = dict(run_res.finding_parser_counts or {})
    meta = {
        "tool": "nuclei",
        "scan_profile": scan_profile,
        "sequential_policy": scan_profile,
        "selection_strategy": "comprehensive_sequential",
        "authorization_mode": auth_mode,
        "owner_id": owner_str,
        "repository_version_id": run_res.repository_version_id,
        "engine_version": run_res.nuclei_engine_version,
        "engine_digest": run_res.nuclei_image_digest,
        "templates_version": run_res.upstream_templates_version,
        "templates_commit": plan.upstream_templates_commit,
        "classification_policy_version": plan.classification_policy_version,
        "input_count": len(targets),
        "profile_count": len(plan.planned_execution_groups),
        "waf_bypassed": False,
        "origin_ip": None,
        "resolved_to_origin": False,
        "waf_provider": (waf_info or {}).get("waf_provider", "None detected"),
        "is_behind_waf": bool((waf_info or {}).get("is_behind_waf", False)),
        "cdn_detected": bool((waf_info or {}).get("cdn_detected", False)),
        "waf_routing_policy": "direct_unmodified",
        "eligible_templates_count": acct.eligible_templates_count,
        "selected_template_count": acct.planned_templates_count,
        "planned_templates_count": acct.planned_templates_count,
        "blocked_templates_count": acct.blocked_templates_count,
        "planned_pairs_count": run_res.planned_pairs_count,
        "submitted_pairs_count": run_res.submitted_pairs_count,
        "submitted_templates_count": acct.submitted_templates_count,
        "verified_executed_templates_count": acct.verified_executed_templates_count,
        "verified_errored_templates_count": acct.verified_errored_templates_count,
        "unverified_execution_templates_count": acct.unverified_execution_templates_count,
        "matched_templates_count": acct.matched_templates_count,
        "detected_findings_count": acct.detected_findings_count,
        "execution_evidence_complete": acct.execution_evidence_complete,
        "loaded_by_engine_aggregate": acct.loaded_by_engine_aggregate,
        "runtime_blocked_templates_count": acct.runtime_blocked_templates_count,
        "unprocessed_batches_count": acct.unprocessed_batches_count,
        "total_errors_count": getattr(run_res, "total_errors_count", None),
        "evidence_notes": list(acct.evidence_notes or []),
        "raw_count": pcounts.get("raw_count", 0),
        "valid_count": pcounts.get("valid_count", 0),
        "invalid_count": pcounts.get("invalid_count", 0),
        "duplicate_count": pcounts.get("duplicate_count", 0),
        "out_of_scope_count": pcounts.get("out_of_scope_count", 0),
        "finding_count": len(findings),
        "egress_isolation_mode": run_res.egress_isolation_mode,
        "egress_isolation_enforced": run_res.egress_isolation_enforced,
        "egress_verification_detail": run_res.egress_verification_detail,
        "oast_status": exec_reqs.get("oast_status", "unavailable_no_self_hosted_server"),
        "oast_blocked_templates_count": int(exec_reqs.get("oast_blocked_templates_count", 0) or 0),
        "artifact_classification": run_res.artifact_classification,
        "unencrypted_raw_retention_supported": run_res.unencrypted_raw_retention_supported,
        "redacted_artifacts_dir": run_res.redacted_artifacts_dir,
        "cleanup_completed": run_res.cleanup_completed,
        "execution_requirements": exec_reqs,
        "coverage_statistics": cov,
        "deduplicated_mirror_origins": list((getattr(plan, "compatible_targets_and_inputs", None) or {}).get("deduplicated_mirror_origins") or []),
        "safety_policy_summary": {
            "authorization_mode": auth_mode,
            "policy_scope": "local_lab_isolated" if auth_mode == "local_lab" else "public_non_destructive",
            "time_delay_max_safe_seconds": 10.0,
            "safety_restricted_count": int(((cov.get("blocking_by_category") or {}).get("safety_policy_restricted")) or 0),
            "blocking_by_reason": dict(cov.get("blocking_by_reason") or {}),
        },
        "errors": list(run_res.errors or []),
        "error": "; ".join(run_res.errors[:3]) if run_res.errors else None,
        "status": run_res.status.value,
        "execution_duration_seconds": _elapsed_seconds_since(start_ts),
    }
    if attempt_id:
        meta["attempt_id"] = attempt_id
    if fencing_token is not None:
        meta["fencing_token"] = int(fencing_token)
    if isinstance(extra, dict):
        meta.update(extra)
    return meta


def _safe_perf_counter() -> Optional[float]:
    try:
        value = float(time.perf_counter())
        return value if value == value and abs(value) != float("inf") else None
    except Exception:
        return None


def _safe_monotonic() -> Optional[float]:
    try:
        value = float(time.monotonic())
        return value if value == value and abs(value) != float("inf") else None
    except Exception:
        return None


def _elapsed_ms_since(start: Optional[float]) -> Optional[float]:
    end = _safe_perf_counter()
    if start is None or end is None:
        return None
    try:
        return round(max(0.0, (end - start) * 1000.0), 3)
    except Exception:
        return None


def _elapsed_seconds_since(start: Optional[float]) -> float:
    end = _safe_monotonic()
    if start is None or end is None:
        return 0.0
    try:
        return round(max(0.0, end - start), 2)
    except Exception:
        return 0.0


def _record_phase_ms(phases: Dict[str, float], name: str, start: Optional[float]) -> None:
    elapsed = _elapsed_ms_since(start)
    if elapsed is not None:
        phases[name] = elapsed


def run_comprehensive_sequential_nuclei(
    session_dir: str,
    scan_id: Optional[str] = None,
    scan_profile: str = "comprehensive",
    *,
    db: Optional[Any] = None,
    execution_engine: Optional[Any] = None,
    batch_policy: Optional[Any] = None,
    repository_version_id: Optional[str] = None,
    allow_loopback_for_tests: bool = False,
    verify_server_headless: bool = True,
    resume: bool = False,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Phase 7.3.3 Sequential Integration entrypoint:
      - Plans comprehensively via Phase 7.3.1 `SequentialExecutionPlanner`
        against the active PostgreSQL template catalog (no tech/severity narrowing,
        no silent legacy fallback, no WAF bypass).
      - Executes batches cleanly via Phase 7.3.2 `NucleiExecutionEngine` preserving
        Fail-Closed ownership, active catalog, scope/SSRF, egress isolation, and
        output protection invariants.
      - Never reports planned templates as executed without `-tlog`/finding proof,
        and never reports blocked/partial/failed states as clean completion.
    """
    from core.auth_vars_readiness import AuthVarsContext
    from core.db_service import resolve_execution_owner_id
    from core.nuclei_execution_engine import (
        ExecutionAuthorizationError,
        ExecutionConfigurationError,
        ExecutionContext,
        ExecutionRunStatus,
        ExecutionSecurityError,
        NucleiExecutionContract,
        NucleiExecutionEngine,
    )
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.sequential_execution_planner import (
        EphemeralProtectedInputStore,
        PlanIntegrityError,
        RepositoryUnavailableError,
        SequentialExecutionPlanner,
        SequentialPlanningError,
        StagingExecutionBlockedError,
        persist_execution_manifest,
        record_pipeline_stage_metrics,
    )
    from core.session import get_session_execution_context
    from core.template_selection_service import ScanMode
    from database import SessionLocal
    from models.scan import ScanSessions

    start_ts = _safe_monotonic()
    _pipeline_t0 = _safe_perf_counter()
    _pre_plan_phases: Dict[str, float] = {}
    _post_plan_phases: Dict[str, float] = {}
    _pipeline_metrics: Optional[Dict[str, Any]] = None
    _pipeline_attempt_id: Optional[str] = None
    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    scan_profile = normalize_sequential_scan_policy(scan_profile)
    profile_cfg = SecurityScanPlanner().get_profile_config(scan_profile)
    effective_scan_id = scan_id or os.path.basename(os.path.abspath(session_dir))
    try:
        from core.runner import get_active_execution_context
        _pipeline_attempt_id = (get_active_execution_context() or {}).get("attempt_id")
    except Exception:
        _pipeline_attempt_id = None
    if not _pipeline_attempt_id:
        _pipeline_attempt_id = getattr(
            getattr(getattr(get_active_lease_manager(effective_scan_id), "lease", None), "identity", None),
            "attempt_id",
            None,
        )

    def _flush_pipeline_metrics(status: str, error_type: Optional[str] = None) -> None:
        try:
            if _pipeline_metrics is None:
                return
            record_pipeline_stage_metrics(
                session_dir=session_dir,
                metrics_payload=_pipeline_metrics,
                additional_phases_ms=_post_plan_phases,
                status=status,
                error_type=error_type,
                attempt_id=_pipeline_attempt_id,
                pipeline_started_at=_pipeline_t0,
            )
        except Exception:
            pass

    print(
        f"[4/4] Planning and executing comprehensive sequential Nuclei scan (Phase 7.3.3 Comprehensive Planner) [{scan_profile.upper()}]...",
        flush=True,
    )

    try:
        session_exec_ctx = get_session_execution_context(session_dir)
    except Exception as exc:
        err_msg = f"Failed to verify session execution context: {exc}"
        _write_comprehensive_nuclei_outputs(
            session_dir,
            [],
            {
                "tool": "nuclei",
                "selection_strategy": "comprehensive_sequential",
                "status": "blocked_pre_execution",
                "error": err_msg,
                "execution_evidence_complete": False,
                "verified_executed_templates_count": 0,
                "execution_duration_seconds": _elapsed_seconds_since(start_ts),
            },
        )
        if scan_id:
            update_status(scan_id, stage="phase3_vulnerabilities", tool="nuclei", progress=69, log_message=err_msg)
        return False, []

    _record_phase_ms(_pre_plan_phases, "session_context_ms", _pipeline_t0)
    _pt = _safe_perf_counter()
    auth_mode = str(session_exec_ctx.get("authorization_mode") or "public").strip().lower()
    is_lab = auth_mode == "local_lab"
    eff_network_mode = session_exec_ctx.get("network_mode")

    nuclei_targets_file = os.path.join(session_dir, "nuclei_targets.txt")
    targets: List[str] = []
    if os.path.exists(nuclei_targets_file):
        with open(nuclei_targets_file, "r", encoding="utf-8") as tf:
            targets = [line.strip() for line in tf if line.strip()]
    if not targets:
        targets = prepare_nuclei_targets(session_dir, preserve_batch_checkpoints=bool(resume))

    _preserve_prior_partial_nuclei_findings(session_dir)
    clean_nuclei_session_artifacts(session_dir, preserve_batch_checkpoints=bool(resume))
    with open(nuclei_targets_file, "w", encoding="utf-8") as tf:
        for t in targets:
            tf.write(f"{t}\n")

    _record_phase_ms(_pre_plan_phases, "target_prepare_and_cleanup_ms", _pt)
    _pt = _safe_perf_counter()
    active_db = db
    owns_db = False
    if active_db is None:
        active_db = SessionLocal()
        owns_db = True

    protected_store = EphemeralProtectedInputStore()
    try:
        session_row = active_db.query(ScanSessions).filter(ScanSessions.scan_id == effective_scan_id).first()
        db_session_exists = session_row is not None
        resolved_owner = resolve_execution_owner_id(
            active_db,
            scan_id=effective_scan_id,
            authorization_mode=auth_mode,
            bind_session_if_unset=True,
        )
        if resolved_owner is None:
            err_msg = (
                "Authorization failed: trusted non-empty owner_id is required "
                "(development owner context unavailable in production or unconfigured)."
            )
            _write_comprehensive_nuclei_outputs(
                session_dir,
                [],
                {
                    "tool": "nuclei",
                    "selection_strategy": "comprehensive_sequential",
                    "authorization_mode": auth_mode,
                    "status": "blocked_pre_execution",
                    "error": err_msg,
                    "execution_evidence_complete": False,
                    "verified_executed_templates_count": 0,
                    "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                },
            )
            if scan_id:
                update_status(
                    scan_id,
                    stage="phase3_vulnerabilities",
                    tool="nuclei",
                    progress=69,
                    log_message=f"تم حظر تنفيذ Nuclei لغياب owner_id موثوق: {err_msg}",
                )
            return False, []

        owner_str = str(resolved_owner)
        target_hint = str(session_exec_ctx.get("effective_host") or "").strip() or None
        if not target_hint and session_row is not None and getattr(session_row, "target", None) is not None:
            target_hint = str(getattr(session_row.target, "domain_name", None) or "").strip() or None

        _record_phase_ms(_pre_plan_phases, "db_owner_resolve_ms", _pt)
        if scan_id:
            update_status(
                scan_id,
                stage="phase3_vulnerabilities",
                tool="nuclei",
                progress=63,
                tool_status={"nuclei": "running"},
                log_message="جاري التحقق من مستودع القوالب وتخطيط فحص Nuclei الشامل...",
            )
        shared_hl_svc = None
        try:
            if execution_engine is not None:
                hl_svc = getattr(execution_engine, "_hl_svc", None)
            else:
                from core.headless_readiness import HeadlessReadinessService
                shared_hl_svc = HeadlessReadinessService()
                hl_svc = shared_hl_svc
            planner = SequentialExecutionPlanner(db=active_db, headless_readiness_service=hl_svc)
            will_use_external_egress = (
                not is_lab
                and batch_policy is None
                and not allow_loopback_for_tests
                and execution_engine is None
            )
            _plan_kwargs: Dict[str, Any] = {
                "session_dir": session_dir,
                "repository_version_id": repository_version_id,
                "scan_job_id": effective_scan_id,
                "target": target_hint,
                "require_active_version": True,
                "verify_snapshot": True,
                "verify_server_headless": verify_server_headless,
                "allow_loopback_for_tests": allow_loopback_for_tests,
                "protected_input_store": protected_store,
                "owner_id": owner_str,
                "attempt_id": _pipeline_attempt_id,
                "pre_plan_phases_ms": _pre_plan_phases,
                "pipeline_started_at": _pipeline_t0,
            }
            try:
                import inspect as _plan_inspect
                _bp_params = _plan_inspect.signature(planner.build_execution_plan).parameters
                if "external_egress_isolation_active" in _bp_params or any(
                    p.kind == p.VAR_KEYWORD for p in _bp_params.values()
                ):
                    _plan_kwargs["external_egress_isolation_active"] = will_use_external_egress
            except Exception:
                pass
            plan = planner.build_execution_plan(**_plan_kwargs)
            _pt_post = _safe_perf_counter()
            persist_execution_manifest(plan=plan, session_dir=session_dir, scan_id=effective_scan_id)
            _record_phase_ms(_post_plan_phases, "manifest_persist_ms", _pt_post)
            _pipeline_metrics = getattr(plan, "planning_metrics", None)
        except (
            SequentialPlanningError,
            RepositoryUnavailableError,
            StagingExecutionBlockedError,
            PlanIntegrityError,
            ExecutionAuthorizationError,
            ExecutionConfigurationError,
            ExecutionSecurityError,
        ) as p_exc:
            status_str = (
                "blocked_pre_execution"
                if isinstance(p_exc, (StagingExecutionBlockedError, PlanIntegrityError, ExecutionSecurityError))
                else "failed"
            )
            err_msg = str(p_exc)
            _preserved_p = _merge_prior_partial_nuclei_findings(session_dir, [])
            _write_comprehensive_nuclei_outputs(
                session_dir,
                _preserved_p,
                {
                    "tool": "nuclei",
                    "selection_strategy": "comprehensive_sequential",
                    "authorization_mode": auth_mode,
                    "owner_id": owner_str,
                    "status": status_str,
                    "error": err_msg,
                    "finding_count": len(_preserved_p),
                    "partial_findings_preserved": len(_preserved_p),
                    "execution_evidence_complete": False,
                    "verified_executed_templates_count": 0,
                    "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                },
            )
            if scan_id:
                update_status(
                    scan_id,
                    stage="phase3_vulnerabilities",
                    tool="nuclei",
                    progress=69,
                    log_message=f"تعذر إتمام التخطيط الشامل لـ Nuclei ({status_str}): {err_msg[:180]}",
                )
            return False, []
        except Exception as p_exc:
            if is_lifecycle_abort_exception(p_exc):
                raise
            err_msg = f"Unexpected planning error: {p_exc}"
            _preserved_p = _merge_prior_partial_nuclei_findings(session_dir, [])
            _write_comprehensive_nuclei_outputs(
                session_dir,
                _preserved_p,
                {
                    "tool": "nuclei",
                    "selection_strategy": "comprehensive_sequential",
                    "authorization_mode": auth_mode,
                    "owner_id": owner_str,
                    "status": "failed",
                    "error": err_msg,
                    "finding_count": len(_preserved_p),
                    "partial_findings_preserved": len(_preserved_p),
                    "execution_evidence_complete": False,
                    "verified_executed_templates_count": 0,
                    "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                },
            )
            if scan_id:
                update_status(
                    scan_id,
                    stage="phase3_vulnerabilities",
                    tool="nuclei",
                    progress=69,
                    log_message=f"فشل تخطيط Nuclei الشامل: {err_msg[:180]}",
                )
            return False, []

        cov = dict(plan.coverage_statistics or {})
        exec_reqs = dict(plan.execution_requirements or {})
        primary_target = str((plan.authorized_target_scope or {}).get("primary_target") or target_hint or "").strip()
        auth_scopes = list((plan.authorized_target_scope or {}).get("authorized_scopes") or [])

        if scan_id:
            update_status(
                scan_id,
                stage="phase3_vulnerabilities",
                tool="nuclei",
                progress=67,
                log_message=(
                    f"اكتمل التخطيط الشامل لـ Nuclei: مؤهلة={cov.get('total_sequential_eligible_count', 0)}، "
                    f"مخطط للتنفيذ={len(plan.planned_templates)} قالبًا عبر {len(plan.planned_execution_groups)} مجموعات، "
                    f"محجوب تخطيطيًا={len(plan.blocked_templates)}."
                ),
            )

        if not plan.execution_permitted or not plan.planned_templates or not plan.planned_execution_groups:
            reason = plan.staging_block_reason or "No executable template groups passed planning gates."
            status_val = "blocked_pre_execution" if plan.staging_blocked else "blocked_no_eligible_templates"
            _preserved_p = _merge_prior_partial_nuclei_findings(session_dir, [])
            _write_comprehensive_nuclei_outputs(
                session_dir,
                _preserved_p,
                {
                    "tool": "nuclei",
                    "selection_strategy": "comprehensive_sequential",
                    "authorization_mode": auth_mode,
                    "owner_id": owner_str,
                    "repository_version_id": plan.repository_version_id,
                    "templates_version": plan.upstream_templates_version,
                    "classification_policy_version": plan.classification_policy_version,
                    "engine_version": NUCLEI_ENGINE_VERSION,
                    "engine_digest": NUCLEI_ENGINE_DIGEST,
                    "eligible_templates_count": cov.get("total_sequential_eligible_count", 0),
                    "planned_templates_count": len(plan.planned_templates),
                    "blocked_templates_count": len(plan.blocked_templates),
                    "planned_pairs_count": cov.get("planned_template_target_pairs_count", 0),
                    "submitted_templates_count": 0,
                    "verified_executed_templates_count": 0,
                    "verified_errored_templates_count": 0,
                    "unverified_execution_templates_count": 0,
                    "matched_templates_count": 0,
                    "detected_findings_count": 0,
                    "finding_count": len(_preserved_p),
                    "partial_findings_preserved": len(_preserved_p),
                    "execution_evidence_complete": False,
                    "coverage_statistics": cov,
                    "execution_requirements": exec_reqs,
                    "status": status_val,
                    "error": reason,
                    "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                },
            )
            _flush_pipeline_metrics(status_val)
            return False, []

        _pt_setup = _safe_perf_counter()
        seq_auth_ctx = AuthVarsContext.for_sequential_scan(
            target=primary_target,
            authorized_scopes=auth_scopes,
            owner_id=owner_str,
            allow_loopback_for_tests=allow_loopback_for_tests,
            session_dir=session_dir,
        )
        exec_ctx = ExecutionContext(
            scan_job_id=plan.scan_job_id,
            scan_mode=ScanMode.SEQUENTIAL.value,
            owner_id=owner_str,
            primary_target=primary_target,
            authorized_scopes=auth_scopes,
            repository_version_id=plan.repository_version_id,
            session_dir=session_dir,
            auth_vars_context=seq_auth_ctx,
            protected_input_store=protected_store,
            allow_loopback_for_tests=allow_loopback_for_tests,
            require_db_scan_session=db_session_exists,
            authorization_mode=auth_mode,
        )
        contract = NucleiExecutionContract.from_sequential_plan(plan, exec_ctx)
        ext_egress_handle = None
        ext_egress_spec = None
        try:
            if not is_lab and batch_policy is None and not allow_loopback_for_tests and execution_engine is None:
                from core.external_egress_controller import (
                    start_external_egress_controller,
                    stop_external_egress_controller,
                )
                try:
                    ext_egress_handle = start_external_egress_controller(plan.scan_job_id, auth_scopes)
                    ext_egress_spec = ext_egress_handle.spec
                except Exception as eg_exc:
                    if is_lifecycle_abort_exception(eg_exc):
                        raise
                    err_msg = f"external_egress_controller_startup_failed:{eg_exc}"
                    _preserved_p = _merge_prior_partial_nuclei_findings(session_dir, [])
                    _write_comprehensive_nuclei_outputs(
                        session_dir,
                        _preserved_p,
                        {
                            "tool": "nuclei",
                            "selection_strategy": "comprehensive_sequential",
                            "authorization_mode": auth_mode,
                            "owner_id": owner_str,
                            "repository_version_id": plan.repository_version_id,
                            "status": "blocked_pre_execution",
                            "error": err_msg,
                            "finding_count": len(_preserved_p),
                            "partial_findings_preserved": len(_preserved_p),
                            "egress_isolation_mode": "external_egress_controller_unavailable",
                            "egress_isolation_enforced": False,
                            "execution_evidence_complete": False,
                            "verified_executed_templates_count": 0,
                            "coverage_statistics": cov,
                            "execution_requirements": exec_reqs,
                            "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                        },
                    )
                    if scan_id:
                        update_status(scan_id, progress=69, log_message=f"تعذر تشغيل وحدة التحكم بالخروج الشبكي الخارجي: {str(eg_exc)[:160]}")
                    _record_phase_ms(_post_plan_phases, "execution_setup_ms", _pt_setup)
                    _flush_pipeline_metrics("blocked_pre_execution", type(eg_exc).__name__)
                    return False, []

            eff_policy = _build_comprehensive_batch_policy(
                profile_cfg=profile_cfg,
                session_dir=session_dir,
                is_lab=is_lab,
                eff_network_mode=eff_network_mode,
                batch_policy=batch_policy,
                external_egress_ctrl=ext_egress_spec,
                planned_pairs_hint=int(cov.get("planned_template_target_pairs_count") or 0),
            )
            _record_phase_ms(_post_plan_phases, "execution_setup_ms", _pt_setup)
            if scan_id:
                update_status(
                    scan_id,
                    stage="phase3_vulnerabilities",
                    tool="nuclei",
                    progress=69,
                    log_message="جاري التحقق من بيئة العزل الشبكي وسلامة القوالب قبل بدء الدفعات...",
                )
            if owns_db and active_db is not None:
                try:
                    active_db.close()
                except Exception:
                    pass
                active_db = SessionLocal()
            engine = execution_engine or NucleiExecutionEngine(headless_service=shared_hl_svc)
            _pt_exec = _safe_perf_counter()
            try:
                try:
                    _exec_kw: Dict[str, Any] = {
                        "policy": eff_policy,
                        "db": active_db,
                        "verify_template_hashes": True,
                        "verify_live_headless": bool(exec_reqs.get("headless_needed_by_plan", False)),
                    }
                    try:
                        import inspect as _eng_inspect
                        _ep = _eng_inspect.signature(engine.execute).parameters
                        if "resume_checkpoints" in _ep or any(p.kind == p.VAR_KEYWORD for p in _ep.values()):
                            _exec_kw["resume_checkpoints"] = bool(resume)
                    except Exception:
                        pass
                    run_res = engine.execute(contract, **_exec_kw)
                finally:
                    _record_phase_ms(_post_plan_phases, "nuclei_execution_ms", _pt_exec)
            except Exception as stall_exc:
                from core.runner import is_soft_time_limit_exception
                if not (isinstance(stall_exc, ScanStalledError) or is_soft_time_limit_exception(stall_exc)):
                    if isinstance(stall_exc, ScanCancelledException):
                        _flush_pipeline_metrics("cancelled", type(stall_exc).__name__)
                    elif is_lifecycle_abort_exception(stall_exc):
                        _flush_pipeline_metrics("aborted", type(stall_exc).__name__)
                    else:
                        _flush_pipeline_metrics("failed", type(stall_exc).__name__)
                    raise
                _pt_res = _safe_perf_counter()
                _lm_stall = get_active_lease_manager(effective_scan_id)
                _raw_partial = list(getattr(stall_exc, "partial_findings", None) or [])
                _norm_partial = _normalize_nuclei_findings_bounded(_raw_partial, active_db=active_db, max_seconds=8.0)
                _norm_partial = _merge_prior_partial_nuclei_findings(session_dir, _norm_partial)
                setattr(stall_exc, "partial_findings", _norm_partial)
                if _lm_stall is None or _lm_stall.has_ownership():
                    _stall_lease_id = getattr(getattr(_lm_stall, "lease", None), "identity", None)
                    _stall_meta = {
                        "tool": "nuclei",
                        "selection_strategy": "comprehensive_sequential",
                        "authorization_mode": auth_mode,
                        "owner_id": owner_str,
                        "repository_version_id": plan.repository_version_id,
                        "status": "timed_out",
                        "error": str(stall_exc) or "soft_time_limit_exceeded",
                        "execution_evidence_complete": False,
                        "verified_executed_templates_count": int(getattr(stall_exc, "verified_executed_count", 0) or 0),
                        "finding_count": len(_norm_partial),
                        "partial_findings_preserved": len(_norm_partial),
                        "coverage_statistics": cov,
                        "execution_requirements": exec_reqs,
                        "execution_duration_seconds": _elapsed_seconds_since(start_ts),
                    }
                    if _stall_lease_id is not None:
                        _stall_meta["attempt_id"] = getattr(_stall_lease_id, "attempt_id", None)
                        _stall_meta["fencing_token"] = getattr(_stall_lease_id, "fencing_token", None)
                    _write_comprehensive_nuclei_outputs(session_dir, _norm_partial, _stall_meta)
                _record_phase_ms(_post_plan_phases, "result_processing_ms", _pt_res)
                _flush_pipeline_metrics("timed_out", type(stall_exc).__name__)
                raise
        finally:
            if ext_egress_handle is not None:
                from core.external_egress_controller import stop_external_egress_controller
                stop_external_egress_controller(ext_egress_handle)

        _lm_now = get_active_lease_manager(effective_scan_id)
        _lease_id_now = getattr(getattr(_lm_now, "lease", None), "identity", None)
        _cur_att_id = getattr(_lease_id_now, "attempt_id", None)
        _cur_f_tok = getattr(_lease_id_now, "fencing_token", None)

        waf_info_passive: Dict[str, Any] = {}
        if not is_lab:
            try:
                from core.origin_recon import load_waf_bypass_info
                waf_info_passive = load_waf_bypass_info(session_dir)
            except Exception:
                waf_info_passive = {}

        if run_res.status == ExecutionRunStatus.CANCELLED:
            _pt_res = _safe_perf_counter()
            _cancel_reason = run_res.cancellation_reason or "user_requested"
            _partial_findings = _normalize_nuclei_findings_bounded(
                list(run_res.findings or []),
                active_db=active_db,
                max_seconds=8.0,
            )
            _partial_findings = _merge_prior_partial_nuclei_findings(session_dir, _partial_findings)
            if _lm_now is None or _lm_now.has_ownership():
                _cancel_meta = _build_comprehensive_nuclei_metadata(
                    scan_profile=scan_profile,
                    auth_mode=auth_mode,
                    owner_str=owner_str,
                    run_res=run_res,
                    plan=plan,
                    targets=targets,
                    findings=_partial_findings,
                    exec_reqs=exec_reqs,
                    cov=cov,
                    start_ts=start_ts,
                    attempt_id=_cur_att_id,
                    fencing_token=_cur_f_tok,
                    extra={
                        "status": "cancelled",
                        "cancelled": True,
                        "cancellation_reason": _cancel_reason,
                        "execution_evidence_complete": False,
                        "partial_findings_preserved": len(_partial_findings),
                    },
                    waf_info=waf_info_passive,
                )
                _write_comprehensive_nuclei_outputs(
                    session_dir=session_dir,
                    findings=_partial_findings,
                    metadata=_cancel_meta,
                    execution_result_summary=run_res.to_summary_dict(),
                )
            _record_phase_ms(_post_plan_phases, "result_processing_ms", _pt_res)
            _flush_pipeline_metrics("cancelled", "ScanCancelledException")
            cancel_exc = ScanCancelledException(_cancel_reason or f"Scan {effective_scan_id} cancelled.")
            setattr(cancel_exc, "partial_findings", _partial_findings)
            setattr(cancel_exc, "cancellation_reason", _cancel_reason)
            raise cancel_exc

        _pt_res = _safe_perf_counter()
        acct = run_res.template_accounting
        raw_phase733_findings = list(run_res.findings or [])
        findings = _normalize_nuclei_findings_bounded(raw_phase733_findings, active_db=active_db, max_seconds=30.0)
        ok_nuc = (
            run_res.status == ExecutionRunStatus.COMPLETED
            and bool(acct.execution_evidence_complete)
            and int(acct.verified_executed_templates_count or 0) > 0
        )

        metadata = _build_comprehensive_nuclei_metadata(
            scan_profile=scan_profile,
            auth_mode=auth_mode,
            owner_str=owner_str,
            run_res=run_res,
            plan=plan,
            targets=targets,
            findings=findings,
            exec_reqs=exec_reqs,
            cov=cov,
            start_ts=start_ts,
            attempt_id=_cur_att_id,
            fencing_token=_cur_f_tok,
            waf_info=waf_info_passive,
        )
        if ok_nuc:
            try:
                _prior_p = os.path.join(session_dir, "nuclei_prior_partial_findings.json")
                if os.path.isfile(_prior_p):
                    os.remove(_prior_p)
                _cp_dir_done = os.path.join(session_dir, "nuclei_batch_checkpoints")
                if os.path.isdir(_cp_dir_done):
                    shutil.rmtree(_cp_dir_done, ignore_errors=True)
            except Exception:
                pass
        else:
            findings = _merge_prior_partial_nuclei_findings(session_dir, findings)
            metadata["finding_count"] = len(findings)
        _write_comprehensive_nuclei_outputs(
            session_dir=session_dir,
            findings=findings,
            metadata=metadata,
            execution_result_summary=run_res.to_summary_dict(),
        )

        if scan_id:
            if ok_nuc:
                log_msg = (
                    f"اكتمل تنفيذ Nuclei الشامل: تم التحقق من تنفيذ {acct.verified_executed_templates_count}/"
                    f"{acct.planned_templates_count} قالبًا (أدلة -tlog مكتملة)، ورصد {len(findings)} نتيجة."
                )
            else:
                err_hint = (metadata["error"] or run_res.egress_verification_detail or run_res.status.value)[:180]
                log_msg = (
                    f"لم يكتمل تنفيذ Nuclei الشامل (status={run_res.status.value}, "
                    f"executed={acct.verified_executed_templates_count}/{acct.planned_templates_count}): {err_hint}"
                )
            update_status(scan_id, progress=94, log_message=log_msg)

        _record_phase_ms(_post_plan_phases, "result_processing_ms", _pt_res)
        _flush_pipeline_metrics(
            run_res.status.value,
            None if ok_nuc else f"ExecutionStatus_{getattr(run_res.status, 'name', 'INCOMPLETE')}",
        )
        return ok_nuc, findings
    finally:
        protected_store.clear()
        if owns_db and active_db is not None:
            active_db.close()


def run_nuclei(
    session_dir: str,
    scan_id: Optional[str] = None,
    severity: Optional[str] = None,
    scan_profile: str = "comprehensive",
    use_comprehensive_planner: Optional[bool] = None,
    resume: bool = False,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Standard production entrypoint for Nuclei in YemenScan pipeline.
    When `use_comprehensive_planner` (or `YEMENSCAN_USE_COMPREHENSIVE_NUCLEI_PLANNER=true`)
    is active, delegates strictly to Phase 7.3.1/7.3.2 `run_comprehensive_sequential_nuclei`
    without falling back silently to legacy adaptive tags.
    """
    use_comp = (
        bool(use_comprehensive_planner)
        if use_comprehensive_planner is not None
        else os.getenv("YEMENSCAN_USE_COMPREHENSIVE_NUCLEI_PLANNER", "false").strip().lower()
        in ("1", "true", "yes", "on")
    )
    if use_comp:
        return run_comprehensive_sequential_nuclei(
            session_dir=session_dir,
            scan_id=scan_id,
            scan_profile=scan_profile,
            resume=resume,
        )

    import time
    print(f"[4/4] Running adaptive ProjectDiscovery Nuclei scan [{scan_profile.upper()}]...", flush=True)

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    # Load profile config from matrix
    from core.security_scan_planner import SecurityScanPlanner, VALID_SCAN_PROFILES
    if scan_profile not in VALID_SCAN_PROFILES:
        scan_profile = "safe"
    _planner = SecurityScanPlanner()
    profile_cfg = _planner.get_profile_config(scan_profile)

    nuclei_targets_file = os.path.join(session_dir, "nuclei_targets.txt")
    targets: List[str] = []
    if os.path.exists(nuclei_targets_file):
        with open(nuclei_targets_file, "r", encoding="utf-8") as tf:
            targets = [line.strip() for line in tf if line.strip()]

    if not targets:
        targets = prepare_nuclei_targets(session_dir, preserve_batch_checkpoints=bool(resume))

    if not targets:
        print("[!] No live targets found for Nuclei.", flush=True)
        return True, []

    # Clean previous run execution artifacts (keep targets)
    clean_nuclei_session_artifacts(session_dir, preserve_batch_checkpoints=bool(resume))
    # Rewrite targets file after cleaning
    with open(os.path.join(session_dir, "nuclei_targets.txt"), "w", encoding="utf-8") as tf:
        for t in targets:
            tf.write(f"{t}\n")

    write_nuclei_template_manifest(session_dir)

    target_templates_dir = NUCLEI_RUNTIME_TEMPLATES_DIR if os.path.exists(NUCLEI_RUNTIME_TEMPLATES_DIR) else NUCLEI_TEMPLATES_OFFICIAL_DIR
    if not os.path.exists(target_templates_dir):
        err_msg = f"Nuclei templates directory not found at: {target_templates_dir}"
        print(f"[-] Error: {err_msg}", flush=True)
        with open(os.path.join(session_dir, "nuclei_stderr.log"), "w", encoding="utf-8") as ef:
            ef.write(err_msg + "\n")
        with open(os.path.join(session_dir, "nuclei_findings.json"), "w", encoding="utf-8") as ff:
            json.dump([], ff, ensure_ascii=False, indent=2)
        metadata = {
            "tool": "nuclei",
            "selection_strategy": "adaptive",
            "engine_version": NUCLEI_ENGINE_VERSION,
            "engine_digest": NUCLEI_ENGINE_DIGEST,
            "templates_version": NUCLEI_TEMPLATES_VERSION,
            "templates_commit": NUCLEI_TEMPLATES_COMMIT,
            "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
            "input_count": len(targets),
            "profile_count": 0,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "out_of_scope_count": 0,
            "finding_count": 0,
            "status": "failed",
            "error": err_msg,
            "execution_duration_seconds": 0.0
        }
        with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
        return False, []

    # 1. Generate Adaptive Scan Plan with comprehensive uncapped templates
    # [Phase 7.3.1 Integration Seam] Phase 7.3.2 will switch this call site to
    # `plan_sequential_nuclei_execution(...)` + `validate_plan_for_execution(...)`
    # driving the shared Nuclei executor (never activated in Phase 7.3.1).
    is_uncapped = profile_cfg.get("uncapped_templates", True)
    scan_plan = generate_nuclei_scan_plan(session_dir, origins=targets, uncapped=is_uncapped)
    profiles = scan_plan.get("profiles", [])

    if not profiles or scan_plan["summary"]["selected_template_count"] == 0:
        print("[!] No matching templates selected for current targets.", flush=True)
        with open(os.path.join(session_dir, "nuclei_findings.json"), "w", encoding="utf-8") as ff:
            json.dump([], ff, ensure_ascii=False, indent=2)
        metadata = {
            "tool": "nuclei",
            "selection_strategy": "adaptive",
            "engine_version": NUCLEI_ENGINE_VERSION,
            "engine_digest": NUCLEI_ENGINE_DIGEST,
            "templates_version": NUCLEI_TEMPLATES_VERSION,
            "templates_commit": NUCLEI_TEMPLATES_COMMIT,
            "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
            "input_count": len(targets),
            "profile_count": len(profiles),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "out_of_scope_count": 0,
            "finding_count": 0,
            "baseline_template_count": scan_plan["summary"].get("baseline_template_count", 0),
            "technology_template_count": scan_plan["summary"].get("technology_template_count", 0),
            "discovery_template_count": scan_plan["summary"].get("discovery_template_count", 0),
            "selected_template_count": 0,
            "skipped_due_to_template_budget": 0,
            "estimated_request_count": 0,
            "circuit_breaker_triggered": False,
            "circuit_breaker_trip_count": 0,
            "status": "completed",
            "execution_duration_seconds": 0.0
        }
        with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
        return True, []

    if scan_id:
        update_status(
            scan_id,
            stage="phase3_vulnerabilities",
            tool="nuclei",
            progress=70,
            log_message=f"تشغيل فحص Nuclei التكيفي الآمن ضد {len(targets)} أهداف عبر {len(profiles)} مجموعات فحص..."
        )

    extra_vols = [(target_templates_dir, "/opt/nuclei-templates")]
    combined_raw_path = os.path.join(session_dir, "nuclei_raw.jsonl")
    with open(combined_raw_path, "w", encoding="utf-8") as crf:
        pass  # initialize empty file

    # Check execution context (isolated local_lab vs public) and WAF Bypass
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    is_lab = exec_ctx.get("authorization_mode") == "local_lab"
    eff_network_mode = exec_ctx.get("network_mode")

    origin_extra_hosts: Optional[Dict[str, str]] = None
    waf_info: Dict[str, Any] = {}
    waf_bypassed: bool = False
    origin_ip: Optional[str] = None
    if not is_lab:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)

    # WAF Evasion Engine (Active when WAF is present without verified origin, or in deep profile)
    from core.waf_evasion import WAFEvasionEngine
    evasion_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir, scan_profile=scan_profile)
    nuclei_evasion_args = WAFEvasionEngine.build_nuclei_args(evasion_cfg)
    if evasion_cfg.evasion_active:
        print(f"[*] [WAF Evasion] Enabled WAF evasion headers in Nuclei ({len(evasion_cfg.spoofed_headers)} trusted headers + browser profile).", flush=True)

    all_stderr = []
    start_time = time.time()
    circuit_breaker_triggered = False
    circuit_breaker_trip_count = 0
    executed_any_profile = False
    any_profile_succeeded = False

    for p_idx, profile in enumerate(profiles, start=1):
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} cancelled.")

        profile_id = profile["profile_id"]
        profile_targets = profile.get("targets") or profile.get("origins") or []
        selected_templates = profile["selected_templates"]

        if not profile_targets or not selected_templates:
            continue

        # Fail-closed validation: verify that every selected template exists on disk in target_templates_dir
        for st in selected_templates:
            rel_p = st.get("relative_path") or st.get("source_path") or ""
            rel_p = rel_p.lstrip("/\\").replace("/", os.sep).replace("\\", os.sep)
            local_tpl_file = os.path.join(target_templates_dir, rel_p)
            if not os.path.exists(local_tpl_file):
                official_file = os.path.join(NUCLEI_TEMPLATES_OFFICIAL_DIR, rel_p)
                if os.path.exists(official_file):
                    try:
                        os.makedirs(os.path.dirname(local_tpl_file), exist_ok=True)
                        shutil.copy2(official_file, local_tpl_file)
                    except Exception:
                        pass
            if not os.path.exists(local_tpl_file):
                tid = st.get("template_id") or st.get("id") or "unknown"
                err_msg = f"Runtime template missing: {tid} at {local_tpl_file}"
                print(f"[-] Nuclei scan configuration error: {err_msg}", flush=True)
                metadata = {
                    "tool": "nuclei",
                    "status": "configuration_error",
                    "missing_template_id": tid,
                    "error": err_msg,
                    "engine_version": NUCLEI_ENGINE_VERSION,
                    "engine_digest": NUCLEI_ENGINE_DIGEST,
                    "templates_version": NUCLEI_TEMPLATES_VERSION,
                    "templates_commit": NUCLEI_TEMPLATES_COMMIT,
                    "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
                    "input_count": len(targets),
                    "profile_count": len(profiles),
                    "raw_count": 0,
                    "valid_count": 0,
                    "invalid_count": 0,
                    "duplicate_count": 0,
                    "out_of_scope_count": 0,
                    "finding_count": 0,
                    "execution_duration_seconds": 0.0
                }
                with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
                    json.dump(metadata, mf, ensure_ascii=False, indent=2)
                raise RuntimeTemplateMissingError(tid, err_msg)

        # Write profile targets file
        targets_filename = f"nuclei_targets_{profile_id}.txt"
        with open(os.path.join(session_dir, targets_filename), "w", encoding="utf-8") as ptf:
            for pt in profile_targets:
                ptf.write(f"{pt}\n")

        # Write profile selected templates file
        tpls_filename = f"selected_templates_{profile_id}.txt"
        prefer_local = os.getenv("PREFER_LOCAL_TOOLS", "false").lower() in ("true", "1", "yes")
        with open(os.path.join(session_dir, tpls_filename), "w", encoding="utf-8") as ptlf:
            for st in selected_templates:
                if prefer_local:
                    rel_p = (st.get("relative_path") or "").lstrip("/\\")
                    local_tpl = os.path.normpath(os.path.join(target_templates_dir, rel_p)).replace("\\", "/")
                    if os.path.exists(local_tpl):
                        ptlf.write(f"{local_tpl}\n")
                    else:
                        ptlf.write(f"{st['container_path']}\n")
                else:
                    ptlf.write(f"{st['container_path']}\n")

        raw_filename = f"nuclei_raw_{profile_id}.jsonl"
        effective_severity = (severity or os.getenv("NUCLEI_SEVERITY", "info,low,medium,high,critical")).strip()

        # Profile-driven Nuclei parameters capped by admin-managed platform settings (IAM.5.5 / IAM.6.5)
        _raw_rl = int(profile_cfg.get("nuclei_rate_limit", 10))
        _raw_c = int(profile_cfg.get("nuclei_concurrency", 5))
        try:
            from core.platform_settings import apply_nuclei_platform_ceilings
            _eff_rl, _eff_c = apply_nuclei_platform_ceilings(_raw_rl, _raw_c)
        except Exception:
            _eff_rl, _eff_c = _raw_rl, _raw_c
        _nuclei_rate_limit   = str(_eff_rl)
        _nuclei_concurrency  = str(_eff_c)
        _nuclei_timeout      = str(profile_cfg.get("nuclei_timeout", 5))
        _nuclei_retries      = str(profile_cfg.get("nuclei_retries", 0))
        _nuclei_exclude_tags = ",".join(
            profile_cfg.get("nuclei_exclude_tags", ["dos", "fuzz", "bruteforce", "intrusive", "local"])
        )

        args = [
            "-l", f"/data/{targets_filename}",
            "-t", f"/data/{tpls_filename}",
            "-jsonl",
            "-o", f"/data/{raw_filename}",
            "-severity", effective_severity,
            "-pt", "http",
            "-etags", _nuclei_exclude_tags,
            "-dut",
            "-ni",
        ]
        if not eff_network_mode:
            args.append("-lna")
        args.extend([
            "-iv", "4",
            "-irr",
            "-rl", _nuclei_rate_limit,
            "-c", _nuclei_concurrency,
            "-bs", "5",
            "-timeout", _nuclei_timeout,
            "-retries", _nuclei_retries,
            "-duc",
            "-nc",
            "-silent"
        ])
        if nuclei_evasion_args:
            args.extend(nuclei_evasion_args)

        # Profile execution timeout: driven by matrix profile config and uncapped safe execution
        p_timeout = max(
            profile_cfg.get("container_timeout_nuclei_min", 180),
            min(
                profile_cfg.get("container_timeout_nuclei_max", 3600),
                len(selected_templates) * profile_cfg.get("container_timeout_nuclei_per_template", 8)
            )
        )

        print(f"[*] Running scan group {p_idx}/{len(profiles)} ({len(selected_templates)} selected templates against {len(profile_targets)} target(s))...", flush=True)

        nuc_docker_kwargs: Dict[str, Any] = {
            "image": NUCLEI_DOCKER_IMAGE,
            "args": args,
            "volume_dir": session_dir,
            "timeout": p_timeout,
            "extra_volumes": extra_vols,
            "scan_id": scan_id,
            "extra_hosts": origin_extra_hosts,
        }
        if eff_network_mode is not None:
            nuc_docker_kwargs["network_mode"] = eff_network_mode

        success, output = run_docker_tool(**nuc_docker_kwargs)

        executed_any_profile = True
        if success:
            any_profile_succeeded = True

        if output:
            all_stderr.append(f"--- Profile {profile_id} ---\n{output}\n")

        if not success:
            print(f"[-] Error running scan group {profile_id}: {output}", flush=True)

        # Append raw output lines to combined raw file
        profile_raw_path = os.path.join(session_dir, raw_filename)
        if os.path.exists(profile_raw_path) and os.path.getsize(profile_raw_path) > 0:
            any_profile_succeeded = True
        if os.path.exists(profile_raw_path):
            with open(profile_raw_path, "r", encoding="utf-8", errors="replace") as prf:
                with open(combined_raw_path, "a", encoding="utf-8") as crf:
                    for line in prf:
                        if line.strip():
                            crf.write(line.strip() + "\n")
            try:
                os.remove(profile_raw_path)
            except Exception:
                pass

        # Clean temporary profile-specific targets and template files
        try:
            ptf_path = os.path.join(session_dir, targets_filename)
            if os.path.exists(ptf_path):
                os.remove(ptf_path)
            ptlf_path = os.path.join(session_dir, tpls_filename)
            if os.path.exists(ptlf_path):
                os.remove(ptlf_path)
        except Exception:
            pass

    duration = time.time() - start_time

    # Save accumulated stderr log
    if all_stderr:
        with open(os.path.join(session_dir, "nuclei_stderr.log"), "w", encoding="utf-8") as ef:
            ef.write("".join(all_stderr))

    if executed_any_profile and not any_profile_succeeded:
        err_msg = "".join(all_stderr) or "Docker execution failed for all profiles"
        metadata = {
            "tool": "nuclei",
            "selection_strategy": "adaptive",
            "engine_version": NUCLEI_ENGINE_VERSION,
            "engine_digest": NUCLEI_ENGINE_DIGEST,
            "templates_version": NUCLEI_TEMPLATES_VERSION,
            "templates_commit": NUCLEI_TEMPLATES_COMMIT,
            "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
            "input_count": len(targets),
            "profile_count": len(profiles),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "out_of_scope_count": 0,
            "finding_count": 0,
            "status": "failed",
            "error": err_msg,
            "execution_duration_seconds": round(duration, 2)
        }
        with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
        with open(os.path.join(session_dir, "nuclei_findings.json"), "w", encoding="utf-8") as ff:
            json.dump([], ff, ensure_ascii=False, indent=2)
        if scan_id:
            update_status(
                scan_id,
                progress=94,
                log_message=f"فشل تشغيل فحص Nuclei: {err_msg[:100]}"
            )
        return False, []

    # Parse combined findings
    valid_origins = set(targets)
    parsed_findings, counts = parse_nuclei_json_output(combined_raw_path, valid_target_origins=valid_origins)

    if waf_bypassed:
        for f in parsed_findings:
            f["waf_bypassed"] = True
            f["origin_ip"] = origin_ip
            f["bypassed_origin"] = True

    # Save parsed findings
    nuclei_output_file = os.path.join(session_dir, "nuclei_findings.json")
    with open(nuclei_output_file, "w", encoding="utf-8") as f:
        json.dump(parsed_findings, f, ensure_ascii=False, indent=2)

    # Write comprehensive metadata
    summary = scan_plan.get("summary", {})
    metadata = {
        "tool": "nuclei",
        "selection_strategy": "adaptive",
        "engine_version": NUCLEI_ENGINE_VERSION,
        "engine_digest": NUCLEI_ENGINE_DIGEST,
        "templates_version": NUCLEI_TEMPLATES_VERSION,
        "templates_commit": NUCLEI_TEMPLATES_COMMIT,
        "templates_checksum": NUCLEI_TEMPLATES_CHECKSUM,
        "input_count": len(targets),
        "profile_count": len(profiles),
        "waf_bypassed": False,
        "origin_ip": None,
        "resolved_to_origin": False,
        "waf_provider": waf_info.get("waf_provider", "None detected"),
        "is_behind_waf": bool(waf_info.get("is_behind_waf", False)),
        "cdn_detected": bool(waf_info.get("cdn_detected", False)),
        "waf_routing_policy": "direct_unmodified",
        "baseline_template_count": summary.get("baseline_template_count", 0),
        "technology_template_count": summary.get("technology_template_count", 0),
        "discovery_template_count": summary.get("discovery_template_count", 0),
        "selected_template_count": summary.get("selected_template_count", 0),
        "skipped_due_to_template_budget": summary.get("skipped_due_to_template_budget", 0),
        "estimated_request_count": summary.get("estimated_request_count", 0),
        "request_budget": 500,
        "rate_limit": 10,
        "concurrency": 5,
        "budget_limited": summary.get("budget_limited", False),
        "raw_count": counts["raw_count"],
        "valid_count": counts["valid_count"],
        "invalid_count": counts["invalid_count"],
        "duplicate_count": counts["duplicate_count"],
        "out_of_scope_count": counts["out_of_scope_count"],
        "finding_count": len(parsed_findings),
        "circuit_breaker_triggered": circuit_breaker_triggered,
        "circuit_breaker_trip_count": circuit_breaker_trip_count,
        "load_protection": "preventive_controls",
        "preventive_load_controls": True,
        "circuit_breaker_telemetry": "requires_upstream_proxy",
        "status": "completed",
        "execution_duration_seconds": round(duration, 2)
    }
    with open(os.path.join(session_dir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
        json.dump(metadata, mf, ensure_ascii=False, indent=2)

    if scan_id:
        update_status(
            scan_id,
            progress=94,
            log_message=f"اكتمل فحص Nuclei التكيفي الآمن: تم فحص {summary.get('selected_template_count', 0)} قوالب بنجاح، ورصد {len(parsed_findings)} ملاحظة وثغرة أمنية."
        )

    # Clean any residual profile-specific temporary files
    try:
        for f in os.listdir(session_dir):
            if f.startswith(("selected_templates_profile-", "nuclei_targets_profile-", "nuclei_raw_profile-")):
                try:
                    os.remove(os.path.join(session_dir, f))
                except Exception:
                    pass
    except Exception:
        pass

    return True, parsed_findings

def run_optimized_nuclei(
    session_dir: str,
    live_targets_file: str = "nuclei_targets.txt",
    tech_list: Optional[List[str]] = None,
    scan_id: Optional[str] = None
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Maintains compatibility with pipeline callers while routing strictly
    through the official safe Nuclei engine.
    """
    if tech_list:
        tech_profile_file = os.path.join(session_dir, "tech_profile.json")
        try:
            profile_data = {}
            if os.path.exists(tech_profile_file):
                with open(tech_profile_file, "r", encoding="utf-8") as pf:
                    profile_data = json.load(pf)
            profile_data["tech_list"] = tech_list
            with open(tech_profile_file, "w", encoding="utf-8") as pf:
                json.dump(profile_data, pf, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return run_nuclei(session_dir=session_dir, scan_id=scan_id)

def run_standalone_nuclei(
    target_url: str,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    **kwargs
) -> List[Dict[str, Any]]:
    """
    Backward-compatible entrypoint for standalone Nuclei execution.
    Delegates to core.nuclei_standalone.run_standalone_nuclei while binding
    run_docker_tool to respect active test patches.
    """
    kwargs.setdefault("run_docker_tool_fn", run_docker_tool)
    return _run_standalone_nuclei_impl(
        target_url=target_url,
        category=category,
        severity=severity,
        tags=tags,
        rate_limit=rate_limit,
        concurrency=concurrency,
        **kwargs
    )

_WAPITI_CSP_DIRECTIVE_RE = re.compile(
    r'CSP\s+(?:attribute\s+)?"([a-z0-9-]+)"',
    re.IGNORECASE,
)
_WAPITI_HEADER_NAME_RE = re.compile(
    r'\b(X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Content-Security-Policy|Referrer-Policy|Permissions-Policy|X-XSS-Protection)\b',
    re.IGNORECASE,
)
_WAPITI_COOKIE_NAME_RE = re.compile(
    r'\bcookie\s+["\']?([a-zA-Z0-9_.-]+)["\']?',
    re.IGNORECASE,
)

_SEVERITY_RANK_MAP: Dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
    "INFO": 1,
    "NONE": 0,
    "UNKNOWN": -1,
}


def _extract_wapiti_structured_subkey(vuln_category: str, occ: Dict[str, Any]) -> str:
    """
    Derives a deterministic structured violation discriminator from Wapiti's structured
    fields (`method`, `module`, `wstg`) plus fixed structured directive/header/cookie
    identifiers when Wapiti groups multiple distinct checks under one category (e.g., CSP
    directives `default-src` vs `script-src` vs `base-uri`).
    NEVER uses volatile free-form prose/body text as the sole identity key.
    """
    cat_low = str(vuln_category or "").strip().lower()
    method = str(occ.get("method") or "GET").strip().upper()
    module = str(occ.get("module") or "").strip().lower()
    raw_wstg = occ.get("wstg")
    wstg_key = ",".join(sorted(str(w).strip().upper() for w in raw_wstg if str(w).strip())) if isinstance(raw_wstg, list) else ""
    info_str = str(occ.get("info") or "")

    sub_token = ""
    if "csp" in cat_low or "content security policy" in cat_low:
        m = _WAPITI_CSP_DIRECTIVE_RE.search(info_str)
        if m:
            sub_token = f"csp:{m.group(1).lower()}"
        elif "not set" in info_str.lower() or "missing" in info_str.lower():
            sub_token = "csp:not_set"
    elif "header" in cat_low or "hsts" in cat_low or "clickjacking" in cat_low or "mime" in cat_low:
        m = _WAPITI_HEADER_NAME_RE.search(info_str)
        if m:
            sub_token = f"header:{m.group(1).lower()}"
    elif "cookie" in cat_low or "httponly" in cat_low or "secure flag" in cat_low:
        m = _WAPITI_COOKIE_NAME_RE.search(info_str)
        if m:
            sub_token = f"cookie:{m.group(1).lower()}"

    return f"{method}|{module}|{wstg_key}|{sub_token}"


def _canonical_evidence_sort_key(ev: Any) -> str:
    if isinstance(ev, dict):
        return json.dumps(
            {
                "method": ev.get("method"),
                "path": ev.get("path"),
                "parameter": ev.get("parameter"),
                "module": ev.get("module"),
                "subkey": ev.get("subkey"),
                "wapiti_level": ev.get("wapiti_level"),
                "severity": ev.get("severity"),
                "info": ev.get("info"),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
    return str(ev)


def _merge_wapiti_finding_pair(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    """
    Order-independent merge for two Wapiti findings sharing an identity or correlation
    group:
      - Preserves EVERY individual evidence entry with its original `wapiti_level` & `severity`.
      - Computes group severity as the highest valid official level/severity observed
        (NEVER First-Seen Wins, NEVER modifying individual violation severities).
      - Uses deterministic tie-breaking so reversing input order produces identical output.
    """
    def _rank_tuple(item: Dict[str, Any]) -> Tuple[int, int, int, str, str, str]:
        wl = item.get("wapiti_level")
        wl_rank = wl if (isinstance(wl, int) and not isinstance(wl, bool)) else -1
        sev_rank = _SEVERITY_RANK_MAP.get(str(item.get("severity") or "UNKNOWN").upper(), -1)
        is_https = 1 if str(item.get("url") or "").lower().startswith("https://") else 0
        # Deterministic lexical tie-breakers (inverted via string comparison below)
        return (
            sev_rank,
            wl_rank,
            is_https,
            str(item.get("wapiti_subkey") or ""),
            str(item.get("url") or ""),
            str(item.get("finding_id") or item.get("id") or ""),
        )

    if _rank_tuple(incoming) > _rank_tuple(existing):
        primary = dict(incoming)
        secondary = existing
    else:
        primary = dict(existing)
        secondary = incoming

    # Collect all valid observed Wapiti levels across both items & their evidence lists
    observed_levels: Set[int] = set()
    for src_item in (primary, secondary):
        wl = src_item.get("wapiti_level")
        if isinstance(wl, int) and not isinstance(wl, bool):
            observed_levels.add(wl)
        for lv in (src_item.get("wapiti_levels_observed") or []):
            if isinstance(lv, int) and not isinstance(lv, bool):
                observed_levels.add(lv)
        for ev in (src_item.get("evidence") or []):
            if isinstance(ev, dict):
                ev_l = ev.get("wapiti_level")
                if isinstance(ev_l, int) and not isinstance(ev_l, bool):
                    observed_levels.add(ev_l)

    sorted_levels = sorted(observed_levels)
    if sorted_levels:
        max_lvl = sorted_levels[-1]
        _, max_sev = normalize_wapiti_level(max_lvl)
        primary["wapiti_level"] = max_lvl
        primary["wapiti_levels_observed"] = sorted_levels
        primary["severity"] = max_sev
        primary["scanner_severity"] = max_sev
        primary["source_severity"] = max_sev
    else:
        primary["wapiti_levels_observed"] = []

    # Deduplicate and deterministically sort evidence without altering individual entries
    ev_map: Dict[str, Any] = {}
    for ev in list(primary.get("evidence") or []) + list(secondary.get("evidence") or []):
        k = _canonical_evidence_sort_key(ev)
        if k not in ev_map:
            ev_map[k] = ev
    primary["evidence"] = [ev_map[k] for k in sorted(ev_map.keys())]

    # Preserve response_evidence headers/body when secondary had richer protocol capture
    p_re = dict(primary.get("response_evidence") or {})
    s_re = dict(secondary.get("response_evidence") or {})
    if s_re:
        if not p_re.get("headers") and s_re.get("headers"):
            p_re["headers"] = dict(s_re["headers"])
        if not p_re.get("content_type") and s_re.get("content_type"):
            p_re["content_type"] = s_re["content_type"]
        if p_re.get("status_code") is None and s_re.get("status_code") is not None:
            p_re["status_code"] = s_re["status_code"]
        if not p_re.get("body_excerpt") and s_re.get("body_excerpt"):
            p_re["body_excerpt"] = s_re["body_excerpt"]
        primary["response_evidence"] = p_re

    # Preserve WAF/Origin metadata
    primary["waf_bypassed"] = bool(primary.get("waf_bypassed") or secondary.get("waf_bypassed"))
    primary["bypassed_origin"] = bool(primary.get("bypassed_origin") or secondary.get("bypassed_origin"))
    if not primary.get("origin_ip") and secondary.get("origin_ip"):
        primary["origin_ip"] = secondary.get("origin_ip")

    return primary


def deduplicate_wapiti_findings(findings_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Order-independent deduplication of Wapiti findings by `finding_id`.
    Replaces First-Seen Wins so higher-severity duplicates are NEVER dropped and
    distinct structured violations (different `finding_id`) are ALL preserved.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in findings_list or []:
        fid = str(item.get("finding_id") or item.get("id") or "")
        if not fid:
            continue
        if fid not in by_id:
            by_id[fid] = dict(item)
        else:
            by_id[fid] = _merge_wapiti_finding_pair(by_id[fid], item)

    return sorted(
        by_id.values(),
        key=lambda x: (
            -_SEVERITY_RANK_MAP.get(str(x.get("severity") or "UNKNOWN").upper(), -1),
            str(x.get("url") or ""),
            str(x.get("wapiti_category") or x.get("source_rule") or ""),
            str(x.get("wapiti_subkey") or ""),
            str(x.get("finding_id") or ""),
        ),
    )


def merge_wapiti_raw_outputs(
    combined_raw: Dict[str, Any],
    rdata: Dict[str, Any],
    origin: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Aggregates per-origin Wapiti raw JSON outputs into `combined_raw` while strictly
    preserving `vulnerabilities`, `anomalies`, `additionals`, `classifications`, and
    `infos` with source provenance and non-destructive conflict retention.
    """
    if not isinstance(rdata, dict):
        return combined_raw

    for bucket in ("vulnerabilities", "anomalies", "additionals"):
        combined_raw.setdefault(bucket, {})
        b_data = rdata.get(bucket)
        if isinstance(b_data, dict):
            for cat_name, items in b_data.items():
                if isinstance(items, list):
                    combined_raw[bucket].setdefault(cat_name, []).extend(items)

    combined_raw.setdefault("classifications", {})
    raw_classifs = rdata.get("classifications")
    if isinstance(raw_classifs, dict):
        for cat_name, cls_obj in raw_classifs.items():
            if not isinstance(cls_obj, dict):
                continue
            existing_cls = combined_raw["classifications"].get(cat_name)
            if existing_cls is None:
                entry = dict(cls_obj)
                if origin:
                    entry["_sources"] = [origin]
                combined_raw["classifications"][cat_name] = entry
            else:
                # Compare core classification fields excluding metadata keys
                core_existing = {k: v for k, v in existing_cls.items() if not k.startswith("_")}
                core_incoming = {k: v for k, v in cls_obj.items() if not k.startswith("_")}
                if origin:
                    srcs = list(existing_cls.get("_sources") or [])
                    if origin not in srcs:
                        srcs.append(origin)
                    existing_cls["_sources"] = srcs
                if core_incoming != core_existing:
                    variants = list(existing_cls.get("_conflict_variants") or [])
                    variant_rec = {"origin": origin, "classification": core_incoming}
                    if variant_rec not in variants:
                        variants.append(variant_rec)
                    existing_cls["_conflict_variants"] = variants

    combined_raw.setdefault("infos", {})
    if "infos" in rdata and isinstance(rdata["infos"], dict):
        for ik, iv in rdata["infos"].items():
            if ik not in combined_raw["infos"]:
                combined_raw["infos"][ik] = iv
            elif ik == "blocked_crawler_request_count":
                combined_raw["infos"][ik] += iv
            elif ik == "blocked_method_counts" and isinstance(iv, dict):
                for m_k, m_v in iv.items():
                    combined_raw["infos"].setdefault(ik, {})[m_k] = combined_raw["infos"].get(ik, {}).get(m_k, 0) + m_v

    return combined_raw


_WAPITI_SECRET_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*:\s*)([^\r\n]+)"
)
_WAPITI_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|session|auth|csrf|jwt)=([^&\s'\"]+)"
)
_WAPITI_CURL_SECRET_HEADER_RE = re.compile(
    r"(?i)(-H\s+['\"]\s*(?:cookie|authorization|x-api-key)\s*:\s*)([^'\"]+)(['\"])"
)


def _redact_wapiti_evidence_secrets(text: str) -> str:
    """Redacts session cookies, auth headers, and sensitive key=value tokens from Wapiti request evidence."""
    if not text:
        return text
    out = _WAPITI_SECRET_HEADER_RE.sub(lambda m: m.group(1) + "***REDACTED***", str(text))
    out = _WAPITI_CURL_SECRET_HEADER_RE.sub(lambda m: m.group(1) + "***REDACTED***" + m.group(3), out)
    out = _WAPITI_SECRET_KV_RE.sub(lambda m: m.group(1) + "=***REDACTED***", out)
    return out


def _redact_wapiti_headers_map(hdrs: Dict[str, str]) -> Dict[str, str]:
    redacted: Dict[str, str] = {}
    for hk, hv in (hdrs or {}).items():
        if str(hk).lower() in ("set-cookie", "cookie", "authorization", "proxy-authorization"):
            parts = [p.split("=", 1)[0] + "=***REDACTED***" if "=" in p else "***REDACTED***" for p in str(hv or "").splitlines()]
            redacted[hk] = "\n".join(parts)
        else:
            redacted[hk] = hv
    return redacted


def parse_wapiti_json_output(
    raw_path: str,
    target_origin: str
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Parses official Wapiti JSON output into normalized findings schema.
    Extracts vulnerabilities from data["vulnerabilities"].
    """
    if not os.path.exists(raw_path):
        return [], {"raw_count": 0, "finding_count": 0}

    findings: List[Dict[str, Any]] = []
    raw_items_count = 0

    try:
        with open(raw_path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except Exception:
        return [], {"raw_count": 0, "finding_count": 0}

    vulns_dict = data.get("vulnerabilities", {})
    classifications_dict = data.get("classifications", {}) if isinstance(data.get("classifications"), dict) else {}
    for vuln_category, occurrences in vulns_dict.items():
        if not isinstance(occurrences, list):
            continue
        cat_classif = classifications_dict.get(vuln_category)
        cat_refs = cat_classif.get("ref") if isinstance(cat_classif, dict) else None
        for occ in occurrences:
            raw_items_count += 1
            path = occ.get("path") or ""
            param = occ.get("parameter") or ""
            method = occ.get("method") or "GET"
            info = occ.get("info") or ""
            http_req = _redact_wapiti_evidence_secrets(occ.get("http_request") or "")
            curl_cmd = _redact_wapiti_evidence_secrets(occ.get("curl_command") or "")
            raw_level = occ.get("level")
            wapiti_level, severity = normalize_wapiti_level(raw_level)
            wapiti_module = str(occ.get("module") or "").strip() or None
            raw_wstg = occ.get("wstg")
            wapiti_wstg = [str(w).strip() for w in raw_wstg if str(w).strip()] if isinstance(raw_wstg, list) else []

            # Layer 2: Evidence-Aware Normalization — preserve raw HTTP response context
            detail_obj = occ.get("detail") if isinstance(occ.get("detail"), dict) else {}
            resp_obj = detail_obj.get("response") if isinstance(detail_obj.get("response"), dict) else {}
            resp_status = resp_obj.get("status_code")
            try:
                resp_status_int = int(resp_status) if resp_status is not None else None
            except (TypeError, ValueError):
                resp_status_int = None

            resp_headers_map: Dict[str, str] = {}
            raw_hdrs = resp_obj.get("headers")
            if isinstance(raw_hdrs, dict):
                for hk, hv in raw_hdrs.items():
                    if hk:
                        k_low = str(hk).lower()
                        val_str = str(hv or "")
                        if k_low in resp_headers_map and k_low == "set-cookie":
                            resp_headers_map[k_low] = f"{resp_headers_map[k_low]}\n{val_str}"
                        else:
                            resp_headers_map[k_low] = val_str
            elif isinstance(raw_hdrs, list):
                for pair in raw_hdrs:
                    if isinstance(pair, (list, tuple)) and len(pair) >= 2 and pair[0]:
                        k_low = str(pair[0]).lower()
                        val_str = str(pair[1] or "")
                        if k_low in resp_headers_map and k_low == "set-cookie":
                            resp_headers_map[k_low] = f"{resp_headers_map[k_low]}\n{val_str}"
                        else:
                            resp_headers_map[k_low] = val_str

            resp_headers_map = _redact_wapiti_headers_map(resp_headers_map)
            resp_location = resp_headers_map.get("location", "")
            resp_content_type = resp_headers_map.get("content-type", "")
            raw_resp_body = str(resp_obj.get("body") or "")
            ct_low = (resp_content_type or "").lower()
            _binary_ct_prefixes = (
                "font/",
                "image/",
                "audio/",
                "video/",
                "application/octet-stream",
                "application/font-",
                "application/woff",
                "application/pdf",
                "application/zip",
            )
            if ct_low.startswith(_binary_ct_prefixes) or "\x00" in raw_resp_body[:512]:
                resp_body_excerpt = (
                    f"[binary response body omitted: {resp_content_type or 'binary'} "
                    f"({len(raw_resp_body)} bytes)]"
                )
            else:
                resp_body_excerpt = raw_resp_body[:1500].replace("\x00", "")
            resp_body_excerpt = resp_body_excerpt.replace("\x00", "")

            # Map category to coverage family
            cat_low = vuln_category.lower()
            if "sql" in cat_low:
                cov_family = "sql_injection"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "SQL Injection Vulnerability"
                remediation = "Use parameterized queries or prepared statements; avoid direct string concatenation in database queries."
            elif "xss" in cat_low or "cross site scripting" in cat_low or "stored html" in cat_low:
                cov_family = "cross_site_scripting"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "Cross-Site Scripting (XSS)"
                remediation = "Sanitize and contextually encode all user inputs before reflecting them in the DOM; implement a strong Content Security Policy."
            elif "file" in cat_low or "traversal" in cat_low:
                cov_family = "file_inclusion"
                owasp_cat = "OWASP A01:2021-Broken Access Control"
                title = "Path Traversal / Local File Inclusion"
                remediation = "Validate and sanitize file paths using an allowlist; avoid passing user input directly to filesystem APIs."
            elif "ssrf" in cat_low or "server side request forgery" in cat_low:
                cov_family = "server_side_request_forgery"
                owasp_cat = "OWASP A10:2021-Server-Side Request Forgery (SSRF)"
                title = "Server-Side Request Forgery (SSRF)"
                remediation = "Validate and restrict outgoing requests using a strict allowlist; block access to internal IP ranges (RFC 1918) and cloud metadata services."
            elif "crlf" in cat_low or "response splitting" in cat_low:
                cov_family = "crlf_injection"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "CRLF Injection / HTTP Response Splitting"
                remediation = "Sanitize input parameters by stripping carriage return (\\r) and line feed (\\n) characters before writing into HTTP headers."
            elif "ldap" in cat_low:
                cov_family = "ldap_injection"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "LDAP Injection"
                remediation = "Use parameterized LDAP queries or escape filter characters before constructing search filters."
            elif "command" in cat_low or "exec" in cat_low:
                cov_family = "command_execution"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "OS Command Execution"
                remediation = "Avoid invoking OS shells directly; use parameterized APIs and strict argument allowlists."
            elif "xxe" in cat_low or "xml external" in cat_low:
                cov_family = "xxe_injection"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "XML External Entity (XXE) Injection"
                remediation = "Disable DTD and external entity resolution in XML parsers."
            elif "ssti" in cat_low or "template" in cat_low:
                cov_family = "template_injection"
                owasp_cat = "OWASP A03:2021-Injection"
                title = "Server-Side Template Injection (SSTI)"
                remediation = "Never pass untrusted user input directly into template expressions; run template engines sandboxed."
            elif "backup" in cat_low:
                cov_family = "backup_file_discovery"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Exposed Backup File"
                remediation = "Remove temporary and backup files from publicly accessible web directories."
            elif "htaccess" in cat_low:
                cov_family = "htaccess_bypass"
                owasp_cat = "OWASP A01:2021-Broken Access Control"
                title = "Htaccess Access Control Bypass"
                remediation = "Enforce authorization rules across all HTTP methods rather than relying on <Limit> directives."
            elif "csrf" in cat_low or "cross site request forgery" in cat_low:
                cov_family = "csrf"
                owasp_cat = "OWASP A01:2021-Broken Access Control"
                title = "Cross-Site Request Forgery (CSRF)"
                remediation = "Implement anti-CSRF tokens and SameSite cookie attributes."
            elif "cleartext submission of password" in cat_low or "unsecure_password" in cat_low or "unsecure password" in cat_low or ("cleartext" in cat_low and "password" in cat_low):
                cov_family = "cleartext_password_submission"
                owasp_cat = "OWASP A02:2021-Cryptographic Failures"
                title = "Cleartext Submission of Password"
                remediation = "Ensure all credential and login forms submit strictly over HTTPS."
            elif "redirect" in cat_low and "inconsistent" not in cat_low and "https" not in cat_low:
                cov_family = "open_redirect"
                owasp_cat = "OWASP A01:2021-Broken Access Control"
                title = "Open URL Redirection"
                remediation = "Validate target destination URLs against a strict allowlist."
            elif "https" in cat_low and "redirect" in cat_low:
                cov_family = "https_redirection"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Cleartext HTTP Traffic without HTTPS Redirection"
                remediation = "Enforce permanent 301/308 redirection from HTTP to HTTPS."
            elif "inconsistent" in cat_low and "redirect" in cat_low:
                cov_family = "inconsistent_redirection"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Inconsistent HTTP Redirection Behavior"
                remediation = "Standardize redirection policies and location headers across endpoints."
            elif "csp" in cat_low or "content security policy" in cat_low:
                cov_family = "csp_posture"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Content Security Policy (CSP) Misconfiguration"
                remediation = "Deploy Content-Security-Policy header restricting trusted origins and script execution."
            elif "httponly" in cat_low:
                cov_family = "cookie_httponly"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "HttpOnly Flag Cookie"
                remediation = "Enforce the HttpOnly flag on sensitive session and authentication cookies to prevent client-side script access."
            elif "secure flag" in cat_low:
                cov_family = "cookie_secure"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Secure Flag Cookie"
                remediation = "Enforce the Secure flag on sensitive cookies in HTTPS sessions so browsers never transmit them over cleartext HTTP."
            elif "samesite" in cat_low:
                cov_family = "cookie_samesite"
                owasp_cat = "OWASP A01:2021-Broken Access Control"
                title = "SameSite Attribute Cookie"
                remediation = "Configure explicit SameSite=Lax or SameSite=Strict attributes on sensitive cookies."
            elif "cookie" in cat_low:
                cov_family = "cookie_security"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Insecure Cookie Flag Configuration"
                remediation = "Enforce Secure, HttpOnly, and SameSite flags on session and authentication cookies."
            elif "stack" in cat_low or "traceback" in cat_low or "exception" in cat_low:
                cov_family = "stacktrace_disclosure"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Application Stack Trace Disclosure"
                remediation = "Disable verbose error messages and stack traces in production environments."
            elif "information" in cat_low or "fingerprint" in cat_low or "banner" in cat_low or "server error" in cat_low:
                cov_family = "runtime_information_disclosure"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = "Runtime Information and Banner Disclosure"
                remediation = "Mask or remove verbose Server, X-Powered-By, and runtime diagnostic banners."
            elif "header" in cat_low or "hsts" in cat_low or "x-content" in cat_low or "x-frame" in cat_low:
                cov_family = "web_headers"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = vuln_category
                remediation = "Configure recommended HTTP security response headers."
            else:
                cov_family = "web_headers"
                owasp_cat = "OWASP A05:2021-Security Misconfiguration"
                title = vuln_category
                remediation = "Review server configuration and security headers."

            # Severity = official Wapiti 3.3.2 level mapping only (set above); no name-based rules.
            wapiti_subkey = _extract_wapiti_structured_subkey(vuln_category, occ)
            finding_seed = f"{target_origin}:{cov_family}:{path}:{param}:{vuln_category}:{wapiti_subkey}"
            finding_id = hashlib.sha256(finding_seed.encode("utf-8")).hexdigest()[:16]

            target_url = f"{target_origin.rstrip('/')}/{path.lstrip('/')}" if path else target_origin

            from core.cwe_owasp_kb import (
                assess_api_context,
                match_wapiti_official_cwe,
                resolve_owasp_for_cwes,
            )
            occ_refs = occ.get("references") or cat_refs
            wapiti_cwe_match = match_wapiti_official_cwe(
                vuln_category=vuln_category,
                module_name=wapiti_module,
                raw_references=occ_refs,
            )
            wap_cwe_ids = list(wapiti_cwe_match.get("cwe_ids") or []) if wapiti_cwe_match else []
            wap_cwe_id = wap_cwe_ids[0] if wap_cwe_ids else None
            wap_cwe_review_notes = list(wapiti_cwe_match.get("cwe_review_notes") or []) if wapiti_cwe_match else []
            api_ctx_info = assess_api_context(
                url=target_url,
                tags=["wapiti", cov_family, "dast"],
                source_rule=vuln_category,
                source="wapiti",
            )
            is_api_ctx = api_ctx_info["is_verified_api_context"]
            ow_resolved = resolve_owasp_for_cwes(wap_cwe_ids, is_api_context=is_api_ctx)

            findings.append({
                "finding_id": finding_id,
                "id": f"WAP-{cov_family.upper()[:8]}-{finding_id[:4].upper()}",
                "title": title,
                "severity": severity,
                "scanner_severity": severity,
                "source_severity": severity,
                "wapiti_level": wapiti_level,
                "wapiti_levels_observed": [wapiti_level] if wapiti_level is not None else [],
                "wapiti_level_raw": raw_level if wapiti_level is None and raw_level is not None else None,
                "wapiti_category": vuln_category,
                "wapiti_subkey": wapiti_subkey,
                "wapiti_classification": dict(cat_classif) if isinstance(cat_classif, dict) else None,
                "category": ow_resolved["owasp_primary"],
                "owasp_category": ow_resolved["owasp_primary"],
                "owasp_2025_categories": ow_resolved["owasp_2025_categories"],
                "owasp_2021_categories": ow_resolved["owasp_2021_categories"],
                "owasp_api_category": ow_resolved["owasp_api_2023"],
                "owasp_api_2023_categories": ow_resolved["owasp_api_2023_categories"],
                "owasp_mappings_detail": ow_resolved["owasp_mappings_detail"],
                "owasp_mapping_version": ow_resolved["owasp_mapping_version"],
                "owasp_mapping_source": ow_resolved["owasp_mapping_source"],
                "owasp_status": ow_resolved["owasp_status"],
                "is_api_context": is_api_ctx,
                "api_context_basis": api_ctx_info["context_basis"],
                "api_heuristic_hint_only": api_ctx_info["heuristic_hint_only"],
                "cwe_id": wap_cwe_id,
                "cwe_ids": wap_cwe_ids,
                "cwe_mapping_source": wapiti_cwe_match.get("mapping_source") if wapiti_cwe_match else None,
                "cwe_review_notes": wap_cwe_review_notes,
                "wapiti_module": wapiti_module,
                "wapiti_wstg": wapiti_wstg,
                "wapiti_references": occ_refs,
                "coverage_family": cov_family,
                "target": target_origin,
                "url": target_url,
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": vuln_category,
                "response_evidence": {
                    "status_code": resp_status_int,
                    "location": resp_location,
                    "content_type": resp_content_type,
                    "headers": resp_headers_map,
                    "body_excerpt": resp_body_excerpt,
                },
                "source_evidence": {
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "module": wapiti_module,
                    "wstg": wapiti_wstg,
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                    "response_status_code": resp_status_int,
                    "response_location": resp_location,
                    "response_content_type": resp_content_type,
                    "response_headers": resp_headers_map,
                    "response_body_excerpt": resp_body_excerpt,
                },
                "description": info or f"Wapiti DAST reported {vuln_category} on {path}",
                "remediation": remediation,
                "evidence": [{
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "module": wapiti_module,
                    "wstg": wapiti_wstg,
                    "subkey": wapiti_subkey,
                    "wapiti_level": wapiti_level,
                    "severity": severity,
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                    **(
                        {"response_status_code": resp_status_int}
                        if resp_status_int is not None
                        else {}
                    ),
                    **(
                        {"response_headers": resp_headers_map}
                        if resp_headers_map
                        else {}
                    ),
                }],
                "tags": ["wapiti", cov_family, "dast"]
            })

    anomalies_dict = data.get("anomalies", {}) if isinstance(data.get("anomalies"), dict) else {}
    anomalies_parsed = 0
    for anom_category, occurrences in anomalies_dict.items():
        if not isinstance(occurrences, list):
            continue
        for occ in occurrences:
            if not isinstance(occ, dict):
                continue
            anomalies_parsed += 1
            path = str(occ.get("path") or "")
            param = str(occ.get("parameter") or "")
            method = str(occ.get("method") or "GET").strip().upper()
            info = str(occ.get("info") or "")
            http_req = _redact_wapiti_evidence_secrets(occ.get("http_request") or "")
            curl_cmd = _redact_wapiti_evidence_secrets(occ.get("curl_command") or "")
            cat_low = str(anom_category or "").strip().lower()
            is_500 = "500" in cat_low or "internal server error" in cat_low
            anomaly_kind = "http500_error" if is_500 else "resource_consumption"
            finding_seed = f"anomaly:{target_origin}:{anomaly_kind}:{method}:{path}:{param}:{anom_category}"
            finding_id = hashlib.sha256(finding_seed.encode("utf-8")).hexdigest()[:16]
            target_url = f"{target_origin.rstrip('/')}/{path.lstrip('/')}" if path else target_origin
            verification_status = "unverified_http500_anomaly" if is_500 else "unverified_resource_consumption_anomaly"
            findings.append({
                "finding_id": finding_id,
                "id": f"WAP-ANOMALY-{finding_id[:4].upper()}",
                "title": f"Wapiti Anomaly: {anom_category}",
                "severity": "INFORMATIONAL",
                "scanner_severity": "INFORMATIONAL",
                "source_severity": "INFORMATIONAL",
                "wapiti_level": None,
                "wapiti_anomaly_level": occ.get("level"),
                "wapiti_category": anom_category,
                "wapiti_module": str(occ.get("module") or "").strip() or None,
                "is_wapiti_anomaly": True,
                "finding_category": "informational",
                "verification_status": verification_status,
                "is_verified_vulnerability": False,
                "coverage_family": "runtime_information_disclosure" if is_500 else "resource_consumption",
                "target": target_origin,
                "url": target_url,
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": anom_category,
                "cwe_id": None,
                "cwe_ids": [],
                "cve_id": None,
                "cve_ids": [],
                "description": info or f"Wapiti observed anomaly '{anom_category}' during crawling/attack probing.",
                "remediation": "Review server-side exception handling and input validation for the affected endpoint.",
                "source_evidence": {
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                },
                "evidence": [{
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "module": occ.get("module"),
                    "subkey": f"anomaly|{method}|{anomaly_kind}",
                    "wapiti_level": None,
                    "severity": "INFORMATIONAL",
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                }],
                "tags": ["wapiti", "anomaly", "unverified"],
            })

    deduped_findings = deduplicate_wapiti_findings(findings)
    return deduped_findings, {
        "raw_count": raw_items_count,
        "anomalies_parsed": anomalies_parsed,
        "finding_count": len(deduped_findings),
    }

def run_wapiti_dast(
    session_dir: str,
    scan_id: str,
    primary_urls: List[str],
    profile: str = "safe",
    verify_ssl: bool = True,
    modules: Optional[str] = None,
    resume: bool = False,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Executes Dynamic Application Security Testing (DAST) using official Wapiti container
    (yemscan/wapiti:3.3.2) with profile-driven parameters:
      - safe:       Passive headers/config checks. No form submission. Fast.
      - dast_light: Adds CSRF + open-redirect form testing. Medium depth.
      - deep:       Full non-destructive injection suite (SQLi, XSS, LFI, SSRF, CRLF, LDAP).
                    Extended timeouts, slow rate. For authorised benchmark targets only.
    """
    print("[*] Running dynamic web application security scan DAST (Wapiti)...", flush=True)
    update_status(
        scan_id,
        stage="phase3_vulnerabilities",
        tool="wapiti",
        progress=49,
        tool_status={"wapiti": "running"},
        log_message="تشغيل الفحص الديناميكي السلوكي لتطبيقات الويب DAST (Wapiti Engine)..."
    )

    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    # Verify local image identity before execution (fail closed)
    verify_wapiti_image_identity()

    # Normalize and validate profile (supporting unified sequential 'comprehensive' + independent profiles)
    from core.security_scan_planner import SecurityScanPlanner, is_same_origin, ALL_SCAN_PROFILES
    if profile not in ALL_SCAN_PROFILES:
        profile = "safe"
    is_read_only_wapiti = profile == "safe"
    # Unified sequential 'comprehensive' policy restores the original Deep Wapiti baseline
    is_deep_like_wapiti = profile in ("deep", "comprehensive")
    planner = SecurityScanPlanner()
    # Load profile config from matrix for timeout/parameter values
    profile_cfg = planner.get_profile_config(profile)
    # Headless clicks page buttons in Wapiti's InterceptingExplorer and does not honor
    # --no-form-submission, so keep it disabled in the read-only Safe profile. In comprehensive
    # scans it runs across all authorized scopes with live Firefox readiness verification.
    from core.session import get_session_execution_context
    wap_exec_ctx = get_session_execution_context(session_dir)
    wap_is_lab = wap_exec_ctx.get("authorization_mode") == "local_lab"
    if is_read_only_wapiti:
        wapiti_headless_probe: Dict[str, Any] = {"ready": False, "reason": "disabled_in_safe_read_only_profile"}
    else:
        wapiti_headless_probe = verify_wapiti_headless_readiness(WAPITI_DOCKER_IMAGE)
    wapiti_headless_enabled = bool(wapiti_headless_probe.get("ready"))
    wapiti_headless_mode = "no"
    if wapiti_headless_enabled:
        req_hl_mode = (os.getenv("WAPITI_HEADLESS_MODE") or "both").strip().lower()
        wapiti_headless_mode = req_hl_mode if req_hl_mode in ("both", "hidden") else "both"

    _default_origins = 25 if is_deep_like_wapiti else (15 if profile == "dast_light" else 10)
    _default_params  = 120 if is_deep_like_wapiti else (50 if profile == "dast_light" else 30)
    _default_links   = 150 if is_deep_like_wapiti else (80 if profile == "dast_light" else 50)
    _default_files   = 120 if is_deep_like_wapiti else (60 if profile == "dast_light" else 30)

    _wapiti_max_scan_time    = profile_cfg.get("wapiti_max_scan_time", 240)
    _wapiti_max_attack_time  = profile_cfg.get("wapiti_max_attack_time", 60)
    _wapiti_tasks            = profile_cfg.get("wapiti_tasks", 4)
    _wapiti_depth            = profile_cfg.get("wapiti_depth", 3)
    _wapiti_timeout          = profile_cfg.get("wapiti_timeout", 8)
    _wapiti_max_params       = profile_cfg.get("wapiti_max_parameters", _default_params)
    _wapiti_max_links        = profile_cfg.get("wapiti_max_links_per_page", _default_links)
    _wapiti_max_files        = profile_cfg.get("wapiti_max_files_per_dir", _default_files)
    _container_timeout       = profile_cfg.get("container_timeout_wapiti", 360)
    _max_origins             = profile_cfg.get("wapiti_max_origins", _default_origins)

    if is_deep_like_wapiti:
        print(
            f"[*] Deep/comprehensive profile ({profile}) active - max origins: {_max_origins}, "
            f"initial concurrency: {_wapiti_tasks}, origin timeout: {_wapiti_max_scan_time}s, crawl depth: {_wapiti_depth}",
            flush=True
        )

    # Clean up any stale wapiti raw files from previous runs in session_dir
    try:
        for fname in os.listdir(session_dir):
            if fname.startswith("wapiti_raw_") and fname.endswith(".json"):
                os.remove(os.path.join(session_dir, fname))
    except Exception:
        pass

    openapi_specs_dir = os.path.join(session_dir, "discovered_openapi_specs")
    if not resume and os.path.isdir(openapi_specs_dir):
        shutil.rmtree(openapi_specs_dir, ignore_errors=True)
    os.makedirs(openapi_specs_dir, exist_ok=True)

    from core.fs_utils import atomic_write_json
    origins_dir = os.path.join(session_dir, "wapiti_origins")
    if not resume and os.path.isdir(origins_dir):
        shutil.rmtree(origins_dir, ignore_errors=True)
    os.makedirs(origins_dir, exist_ok=True)
    for stale_sess in os.listdir(session_dir):
        if stale_sess.startswith(".wapiti_sess_") and not resume:
            sp = os.path.join(session_dir, stale_sess)
            if os.path.isdir(sp):
                shutil.rmtree(sp, ignore_errors=True)
            elif os.path.isfile(sp):
                try:
                    os.remove(sp)
                except Exception:
                    pass

    wapiti_findings: List[Dict[str, Any]] = []
    unique_urls = [u.strip() for u in primary_urls if u and u.strip()]

    target_origins: List[str] = []
    for u in unique_urls:
        orig = normalize_target_origin(u)
        if orig and orig not in target_origins:
            target_origins.append(orig)

    if not target_origins:
        print("[*] No active targets found for Wapiti DAST. Skipping.", flush=True)
        with open(os.path.join(session_dir, "wapiti_findings.json"), "w", encoding="utf-8") as wf:
            json.dump([], wf, ensure_ascii=False, indent=2)
        with open(os.path.join(session_dir, "wapiti_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump({
                "engine": "wapiti",
                "tool": "wapiti",
                "version": WAPITI_ENGINE_VERSION,
                "build_variant": WAPITI_BUILD_VARIANT,
                "patches": WAPITI_PATCHES,
                "docker_image": WAPITI_DOCKER_IMAGE,
                "image_id": WAPITI_EXPECTED_IMAGE_ID,
                "repository_digest": WAPITI_REPO_DIGEST,
                "build_reproducibility": {
                    "base_image_pinned": True,
                    "python_dependencies_locked": True
                },
                "profile": profile,
                "crawl_policy": "read_only" if is_read_only_wapiti else "standard",
                "allowed_http_methods": ["GET", "HEAD"] if is_read_only_wapiti else ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                "form_submission_enabled": profile_cfg.get("wapiti_form_submission", False),
                "blocked_crawler_request_count": 0,
                "blocked_method_counts": {},
                "modules_executed": [],
                "verify_ssl": 1 if verify_ssl else 0,
                "headless_crawl_enabled": wapiti_headless_enabled,
                "headless_crawl_mode": wapiti_headless_mode,
                "headless_crawl_readiness": wapiti_headless_probe,
                "status": "completed",
                "raw_count": 0,
                "finding_count": 0,
                "execution_duration_seconds": 0.0
            }, mf, ensure_ascii=False, indent=2)
        return True, []

    joint_plan = planner.generate_joint_scan_plan(
        session_dir,
        origins=target_origins,
        wapiti_profile=profile,
        verify_ssl=verify_ssl,
        skip_legacy_nuclei_plan=(profile == "comprehensive"),
    )
    wapiti_plan = joint_plan.get("wapiti_plan") or {}
    custom_modules_requested = bool(modules and isinstance(modules, str) and modules.strip())
    if custom_modules_requested:
        enabled_modules = [m.strip() for m in modules.split(",") if m.strip()]
    else:
        enabled_modules = wapiti_plan.get("enabled_modules", [
            "http_headers", "csp", "cookieflags", "information_disclosure",
            "stacktrace_disclosure", "https_redirect", "inconsistent_redirection",
            "unsecure_password"
        ])

    # Layer 1 + Priority/Cluster Dedup: Focus on high-value Canonical Live Origins
    target_cls = wapiti_plan.get("target_classification") or {}
    preferred_targets = (
        target_cls.get("prioritized_preferred_targets")
        or target_cls.get("canonical_preferred_targets")
        or target_origins
    )
    redundant_redirects = target_cls.get("redundant_redirect_origins") or []
    cluster_pruned = target_cls.get("cluster_pruned_origins") or []
    unfollowed_redirects = set(target_cls.get("unfollowed_redirect_origins") or [])
    dedup_mirror_origins = list(target_cls.get("deduplicated_mirror_origins") or [])
    http_transport_check_origins = list(target_cls.get("http_redirect_transport_check_origins") or [])

    if dedup_mirror_origins:
        print(
            f"[*] [Mirror Unification] Unified {len(dedup_mirror_origins)} identical mirror/redirect origin(s) verified by HTTPX "
            f"(keeping https_redirect transport checks).",
            flush=True
        )
    if redundant_redirects:
        print(
            f"[*] [Layer 1 Pre-Scan] Excluded {len(redundant_redirects)} duplicate redirect gateway(s) from Wapiti in favor of canonical live origins.",
            flush=True
        )
    if cluster_pruned:
        print(
            f"[*] [Cluster Dedup] Pruned {len(cluster_pruned)} structurally identical origin(s) to preserve budget for unique origins.",
            flush=True
        )

    targets_to_audit = list((preferred_targets or target_origins)[:_max_origins])
    transport_only_origins: Set[str] = set()
    if "https_redirect" in enabled_modules and not custom_modules_requested:
        for h_orig in http_transport_check_origins:
            if h_orig and h_orig not in targets_to_audit:
                targets_to_audit.append(h_orig)
                transport_only_origins.add(h_orig)
    combined_raw: Dict[str, Any] = {
        "vulnerabilities": {},
        "anomalies": {},
        "additionals": {},
        "classifications": {},
        "infos": {},
    }
    start_time = time.time()
    total_raw_count = 0
    executed_any = False
    any_success = False
    targets_executed_count = 0
    targets_succeeded_count = 0
    targets_failed_count = 0
    failed_targets: List[Dict[str, Any]] = []
    swagger_specs_used: List[Dict[str, Any]] = []
    openapi_fetch_diagnostics: List[Dict[str, Any]] = []
    discovered_wapiti_inputs: List[Dict[str, Any]] = []
    seen_extracted_keys: Set[Tuple[str, str, str]] = set()
    agg_extract_stats: Dict[str, Any] = {
        "db_files_inspected": 0,
        "total_paths_in_db": 0,
        "evil_attack_paths_excluded": 0,
        "original_requests_extracted": 0,
        "unique_urls_count": 0,
        "parameterized_requests_count": 0,
        "forms_discovered_count": 0,
        "body_requests_count": 0,
        "api_json_requests_count": 0,
        "methods_breakdown": {},
        "param_types_breakdown": {},
        "duplicate_records_skipped": 0,
        "incomplete_records_skipped": 0,
        "out_of_scope_skipped": 0,
        "sensitive_values_redacted": 0,
    }

    wap_target_domain = ""
    status_json_path = os.path.join(session_dir, "status.json")
    if os.path.isfile(status_json_path):
        try:
            with open(status_json_path, "r", encoding="utf-8", errors="replace") as sf:
                wap_target_domain = str((json.load(sf) or {}).get("target_domain") or "").strip()
        except Exception:
            wap_target_domain = ""

    from core.wapiti_session_extractor import (
        build_synthetic_openapi_spec,
        discover_in_scope_openapi_spec_for_origin,
        discover_spa_inputs_from_js_bundles,
        extract_original_wapiti_inputs,
    )
    from urllib.parse import urlsplit as _wap_urlsplit

    # Passive WAF/CDN telemetry (direct unmodified routing; no --add-host override)
    wap_is_lab = wap_exec_ctx.get("authorization_mode") == "local_lab"
    wap_network_mode = wap_exec_ctx.get("network_mode")

    origin_extra_hosts: Optional[Dict[str, str]] = None
    waf_info: Dict[str, Any] = {}
    waf_bypassed = False
    origin_ip = None
    if not wap_is_lab:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)

    # WAF Evasion Engine (Active when WAF is present without verified origin, or in deep profile)
    from core.waf_evasion import WAFEvasionEngine
    evasion_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir, scan_profile=profile)
    wapiti_evasion_args = WAFEvasionEngine.build_wapiti_args(evasion_cfg)
    if evasion_cfg.evasion_active:
        print(f"[*] [WAF Evasion] Enabled WAF evasion headers in Wapiti ({len(evasion_cfg.spoofed_headers)} trusted headers + browser profile).", flush=True)
        if evasion_cfg.wapiti_tasks:
            _wapiti_tasks = evasion_cfg.wapiti_tasks

    from core.security_scan_planner import WAPITI_VERIFIED_PASSIVE_MODULES
    from core.waf_false_positive_filter import WAFCircuitBreaker

    rate_breaker = WAFCircuitBreaker("wapiti_session", threshold=5)
    adaptive_throttled = False
    findings_file = os.path.join(session_dir, "wapiti_findings.json")

    completed_origins_count = 0
    resumed_origins_count = 0
    resumed_batch_logged = False
    origin_checkpoints: List[Dict[str, Any]] = []
    attack_time_capped_by_origin: List[Dict[str, Any]] = []
    interrupted_at_origin: Optional[str] = None
    headless_guard_totals: Dict[str, Any] = {
        "blocked_out_of_scope_requests": 0,
        "blocked_disallowed_method_requests": 0,
        "runtime_degraded_origins": [],
    }
    spa_discovered_inputs: List[Dict[str, Any]] = []
    spa_discovery_stats: List[Dict[str, Any]] = []
    seen_spa_keys: Set[Tuple[str, str, str]] = set()
    kr_api_endpoints_cache: List[Dict[str, Any]] = []
    _kr_json_path = os.path.join(session_dir, "api_endpoints.json")
    if os.path.isfile(_kr_json_path):
        try:
            with open(_kr_json_path, "r", encoding="utf-8", errors="replace") as _krf:
                _kr_raw = json.load(_krf)
            if isinstance(_kr_raw, list):
                kr_api_endpoints_cache = [x for x in _kr_raw if isinstance(x, dict)]
        except Exception:
            kr_api_endpoints_cache = []

    def _origin_bundle_path(origin: str) -> str:
        return os.path.join(origins_dir, f"origin_{hashlib.sha256(origin.encode('utf-8')).hexdigest()[:12]}.json")

    def _origin_fingerprint(origin: str, mods: Sequence[str], seeds: Sequence[str]) -> str:
        payload = {
            "origin": origin,
            "profile": profile,
            "modules": sorted(mods),
            "seeds": sorted(seeds),
            "depth": _wapiti_depth,
            "max_scan_time": _wapiti_max_scan_time,
            "max_attack_time": _wapiti_max_attack_time,
            "form_submission": bool(profile_cfg.get("wapiti_form_submission", False)),
            "headless": wapiti_headless_enabled,
            "headless_mode": wapiti_headless_mode,
            "verify_ssl": bool(verify_ssl),
            "waf_evasion": bool(wapiti_evasion_args),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]

    def _fold_origin_inputs(items: Sequence[Dict[str, Any]], ostats: Dict[str, Any]) -> None:
        for sk_k in (
            "db_files_inspected", "total_paths_in_db", "evil_attack_paths_excluded",
            "duplicate_records_skipped", "incomplete_records_skipped",
            "out_of_scope_skipped", "sensitive_values_redacted", "static_assets_skipped",
        ):
            agg_extract_stats[sk_k] = agg_extract_stats.get(sk_k, 0) + int((ostats or {}).get(sk_k, 0) or 0)
        for bk_name in ("methods_breakdown", "param_types_breakdown"):
            for mk, mv in ((ostats or {}).get(bk_name) or {}).items():
                agg_extract_stats[bk_name][mk] = agg_extract_stats[bk_name].get(mk, 0) + int(mv or 0)
        for item in items or []:
            ek = (str(item.get("method") or "GET").upper(), str(item.get("url") or ""), str(item.get("body") or ""))
            if ek in seen_extracted_keys:
                agg_extract_stats["duplicate_records_skipped"] += 1
                continue
            seen_extracted_keys.add(ek)
            discovered_wapiti_inputs.append(item)

    def _fold_origin_findings(target_findings: Sequence[Dict[str, Any]]) -> None:
        for f in target_findings or []:
            if waf_bypassed:
                f["waf_bypassed"] = True
                f["origin_ip"] = origin_ip
                f["bypassed_origin"] = True
            existing_idx = next(
                (i for i, x in enumerate(wapiti_findings) if x.get("finding_id") == f.get("finding_id")),
                None,
            )
            if existing_idx is None:
                wapiti_findings.append(f)
            else:
                wapiti_findings[existing_idx] = _merge_wapiti_finding_pair(wapiti_findings[existing_idx], f)

    def _persist_progress(progress_status: str) -> None:
        nonlocal total_raw_count
        agg_extract_stats["original_requests_extracted"] = len(discovered_wapiti_inputs)
        agg_extract_stats["unique_urls_count"] = len({it.get("url") for it in discovered_wapiti_inputs if it.get("url")})
        agg_extract_stats["parameterized_requests_count"] = sum(
            1 for it in discovered_wapiti_inputs
            if it.get("has_query_params") or it.get("has_body") or it.get("param_names")
        )
        agg_extract_stats["forms_discovered_count"] = sum(1 for it in discovered_wapiti_inputs if it.get("has_form"))
        agg_extract_stats["body_requests_count"] = sum(1 for it in discovered_wapiti_inputs if it.get("has_body"))
        agg_extract_stats["api_json_requests_count"] = sum(
            1 for it in discovered_wapiti_inputs
            if "json" in str(it.get("enctype") or "").lower() or str(it.get("body") or "").strip().startswith(("{", "["))
        )
        atomic_write_json(
            os.path.join(session_dir, "wapiti_discovered_inputs.json"),
            {
                "schema_version": "1.2",
                "source": "wapiti_session_original_only",
                "stats": agg_extract_stats,
                "openapi_specs": swagger_specs_used,
                "inputs": discovered_wapiti_inputs,
            },
            ensure_ascii=False,
        )
        if spa_discovered_inputs or spa_discovery_stats:
            atomic_write_json(
                os.path.join(session_dir, "spa_discovered_inputs.json"),
                {
                    "schema_version": "1.0",
                    "source": "spa_js_analyzer",
                    "stats": spa_discovery_stats,
                    "inputs": spa_discovered_inputs,
                },
                ensure_ascii=False,
            )
        atomic_write_json(findings_file, wapiti_findings, ensure_ascii=False)
        if completed_origins_count > 0:
            atomic_write_json(os.path.join(session_dir, "wapiti_raw.json"), combined_raw, ensure_ascii=False)

        disabled_modules = [m["module"] for m in planner.matrix.get("wapiti_disabled_redundant_modules", [])]
        review_modules = list(wapiti_plan.get("excluded_review_modules") or [])
        crawl_policy = "read_only" if is_read_only_wapiti else "standard"
        allowed_methods = ["GET", "HEAD"] if is_read_only_wapiti else ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        blocked_count = combined_raw.get("infos", {}).get("blocked_crawler_request_count", 0)
        blocked_methods = combined_raw.get("infos", {}).get("blocked_method_counts", {})
        anomalies_count = sum(len(v) for v in (combined_raw.get("anomalies") or {}).values() if isinstance(v, list))
        additionals_count = sum(len(v) for v in (combined_raw.get("additionals") or {}).values() if isinstance(v, list))

        if progress_status in ("running", "partial", "timed_out", "cancelled"):
            honest_status = "partial" if completed_origins_count > 0 else progress_status
        elif targets_executed_count == 0 or targets_failed_count == 0:
            honest_status = "completed"
        elif targets_succeeded_count > 0:
            honest_status = "partial"
        else:
            honest_status = "failed"

        metadata = {
            "engine": "wapiti",
            "tool": "wapiti",
            "version": WAPITI_ENGINE_VERSION,
            "build_variant": WAPITI_BUILD_VARIANT,
            "patches": WAPITI_PATCHES,
            "docker_image": WAPITI_DOCKER_IMAGE,
            "image_id": WAPITI_EXPECTED_IMAGE_ID,
            "repository_digest": WAPITI_REPO_DIGEST,
            "build_reproducibility": {
                "base_image_pinned": True,
                "python_dependencies_locked": True,
            },
            "profile": profile,
            "crawl_policy": crawl_policy,
            "allowed_http_methods": allowed_methods,
            "form_submission_enabled": bool(profile_cfg.get("wapiti_form_submission", False)),
            "blocked_crawler_request_count": blocked_count,
            "blocked_method_counts": blocked_methods,
            "modules_requested": list(enabled_modules),
            "modules_executed": enabled_modules,
            "modules_disabled_redundant": disabled_modules,
            "modules_excluded_review": review_modules,
            "verify_ssl": 1 if verify_ssl else 0,
            "targets_scanned": targets_to_audit,
            "targets_executed_count": targets_executed_count,
            "targets_succeeded_count": targets_succeeded_count,
            "targets_failed_count": targets_failed_count,
            "completed_origins_count": completed_origins_count,
            "resumed_origins_count": resumed_origins_count,
            "origin_checkpoints": list(origin_checkpoints),
            "attack_time_capped_origins": list(attack_time_capped_by_origin),
            "interrupted_at_origin": interrupted_at_origin,
            "failed_targets": failed_targets,
            "max_origins_cap": _max_origins,
            "cluster_pruned_origins": cluster_pruned,
            "deduplicated_mirror_origins": dedup_mirror_origins,
            "http_redirect_transport_check_origins": http_transport_check_origins,
            "adaptive_throttled": adaptive_throttled,
            "final_wapiti_tasks": _wapiti_tasks,
            "waf_bypassed": False,
            "origin_ip": None,
            "resolved_to_origin": False,
            "waf_provider": waf_info.get("waf_provider", "None detected"),
            "is_behind_waf": bool(waf_info.get("is_behind_waf", False)),
            "cdn_detected": bool(waf_info.get("cdn_detected", False)),
            "waf_routing_policy": "direct_unmodified",
            "waf_circuit_breaker": rate_breaker.get_status(),
            "max_active_security_scanners_per_origin": 1,
            "sequential_execution": True,
            "swagger_specs_used": swagger_specs_used,
            "openapi_fetch_diagnostics": openapi_fetch_diagnostics,
            "session_extraction_stats": agg_extract_stats,
            "ssrf_oob_limitation": "wapiti_ssrf_requires_self_hosted_oob_endpoint_unavailable_in_default_isolated_mode",
            "headless_crawl_enabled": wapiti_headless_enabled,
            "headless_crawl_mode": wapiti_headless_mode,
            "headless_crawl_readiness": wapiti_headless_probe,
            "headless_safety_guard": headless_guard_totals,
            "headless_safety_note": (
                "out_of_scope_requests_and_redirects_blocked_at_mitm_proxy; "
                "in_scope_form_submission_allowed_per_active_profile_policy; "
                "headless_disabled_in_safe_read_only_profile"
            ),
            "status": honest_status,
            "raw_count": total_raw_count,
            "finding_count": len(wapiti_findings),
            "anomalies_count": anomalies_count,
            "additionals_count": additionals_count,
            "execution_duration_seconds": round(time.time() - start_time, 2),
            "attempt_id": getattr(getattr(get_active_lease_manager(scan_id), "lease", None), "identity", None).attempt_id
            if getattr(getattr(get_active_lease_manager(scan_id), "lease", None), "identity", None) is not None else None,
        }
        atomic_write_json(os.path.join(session_dir, "wapiti_metadata.json"), metadata, ensure_ascii=False)

    try:
        for idx, target_orig in enumerate(targets_to_audit, start=1):
            check_active_lifecycle(scan_id)
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} cancelled.")

            # Layer 4: Context-Aware Attack Scope — pure redirect gateways never receive blind active injection
            is_transport_only = target_orig in transport_only_origins
            is_redirect_only = is_transport_only or (target_orig in unfollowed_redirects)
            target_modules = list(enabled_modules)
            if is_transport_only:
                target_modules = ["https_redirect"]
                print(
                    f"[*] [Transport Check] Target {target_orig} is a deterministic HTTPS redirect; "
                    f"running fast transport check (https_redirect) only without full crawl.",
                    flush=True,
                )
            elif is_redirect_only and not custom_modules_requested:
                passive_mods = [m for m in enabled_modules if m in WAPITI_VERIFIED_PASSIVE_MODULES]
                if passive_mods:
                    target_modules = passive_mods
                    print(
                        f"[*] [Layer 4 Context Scope] Target {target_orig} is a pure redirect gateway; "
                        f"restricting scan to passive header and transport modules.",
                        flush=True,
                    )

            seeds = []
            for t_spec in wapiti_plan.get("targets", []):
                if t_spec.get("origin") == target_orig:
                    seeds = [s for s in t_spec.get("seed_urls", []) if is_same_origin(s, target_orig)]
                    break
            seed_urls_file = os.path.join(session_dir, "seed_urls.json")
            if os.path.exists(seed_urls_file):
                try:
                    with open(seed_urls_file, "r", encoding="utf-8") as suf:
                        preserved_seeds = (json.load(suf) or {}).get("seed_urls", [])
                    for ps in preserved_seeds:
                        if isinstance(ps, str) and is_same_origin(ps, target_orig) and ps not in seeds:
                            seeds.insert(0, ps)
                except Exception:
                    pass
            max_seeds = 30 if is_deep_like_wapiti else 8
            seeds = seeds[:max_seeds]
            cfg_fp = _origin_fingerprint(target_orig, target_modules, seeds)
            bundle_path = _origin_bundle_path(target_orig)

            if resume and os.path.isfile(bundle_path):
                try:
                    with open(bundle_path, "r", encoding="utf-8") as bf:
                        saved = json.load(bf) or {}
                    if saved.get("status") == "completed" and saved.get("config_fingerprint") == cfg_fp:
                        _fold_origin_inputs(saved.get("extracted_inputs") or [], saved.get("origin_stats") or {})
                        _fold_origin_findings(saved.get("findings") or [])
                        if isinstance(saved.get("raw_output"), dict):
                            merge_wapiti_raw_outputs(combined_raw, saved["raw_output"], origin=target_orig)
                        if saved.get("swagger_info"):
                            si = saved["swagger_info"]
                            swagger_specs_used.append({
                                "origin": target_orig,
                                "source_url": si.get("source_url"),
                                "openapi_version": si.get("openapi_version"),
                                "paths_count": si.get("paths_count", 0),
                                "operations_count": si.get("operations_count", 0),
                            })
                        if saved.get("openapi_diag"):
                            openapi_fetch_diagnostics.append(saved["openapi_diag"])
                        adaptive_throttled = adaptive_throttled or bool(saved.get("adaptive_throttled"))
                        _wapiti_tasks = int(saved.get("final_wapiti_tasks") or _wapiti_tasks)
                        total_raw_count += int(saved.get("raw_count") or 0)
                        saved_capped_mods = list(saved.get("attack_time_capped_modules") or [])
                        saved_crawl_capped = bool(saved.get("crawl_time_capped"))
                        if saved_capped_mods or saved_crawl_capped:
                            attack_time_capped_by_origin.append({
                                "origin": target_orig,
                                "crawl_time_capped": saved_crawl_capped,
                                "attack_time_capped_modules": saved_capped_mods,
                            })
                        completed_origins_count += 1
                        resumed_origins_count += 1
                        targets_executed_count += 1
                        targets_succeeded_count += 1
                        origin_checkpoints.append({
                            "origin": target_orig,
                            "status": "completed",
                            "config_fingerprint": cfg_fp,
                            "resumed": True,
                            "bundle": os.path.basename(bundle_path),
                            "crawl_time_capped": saved_crawl_capped,
                            "attack_time_capped_modules": saved_capped_mods,
                        })
                        report_lifecycle_progress(
                            scan_id, stage="phase3_vulnerabilities", tool="wapiti",
                            work_done=targets_executed_count, work_total=len(targets_to_audit),
                        )
                        try:
                            update_status(
                                scan_id,
                                stage_output_counts={"wapiti": len(wapiti_findings)},
                                stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                            )
                        except Exception:
                            pass
                        print(f"[+] [Resume] Restored completed Wapiti results for origin {idx}/{len(targets_to_audit)}: {target_orig}.", flush=True)
                        _persist_progress("running")
                        continue
                except Exception as restore_exc:
                    if is_lifecycle_abort_exception(restore_exc):
                        raise
                    print(f"[!] [Resume] Could not restore Wapiti checkpoint for {target_orig}; re-scanning ({restore_exc}).", flush=True)

            interrupted_at_origin = target_orig
            if resumed_origins_count > 0 and not resumed_batch_logged:
                resumed_batch_logged = True
                try:
                    update_status(
                        scan_id,
                        stage_output_counts={"wapiti": len(wapiti_findings)},
                        stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                        log_message=f"استرجاع نتائج Wapiti المحفوظة مسبقاً لـ {resumed_origins_count}/{len(targets_to_audit)} أصل ({len(wapiti_findings)} نتيجة أولية).",
                    )
                except Exception:
                    pass
            if not is_transport_only:
                try:
                    update_status(
                        scan_id,
                        stage_output_counts={"wapiti": len(wapiti_findings)},
                        stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                        log_message=f"بدء فحص Wapiti للأصل {idx}/{len(targets_to_audit)}: {target_orig}...",
                    )
                except Exception:
                    pass
            print(f"[*] Wapiti DAST [{profile.upper()}]: scanning target {idx}/{len(targets_to_audit)}: {target_orig} (tasks={_wapiti_tasks})...", flush=True)

            raw_filename = f"wapiti_raw_{idx}.json"
            raw_output_path = os.path.join(session_dir, raw_filename)
            sess_sub_dir = os.path.join(session_dir, f".wapiti_sess_{idx}")
            sess_meta_path = sess_sub_dir + ".meta.json"

            resume_native_session = False
            if resume and os.path.isdir(sess_sub_dir) and os.path.isfile(sess_meta_path):
                try:
                    with open(sess_meta_path, "r", encoding="utf-8") as smf:
                        smeta = json.load(smf) or {}
                    resume_native_session = (
                        smeta.get("origin") == target_orig and smeta.get("config_fingerprint") == cfg_fp
                    )
                except Exception:
                    resume_native_session = False

            args = [
                "-u", target_orig,
                "--scope", "subdomain",
                "-m", ",".join(target_modules),
                "-S", "normal",
                "--tasks", str(_wapiti_tasks),
                "-d", str(_wapiti_depth),
                "--max-scan-time", str(_wapiti_max_scan_time),
                "--max-attack-time", str(_wapiti_max_attack_time),
                "--max-parameters", str(_wapiti_max_params),
                "--max-links-per-page", str(_wapiti_max_links),
                "--max-files-per-dir", str(_wapiti_max_files),
                "--store-session", f"/data/.wapiti_sess_{idx}",
                "--resume-crawl" if resume_native_session else "--flush-session",
                "-f", "json",
                "-o", f"/data/{raw_filename}",
                "--no-bugreport",
                "-t", str(_wapiti_timeout),
            ]
            if resume_native_session:
                print(f"[*] [Resume] Resuming native Wapiti session (--resume-crawl) for origin: {target_orig}", flush=True)
            else:
                atomic_write_json(sess_meta_path, {"origin": target_orig, "config_fingerprint": cfg_fp})

            if wapiti_headless_enabled:
                args.extend(["--headless", wapiti_headless_mode])

            if is_redirect_only:
                args.extend(["-l", "1", "-dr", "1", "--no-form-submission"])
            elif is_deep_like_wapiti:
                args.extend(["-l", "2", "-dr", "2"])
            else:
                args.extend(["-l", "1", "-dr", "1"])

            if is_read_only_wapiti and not is_redirect_only:
                args.append("--no-form-submission")

            if verify_ssl:
                args.extend(["--verify-ssl", "1"])
            else:
                args.extend(["--verify-ssl", "0"])

            if wapiti_evasion_args:
                args.extend(wapiti_evasion_args)

            scopes_for_origin = [s for s in (wap_target_domain, _wap_urlsplit(target_orig).hostname or "") if s]
            origin_spa_inputs: List[Dict[str, Any]] = []
            origin_spa_routes: List[str] = []
            if (not is_redirect_only) and (not is_read_only_wapiti):
                try:
                    origin_spa_inputs, origin_spa_routes, spa_st = discover_spa_inputs_from_js_bundles(
                        origin=target_orig,
                        authorized_scopes=scopes_for_origin,
                        target_domain=wap_target_domain or (_wap_urlsplit(target_orig).hostname or ""),
                        session_dir=session_dir,
                        exec_ctx=wap_exec_ctx,
                        verify_ssl=verify_ssl,
                        timeout=min(float(_wapiti_timeout or 8), 8.0),
                        scan_id=scan_id,
                        allow_mutating_methods=False,
                    )
                    if isinstance(spa_st, dict):
                        spa_discovery_stats.append(spa_st)
                    if origin_spa_inputs:
                        for _si in origin_spa_inputs:
                            _sk = (
                                str(_si.get("method") or "GET").upper(),
                                str(_si.get("url") or ""),
                                str(_si.get("body") or ""),
                            )
                            if _sk not in seen_spa_keys:
                                seen_spa_keys.add(_sk)
                                spa_discovered_inputs.append(_si)
                        _fold_origin_inputs(origin_spa_inputs, {})
                        for _si in origin_spa_inputs:
                            if (
                                str(_si.get("method") or "GET").upper() == "GET"
                                and _si.get("has_query_params")
                                and len(seeds) < max_seeds
                            ):
                                _su = str(_si.get("url") or "").strip()
                                if _su and is_same_origin(_su, target_orig) and _su not in seeds:
                                    seeds.append(_su)
                    if wapiti_headless_enabled and origin_spa_routes:
                        for _rt in origin_spa_routes[:8]:
                            if len(seeds) >= max_seeds:
                                break
                            _hash_url = f"{target_orig.rstrip('/')}/#/{_rt.lstrip('/#')}"
                            if _hash_url not in seeds:
                                seeds.append(_hash_url)
                    if origin_spa_inputs or origin_spa_routes:
                        print(
                            f"[+] [SPA JS Analyzer] {target_orig}: extracted {len(origin_spa_inputs)} endpoint(s) "
                            f"and {len(origin_spa_routes)} client route(s) from JS bundle(s).",
                            flush=True,
                        )
                except Exception as _spa_exc:
                    if is_lifecycle_abort_exception(_spa_exc):
                        raise
                    print(f"[-] Note: SPA JS bundle analysis failed for {target_orig}: {_spa_exc}", flush=True)

            for s in seeds:
                args.extend(["-s", s])

            swagger_spec_file = os.path.join(session_dir, f"wapiti_swagger_{idx}.json")
            swagger_info: Optional[Dict[str, Any]] = None
            swagger_diag: Dict[str, Any] = {}
            if (not is_redirect_only) and (not is_read_only_wapiti):
                origin_candidate_urls = list(seeds) + [u for u in unique_urls if is_same_origin(u, target_orig)]
                try:
                    import inspect as _wap_inspect
                    _disc_params = _wap_inspect.signature(discover_in_scope_openapi_spec_for_origin).parameters
                    _disc_kwargs: Dict[str, Any] = {
                        "origin": target_orig,
                        "candidate_urls": origin_candidate_urls,
                        "output_path": swagger_spec_file,
                        "authorized_scopes": scopes_for_origin,
                        "target_domain": wap_target_domain or (_wap_urlsplit(target_orig).hostname or ""),
                        "session_dir": session_dir,
                        "exec_ctx": wap_exec_ctx,
                        "verify_ssl": verify_ssl,
                        "timeout": min(float(_wapiti_timeout or 8), 8.0),
                    }
                    if "scan_id" in _disc_params or any(p.kind == p.VAR_KEYWORD for p in _disc_params.values()):
                        _disc_kwargs["scan_id"] = scan_id
                    if "diagnostics_out" in _disc_params or any(p.kind == p.VAR_KEYWORD for p in _disc_params.values()):
                        _disc_kwargs["diagnostics_out"] = swagger_diag
                    swagger_info = discover_in_scope_openapi_spec_for_origin(**_disc_kwargs)
                except Exception as _disc_exc:
                    if is_lifecycle_abort_exception(_disc_exc):
                        raise
                    swagger_info = None
                    if not swagger_diag:
                        from core.runtime_diagnostics import redact_diagnostic_text
                        swagger_diag = {
                            "origin": target_orig,
                            "outcome": "helper_exception",
                            "error_reasons": [redact_diagnostic_text(str(_disc_exc), max_chars=200)],
                        }
                if swagger_diag:
                    openapi_fetch_diagnostics.append(swagger_diag)

                # Merge real OpenAPI spec (if any) + Kiterunner POST/confirmed routes + SPA JS inputs
                # into a single same-origin OpenAPI 3.0.0 spec so Wapiti preserves HTTP methods and JSON bodies.
                origin_kr_eps = [
                    ep for ep in kr_api_endpoints_cache
                    if is_same_origin(str(ep.get("url") or ""), target_orig)
                ]
                has_method_or_param_inputs = bool(
                    origin_spa_inputs
                    or any(
                        str(ep.get("method") or "GET").upper() == "POST"
                        or "?" in str(ep.get("url") or "")
                        or str(ep.get("classification") or "").strip().lower() == "confirmed"
                        for ep in origin_kr_eps
                    )
                )
                if has_method_or_param_inputs:
                    base_doc: Optional[Dict[str, Any]] = None
                    if swagger_info and os.path.isfile(swagger_spec_file):
                        try:
                            with open(swagger_spec_file, "r", encoding="utf-8", errors="replace") as _bsf:
                                _loaded_base = json.load(_bsf)
                            if isinstance(_loaded_base, dict):
                                base_doc = _loaded_base
                        except Exception:
                            base_doc = None
                    merged_doc = build_synthetic_openapi_spec(
                        origin=target_orig,
                        base_openapi_doc=base_doc,
                        kiterunner_endpoints=origin_kr_eps,
                        spa_js_inputs=origin_spa_inputs,
                        allow_mutating_methods=False,
                    )
                    if isinstance(merged_doc, dict) and isinstance(merged_doc.get("paths"), dict) and merged_doc["paths"]:
                        try:
                            atomic_write_json(swagger_spec_file, merged_doc, ensure_ascii=False)
                            _ops_total = sum(
                                sum(1 for mk in (pv or {}).keys() if str(mk).lower() in ("get", "post", "put", "patch", "delete"))
                                for pv in merged_doc["paths"].values()
                                if isinstance(pv, dict)
                            )
                            _src_url = (
                                f"{swagger_info.get('source_url')}+synthetic_merged"
                                if swagger_info and swagger_info.get("source_url")
                                else f"{target_orig}#synthetic_kiterunner_spa"
                            )
                            swagger_info = {
                                "source_url": _src_url,
                                "openapi_version": str(merged_doc.get("openapi") or merged_doc.get("swagger") or "3.0.0"),
                                "paths_count": len(merged_doc["paths"]),
                                "operations_count": _ops_total,
                                "swagger_paths": sorted(merged_doc["paths"].keys()),
                            }
                            print(
                                f"[+] [OpenAPI Merge] {target_orig}: prepared {len(merged_doc['paths'])} path(s) "
                                f"and {_ops_total} operation(s) for Wapiti --swagger.",
                                flush=True,
                            )
                        except Exception as _mg_exc:
                            print(f"[-] Note: could not persist merged synthetic OpenAPI spec: {_mg_exc}", flush=True)

                if swagger_info and os.path.isfile(swagger_spec_file):
                    args.extend(["--swagger", f"/data/wapiti_swagger_{idx}.json"])
                    persisted_spec_rel = os.path.join("discovered_openapi_specs", f"wapiti_swagger_{idx}.json").replace("\\", "/")
                    persisted_spec_abs = os.path.join(openapi_specs_dir, f"wapiti_swagger_{idx}.json")
                    try:
                        os.makedirs(openapi_specs_dir, exist_ok=True)
                        shutil.copy2(swagger_spec_file, persisted_spec_abs)
                    except Exception as _cp_err:
                        persisted_spec_rel = f"wapiti_swagger_{idx}.json"
                        print(f"[-] Note: could not copy OpenAPI spec to discovered_openapi_specs: {_cp_err}", flush=True)
                    swagger_info["spec_file"] = persisted_spec_rel
                    swagger_specs_used.append({
                        "origin": target_orig,
                        "source_url": swagger_info.get("source_url"),
                        "openapi_version": swagger_info.get("openapi_version"),
                        "paths_count": swagger_info.get("paths_count", 0),
                        "operations_count": swagger_info.get("operations_count", 0),
                        "spec_file": persisted_spec_rel,
                    })

            eff_origin_timeout = min(_container_timeout, 120) if is_transport_only else _container_timeout
            wap_exec_meta: Dict[str, Any] = {}
            wap_docker_kwargs: Dict[str, Any] = {
                "image": WAPITI_DOCKER_IMAGE,
                "args": args,
                "volume_dir": session_dir,
                "timeout": eff_origin_timeout,
                "scan_id": scan_id,
                "extra_hosts": origin_extra_hosts,
            }
            try:
                import inspect as _wap_run_inspect
                _run_params = _wap_run_inspect.signature(run_docker_tool).parameters
                if "exec_meta" in _run_params or any(p.kind == p.VAR_KEYWORD for p in _run_params.values()):
                    wap_docker_kwargs["exec_meta"] = wap_exec_meta
            except Exception:
                pass
            if wap_network_mode is not None:
                wap_docker_kwargs["network_mode"] = wap_network_mode

            success, output = run_docker_tool(**wap_docker_kwargs)
            capped_modules = sorted(
                set(re.findall(r"Max attack time was reached for module ([a-zA-Z0-9_]+)", output or ""))
            )
            crawl_time_capped = "Max scan time was reached" in (output or "")
            if capped_modules or crawl_time_capped:
                attack_time_capped_by_origin.append({
                    "origin": target_orig,
                    "crawl_time_capped": crawl_time_capped,
                    "attack_time_capped_modules": capped_modules,
                })
            if wapiti_headless_enabled and output:
                guard_match = re.search(
                    r"Headless safety guard blocked (\d+) out-of-scope request\(s\) and (\d+) disallowed method\(s\)",
                    output,
                )
                if guard_match:
                    headless_guard_totals["blocked_out_of_scope_requests"] += int(guard_match.group(1))
                    headless_guard_totals["blocked_disallowed_method_requests"] += int(guard_match.group(2))
                if "Firefox is not installed" in output or "Could not find browser installation" in output:
                    headless_guard_totals["runtime_degraded_origins"].append(target_orig)

            # Extract strictly original discovered inputs (evil=0) from Wapiti SQLite DB BEFORE cleanup
            orig_items: List[Dict[str, Any]] = []
            orig_stats: Dict[str, Any] = {}
            if os.path.exists(sess_sub_dir):
                try:
                    orig_items, orig_stats = extract_original_wapiti_inputs(
                        sess_sub_dir=sess_sub_dir,
                        target_origin=target_orig,
                        authorized_scopes=scopes_for_origin,
                        target_domain=wap_target_domain or (_wap_urlsplit(target_orig).hostname or ""),
                        session_dir=session_dir,
                        exec_ctx=wap_exec_ctx,
                        swagger_paths=(swagger_info or {}).get("swagger_paths"),
                        verify_lab_network=True,
                    )
                    _fold_origin_inputs(orig_items, orig_stats)
                except Exception as ex_err:
                    if is_lifecycle_abort_exception(ex_err):
                        raise
                    print(f"[-] Note: could not extract Wapiti session inputs for {target_orig}: {ex_err}", flush=True)

                try:
                    shutil.rmtree(sess_sub_dir, ignore_errors=True)
                    if os.path.isfile(sess_meta_path):
                        os.remove(sess_meta_path)
                except Exception:
                    pass
            if os.path.isfile(swagger_spec_file):
                persisted_copy = os.path.join(openapi_specs_dir, f"wapiti_swagger_{idx}.json")
                if os.path.isfile(persisted_copy):
                    try:
                        os.remove(swagger_spec_file)
                    except Exception:
                        pass
                else:
                    try:
                        os.makedirs(openapi_specs_dir, exist_ok=True)
                        shutil.copy2(swagger_spec_file, persisted_copy)
                        os.remove(swagger_spec_file)
                    except Exception:
                        pass

            executed_any = True
            targets_executed_count += 1
            if success:
                any_success = True
                targets_succeeded_count += 1
                completed_origins_count += 1
                interrupted_at_origin = None
                report_lifecycle_progress(
                    scan_id,
                    stage="phase3_vulnerabilities",
                    tool="wapiti",
                    work_done=targets_executed_count,
                    work_total=len(targets_to_audit),
                )
            else:
                targets_failed_count += 1
                _raw_err = (output or "Wapiti container execution failed").strip()
                if len(_raw_err) > 600:
                    _err_summary = f"{_raw_err[:180]} ... {_raw_err[-400:]}"
                else:
                    _err_summary = _raw_err
                fail_entry: Dict[str, Any] = {
                    "origin": target_orig,
                    "error": _err_summary,
                }
                if isinstance(wap_exec_meta, dict) and wap_exec_meta:
                    if wap_exec_meta.get("container_termination"):
                        fail_entry["container_termination"] = wap_exec_meta["container_termination"]
                    if wap_exec_meta.get("operational_error"):
                        fail_entry["operational_error"] = wap_exec_meta["operational_error"]
                    if wap_exec_meta.get("resource_limits"):
                        fail_entry["resource_limits"] = wap_exec_meta["resource_limits"]
                failed_targets.append(fail_entry)

            target_findings = []
            rdata: Dict[str, Any] = {}
            if os.path.exists(raw_output_path):
                target_findings, counts = parse_wapiti_json_output(raw_output_path, target_orig)
                total_raw_count += counts.get("raw_count", 0)
                try:
                    with open(raw_output_path, "r", encoding="utf-8", errors="replace") as rf:
                        rdata = json.load(rf)
                    merge_wapiti_raw_outputs(combined_raw, rdata, origin=target_orig)
                except Exception:
                    pass

            _fold_origin_findings(target_findings)

            # Runtime Circuit Breaker: detect 429 / 503 / rate-limit spikes and step down tasks safely
            out_low = (output or "").lower()
            rate_signals = len(re.findall(r"\b(429|too many requests|503|error 1015|connection reset)\b", out_low))
            if rate_signals >= 3 or "rate limit" in out_low:
                for _ in range(max(1, rate_signals)):
                    rate_breaker.record_waf_block(provider="HTTP RateLimit/WAF", reason="runtime_429_or_503")
                if rate_breaker.is_tripped and _wapiti_tasks > 1:
                    _wapiti_tasks = 1
                    _wapiti_timeout = max(int(_wapiti_timeout), 20)
                    adaptive_throttled = True
                    print(
                        f"[!] [Adaptive Circuit Breaker] Rate-limit responses (429/503) detected on {target_orig}; "
                        f"stepping down concurrency to task=1 and timeout={_wapiti_timeout}s.",
                        flush=True,
                    )

            if success:
                _bundle_swagger_info = swagger_info
                if isinstance(swagger_info, dict):
                    _bundle_swagger_info = {
                        k: (sorted(v) if isinstance(v, (set, frozenset)) else v)
                        for k, v in swagger_info.items()
                    }
                atomic_write_json(bundle_path, {
                    "origin": target_orig,
                    "status": "completed",
                    "config_fingerprint": cfg_fp,
                    "findings": target_findings,
                    "raw_output": rdata,
                    "extracted_inputs": orig_items,
                    "origin_stats": orig_stats,
                    "swagger_info": _bundle_swagger_info,
                    "openapi_diag": swagger_diag,
                    "adaptive_throttled": adaptive_throttled,
                    "final_wapiti_tasks": _wapiti_tasks,
                    "raw_count": counts.get("raw_count", 0) if os.path.exists(raw_output_path) else 0,
                    "crawl_time_capped": crawl_time_capped,
                    "attack_time_capped_modules": capped_modules,
                }, ensure_ascii=False)
            origin_checkpoints.append({
                "origin": target_orig,
                "status": "completed" if success else "failed",
                "config_fingerprint": cfg_fp,
                "resumed": False,
                "bundle": os.path.basename(bundle_path) if success else None,
                "crawl_time_capped": crawl_time_capped,
                "attack_time_capped_modules": capped_modules,
            })

            try:
                prog = min(61, 49 + int((idx / max(1, len(targets_to_audit))) * 12))
                update_status(
                    scan_id,
                    progress=prog,
                    stage_output_counts={"wapiti": len(wapiti_findings)},
                    stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                    log_message=f"اكتمل فحص Wapiti للأصل {idx}/{len(targets_to_audit)}: {target_orig} ({len(wapiti_findings)} نتيجة تراكمية).",
                )
            except Exception:
                pass
            _persist_progress("running")

    except (ScanCancelledException, ScanStalledError, SoftTimeLimitExceeded):
        _persist_progress("partial" if completed_origins_count > 0 else "timed_out")
        raise

    if waf_bypassed:
        for f in wapiti_findings:
            f["waf_bypassed"] = True
            f["origin_ip"] = origin_ip
            f["bypassed_origin"] = True

    _persist_progress("final")

    # Clean up intermediate wapiti raw files now that combined_raw is saved
    try:
        for fname in os.listdir(session_dir):
            if fname.startswith("wapiti_raw_") and fname.endswith(".json"):
                try:
                    os.remove(os.path.join(session_dir, fname))
                except Exception:
                    pass
    except Exception:
        pass

    status_completed = (any_success or not executed_any)
    return status_completed, wapiti_findings

def _extract_finding_archetype(item: Dict[str, Any]) -> Tuple[str, ...]:
    """Identifies the root flaw archetype to enable cross-scanner correlation and deduplication."""
    fid = str(item.get("id", "")).lower()
    title = str(item.get("title", "")).lower()
    cat = str(item.get("category", "")).lower()
    path = urlparse(item.get("url", "")).path.rstrip("/").lower()
    if item.get("is_wapiti_anomaly") or fid.startswith("wap-anomaly-"):
        anom_kind = "http500" if "500" in str(item.get("wapiti_category") or "").lower() else "resource"
        return ("path", path, "wapiti_anomaly", anom_kind)

    # Server-wide security controls (scoped to hostname)
    if any(k in fid or k in title for k in ["cors"]):
        return ("server", "cors")
    if any(k in fid or k in title for k in ["waf", "cloudflare"]):
        return ("server", "waf")
    if any(k in fid or k in title for k in ["hsts", "strict-transport"]):
        return ("server", "hsts")
    if any(k in fid or k in title for k in ["csp", "content-security-policy"]):
        return ("server", "csp")
    if any(k in fid or k in title for k in ["x-frame", "clickjacking", "frame-ancestors"]):
        return ("server", "clickjacking")
    rule_low = str(item.get("source_rule", "") or item.get("wapiti_category", "")).lower()
    if any(k in fid or k in title or k in rule_low for k in ["httponly"]):
        return ("server", "cookie-httponly")
    if any(k in fid or k in title or k in rule_low for k in ["secure flag", "cookie_secure"]):
        return ("server", "cookie-secure")
    if any(k in fid or k in title or k in rule_low for k in ["samesite", "cookie_samesite"]):
        return ("server", "cookie-samesite")
    if any(k in fid or k in title for k in ["cookie"]):
        return ("server", "cookie")
    if any(k in fid or k in title for k in ["banner", "server-tokens"]):
        return ("server", "banner")
    if any(k in fid or k in title for k in ["cleartext", "https redirection"]):
        return ("server", "cleartext")
    if any(k in fid or k in title for k in ["permissions-policy", "feature-policy"]):
        return ("server", "permissions-policy")
    if any(k in fid or k in title for k in ["mime", "x-content-type-options"]):
        return ("server", "mime-sniffing")
        
    # Endpoint-specific flaws (scoped to hostname + normalized path)
    if "csrf" in fid or "csrf" in title:
        return ("path", path, "csrf")
    if "redirect" in fid or "redirect" in title:
        return ("path", path, "redirect")
    if "sql" in fid or "sql" in title:
        return ("path", path, "sqli")
    if "lfi" in fid or "passwd" in fid or "winini" in fid:
        return ("path", path, "lfi")
    if "xss" in fid or "xss" in title:
        return ("path", path, "xss")
    if "rce" in fid or "command-injection" in fid:
        return ("path", path, "rce")
    if "ssrf" in fid or "ssrf" in title:
        return ("path", path, "ssrf")
    if "crlf" in fid or "crlf" in title:
        return ("path", path, "crlf")
    if "ldap" in fid or "ldap" in title:
        return ("path", path, "ldap")
    if "env" in fid or ".env" in title:
        return ("path", path, "env")
    if "git" in fid:
        return ("path", path, "git")
    if "backup" in fid:
        return ("path", path, "backup")
    if "graphql" in fid:
        return ("path", path, "graphql")
    if "swagger" in fid or "openapi" in fid:
        return ("path", path, "swagger")
    if "actuator" in fid:
        return ("path", path, "actuator")
    if "phpinfo" in fid:
        return ("path", path, "phpinfo")
        
    return ("id_path", path, fid)


# ==============================================================================
# Smart Redirect-Aware Security Header Verification & Triage Layer
# ==============================================================================
_REDIRECT_TRIAGE_HEADER_ARCHETYPES: Set[str] = {
    "csp",
    "clickjacking",
    "mime-sniffing",
    "hsts",
    "permissions-policy",
    "cleartext",
}

_RFC2606_TEST_DOMAINS: Tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "localhost",
)
_RFC2606_TEST_SUFFIXES: Tuple[str, ...] = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".test",
    ".invalid",
    ".localhost",
)


def _is_rfc2606_test_host(hostname: str) -> bool:
    """Returns True for RFC 2606 reserved test/local hostnames to keep unit tests offline and deterministic."""
    h = (hostname or "").strip().lower().rstrip(".")
    if not h:
        return True
    if h in _RFC2606_TEST_DOMAINS or h in ("127.0.0.1", "::1"):
        return True
    return any(h.endswith(sfx) for sfx in _RFC2606_TEST_SUFFIXES)


def _canonicalize_url_strip_default_port(url: str) -> str:
    """
    Normalizes an HTTP/HTTPS URL per RFC 3986 by stripping explicit default ports
    (:80 for http, :443 for https) while preserving path, query, fragment, and
    all non-default service ports (e.g., :2083, :8080, :8443).
    """
    if not url or not isinstance(url, str):
        return url
    raw = url.strip()
    if not raw.lower().startswith(("http://", "https://")):
        return raw
    try:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return raw
        try:
            port = parsed.port
        except ValueError:
            return raw
        host_fmt = f"[{hostname}]" if ":" in hostname else hostname
        if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            clean_netloc = host_fmt
        else:
            clean_netloc = f"{host_fmt}:{port}"
        return urlunparse((scheme, clean_netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))
    except Exception:
        return raw


def _canonical_dedup_netloc(url: str) -> str:
    """
    Computes a canonical deduplication key for the host/service:
    - Standard web ports (None, 80, 443) collapse to the bare lowercase hostname
      so http://site.com/, https://site.com/, https://site.com:443/, and
      http://site.com:443/ deduplicate cleanly into a single web service entry.
    - Non-standard ports (e.g., :2083 cPanel, :8080, :3000) retain hostname:port
      so distinct services remain independently reported.
    """
    if not url or not isinstance(url, str):
        return ""
    try:
        parsed = urlparse(url.strip())
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return (parsed.netloc or "").lower()
        try:
            port = parsed.port
        except ValueError:
            return (parsed.netloc or "").lower()
        host_fmt = f"[{hostname}]" if ":" in hostname else hostname
        if port in (None, 80, 443):
            return host_fmt
        return f"{host_fmt}:{port}"
    except Exception:
        return (urlparse(url).netloc or "").lower()


def _inspect_redirect_chain_headers(
    url: str,
    max_hops: int = 5,
    timeout: float = 6.0
) -> Optional[Dict[str, Any]]:
    """
    Performs a lightweight, non-intrusive HTTP header inspection following up to `max_hops`
    redirects without downloading response bodies (stream=True + immediate close).
    Fail-safe: returns None on any network error, timeout, or redirect loop.
    Enforces strict SSRF protection: validates destination IP before EVERY hop to block
    Loopback, RFC 1918 Private networks, Link-local, and Cloud Metadata (169.254.169.254).
    """
    if not url or not url.lower().startswith(("http://", "https://")):
        return None

    parsed = urlparse(url)
    init_host = (parsed.hostname or "").lower()
    if not init_host or _is_rfc2606_test_host(init_host):
        return None

    # Pre-flight SSRF & Scope Guard on initial target
    is_safe_init, reason_init = is_safe_host_or_ip(init_host)
    if not is_safe_init:
        return None

    session = requests.Session()
    req_headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    current_url = url
    visited: Set[str] = {current_url}
    hops: List[Dict[str, Any]] = []
    initial_status: Optional[int] = None

    try:
        for _ in range(max_hops + 1):
            resp = session.get(
                current_url,
                headers=req_headers,
                allow_redirects=False,
                timeout=timeout,
                verify=False,
                stream=True,
            )
            try:
                status_code = int(resp.status_code)
                headers_lower = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            finally:
                resp.close()

            if initial_status is None:
                initial_status = status_code

            if status_code in (301, 302, 303, 307, 308) and headers_lower.get("location"):
                loc_header = headers_lower["location"].strip()
                # Pre-hop validation: check target before issuing new request
                is_safe_hop, next_url, hop_reason = validate_redirect_hop(current_url, loc_header)
                if not is_safe_hop or not next_url:
                    # Halt following unsafe/external private redirects immediately
                    return {
                        "initial_url": url,
                        "initial_status": initial_status,
                        "is_redirect": len(hops) > 0,
                        "redirect_hops": hops,
                        "final_url": current_url,
                        "final_status": status_code,
                        "final_headers": headers_lower,
                        "blocked_redirect": loc_header,
                        "blocked_reason": hop_reason,
                    }

                hops.append({
                    "from": current_url,
                    "status_code": status_code,
                    "to": next_url,
                })
                if next_url in visited:
                    # Redirect loop detected — fail safe
                    return None
                visited.add(next_url)
                current_url = next_url
                continue

            return {
                "initial_url": url,
                "initial_status": initial_status,
                "is_redirect": len(hops) > 0,
                "redirect_hops": hops,
                "final_url": current_url,
                "final_status": status_code,
                "final_headers": headers_lower,
            }

        # Exceeded max_hops without reaching a terminal response — fail safe
        return None
    except Exception:
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass


def _resolve_header_triage_type(finding: Dict[str, Any]) -> Optional[str]:
    """
    Returns the header-triage category if the finding is an eligible passive HTTP security
    header / transport redirect alert, or None for all substantive vulnerabilities (CVEs,
    injections, auth, cleartext passwords, etc.).
    """
    fid = str(finding.get("id", "")).lower()
    title = str(finding.get("title", "")).lower()
    desc = str(finding.get("description", "")).lower()
    cov = str(finding.get("coverage_family", "")).lower()

    # Never suppress credential / password submission vulnerabilities (e.g., CWE-319)
    if "password" in title or "password" in fid or "password" in cov or "cleartext_password" in cov:
        return None

    archetype = _extract_finding_archetype(finding)
    if len(archetype) >= 2 and archetype[0] == "server" and archetype[1] in _REDIRECT_TRIAGE_HEADER_ARCHETYPES:
        return archetype[1]

    if "unencrypted channel" in title or "unencrypted channel" in desc:
        return "cleartext"

    return None


def _is_header_protected_on_final_response(
    triage_type: str,
    probe: Dict[str, Any],
    finding: Dict[str, Any]
) -> Tuple[bool, str]:
    """
    Evaluates whether the security control flagged on a redirect endpoint is actually
    present and enforced on the final canonical 2xx destination response.
    """
    if not probe or not probe.get("is_redirect"):
        return False, ""

    final_status = int(probe.get("final_status") or 0)
    if not (200 <= final_status < 300):
        # Fail-safe: do not suppress if final destination returned 403/5xx/etc.
        return False, ""

    fh: Dict[str, str] = probe.get("final_headers") or {}
    final_url = probe.get("final_url", "")
    initial_url = probe.get("initial_url", "")

    if triage_type == "csp":
        csp_val = fh.get("content-security-policy", "").strip()
        if csp_val:
            return True, f"ترويسة Content-Security-Policy مفعلة فعلياً في الوجهة النهائية ({final_url})."

    elif triage_type == "clickjacking":
        xfo = fh.get("x-frame-options", "").strip().lower()
        csp_val = fh.get("content-security-policy", "").lower()
        if ("deny" in xfo or "sameorigin" in xfo) or ("frame-ancestors" in csp_val):
            return True, f"حماية Clickjacking مفعلة فعلياً في الوجهة النهائية ({final_url}) عبر X-Frame-Options/frame-ancestors."

    elif triage_type == "mime-sniffing":
        xcto = fh.get("x-content-type-options", "").strip().lower()
        if "nosniff" in xcto:
            return True, f"ترويسة X-Content-Type-Options: nosniff مفعلة فعلياً في الوجهة النهائية ({final_url})."

    elif triage_type == "hsts":
        hsts_val = fh.get("strict-transport-security", "").strip()
        if hsts_val and final_url.lower().startswith("https://"):
            return True, f"ترويسة Strict-Transport-Security (HSTS) مفعلة فعلياً في الوجهة النهائية ({final_url})."

    elif triage_type == "permissions-policy":
        if fh.get("permissions-policy", "").strip() or fh.get("feature-policy", "").strip():
            return True, f"ترويسة Permissions-Policy مفعلة فعلياً في الوجهة النهائية ({final_url})."

    elif triage_type == "cleartext":
        hsts_val = fh.get("strict-transport-security", "").strip()
        if initial_url.lower().startswith("http://") and final_url.lower().startswith("https://") and hsts_val:
            return True, f"رابط HTTP يحوّل فورياً ودائماً إلى HTTPS مع تفعيل HSTS في الوجهة النهائية ({final_url})."

    return False, ""


def filter_redirect_header_false_positives(
    findings: List[Dict[str, Any]],
    header_inspector: Optional[Any] = None
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """
    Post-scan Smart Triage Layer for Stage 3 Vulnerability Findings:
    1. Identifies passive HTTP security header alerts flagged on redirect endpoints (301/302/307/308).
    2. Follows the redirect chain to the canonical 2xx destination (with per-URL caching).
    3. Suppresses proven False Positives where the final destination enforces the security header.
    4. Canonicalizes genuinely missing header findings discovered across multiple redirect ports
       (e.g., Cloudflare :443, :2083, :2087, :8443 -> https://www.target.com/) so downstream
       deduplication collapses them into a single accurate finding on the canonical origin.
    5. Never touches substantive flaws (CVEs, SQLi, XSS, LFI, RCE, secrets, cleartext passwords)
       and fails safe on network errors.
    """
    if not findings:
        return [], [], 0

    if os.getenv("YEMENSCAN_DISABLE_REDIRECT_TRIAGE", "false").lower() in ("true", "1", "yes"):
        return list(findings), [], 0

    inspector = header_inspector or _inspect_redirect_chain_headers
    probe_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    verified_findings: List[Dict[str, Any]] = []
    suppressed_fps: List[Dict[str, Any]] = []
    canonicalized_count = 0

    for finding in findings:
        triage_type = _resolve_header_triage_type(finding)
        url = (finding.get("url") or "").strip()

        if not triage_type or not url:
            verified_findings.append(finding)
            continue

        if url not in probe_cache:
            probe_cache[url] = inspector(url)

        probe = probe_cache[url]
        if not probe or not probe.get("is_redirect"):
            verified_findings.append(finding)
            continue

        is_protected, reason = _is_header_protected_on_final_response(triage_type, probe, finding)
        if is_protected:
            suppressed_fps.append({
                "id": finding.get("id", ""),
                "title": finding.get("title", ""),
                "archetype": triage_type,
                "initial_url": url,
                "initial_status": probe.get("initial_status"),
                "final_url": probe.get("final_url", ""),
                "final_status": probe.get("final_status"),
                "reason": reason,
            })
            continue

        # Finding is genuinely missing even on the final 2xx destination:
        # Remap URL to the canonical destination (stripping default :80/:443 ports per RFC 3986)
        # so duplicate redirect ports collapse cleanly.
        final_url = _canonicalize_url_strip_default_port(probe.get("final_url", ""))
        final_status = int(probe.get("final_status") or 0)
        if final_url and (200 <= final_status < 300) and final_url != url:
            canonical_finding = dict(finding)
            canonical_finding["url"] = final_url
            canonical_origin = normalize_target_origin(final_url)
            if canonical_origin:
                canonical_finding["target"] = canonical_origin
            canonical_finding["original_redirect_url"] = url
            verified_findings.append(canonical_finding)
            canonicalized_count += 1
        else:
            verified_findings.append(finding)

    return verified_findings, suppressed_fps, canonicalized_count


def unify_and_save_vulnerabilities(
    session_dir: str,
    scan_id: str,
    nuclei_findings: List[Dict[str, Any]],
    wapiti_findings: List[Dict[str, Any]],
    write_canonical: bool = True,
    update_session_status: bool = True,
    output_path: Optional[str] = None,
    allow_network_probes: bool = True,
    timings_out: Optional[Dict[str, float]] = None,
) -> List[Dict[str, Any]]:
    """
    Intelligently integrates, cross-deduplicates, and unifies findings from both
    Nuclei Engine and Wapiti DAST.
    
    Architectural Division of Work:
    - Wapiti DAST: Specialized in HTTP transport security, response headers, cookie flags, and perimeter WAF defense.
    - Nuclei Engine: Specialized in targeted CVE exploits, injection flaws, secrets exposures, and API vulnerabilities.
    
    Cross-Scanner Deduplication:
    - If both scanners flag the same underlying issue on a target, they are correlated into a single unified record,
      preserving the highest severity, combining evidence, and crediting both tools ('Nuclei Engine + Wapiti DAST').
    """
    print("[*] Unifying and deduplicating Nuclei and Wapiti findings...", flush=True)
    
    uni_t0 = time.perf_counter()
    severity_rank = dict(_SEVERITY_RANK_MAP)
    combined_raw = nuclei_findings + wapiti_findings

    t_triage = time.perf_counter()
    # Smart Redirect-Aware Header Verification & Canonical Deduplication Triage
    combined_raw, suppressed_fps, canonicalized_count = filter_redirect_header_false_positives(combined_raw)

    # Smart WAF Block Page False-Positive Suppression
    from core.waf_false_positive_filter import filter_waf_block_false_positives
    combined_raw, suppressed_waf_blocks = filter_waf_block_false_positives(combined_raw)

    # Layer 3: Proof-Based Injection Verification (offline-only during cancellation/timeout finalization)
    from core.injection_verifier import filter_unverified_injection_false_positives
    combined_raw, suppressed_injections = filter_unverified_injection_false_positives(
        combined_raw, allow_network_probes=allow_network_probes
    )
    if isinstance(timings_out, dict):
        timings_out["triage_ms"] = round((time.perf_counter() - t_triage) * 1000.0, 2)

    triage_file = os.path.join(session_dir, "triage_suppressed.json")
    if suppressed_fps or canonicalized_count > 0 or suppressed_waf_blocks or suppressed_injections:
        unique_final_urls = sorted(list({item.get("final_url", "") for item in suppressed_fps if item.get("final_url")}))
        dest_hint = f" ({', '.join(unique_final_urls[:3])})" if unique_final_urls else ""
        summary_parts = []
        if suppressed_fps:
            summary_parts.append(
                f"استبعاد {len(suppressed_fps)} تنبيهات آلية كاذبة (False Positives) ناتجة عن روابط إعادة التوجيه (301/308 Redirect) بعد التأكد من وجود ترويسات الحماية في الوجهة النهائية{dest_hint}"
            )
        if canonicalized_count > 0:
            summary_parts.append(
                f"توحيد {canonicalized_count} ملاحظات مكررة عبر منافذ التحويل نحو المسار الرسمي"
            )
        if suppressed_waf_blocks:
            summary_parts.append(
                f"استبعاد {len(suppressed_waf_blocks)} تنبيهات آلية كاذبة ناتجة عن صفحات حظر جدار الحماية (WAF Block Pages)"
            )
        gate_counts: Dict[str, int] = {}
        for _sup_inj in suppressed_injections:
            _g = str(_sup_inj.get("rule_gate") or "unknown")
            gate_counts[_g] = gate_counts.get(_g, 0) + 1
        if suppressed_injections:
            gate_labels_ar = {
                "cross_family_error_contradiction": "تناقض محرك الخطأ بين العائلات",
                "generic_http500_input_error": "خطأ HTTP 500 عام في معالجة المدخلات",
                "static_non_executable_resource_guard": "مورد ثابت غير تنفيذي",
                "non_executable_redirect_guard": "نقاط إعادة توجيه 301/308",
                "canary_dom_invariance_proof": "تطابق بنية DOM لصفحات SPA/ثابتة",
                "deterministic_proof_gate": "فحص البرهان الحتمي للترميز المزدوج",
            }
            gate_details = "، ".join(
                f"{gate_labels_ar.get(g, g)} ({cnt})" for g, cnt in sorted(gate_counts.items())
            )
            summary_parts.append(
                f"التحقق النشط بالبرهان واستبعاد {len(suppressed_injections)} تنبيه حقن كاذب ({gate_details})"
            )

        triage_summary_ar = "تم التحقق الشبكي المباشر و" + "، و".join(summary_parts) + "."

        triage_payload = {
            "suppressed_count": len(suppressed_fps) + len(suppressed_waf_blocks) + len(suppressed_injections),
            "redirect_suppressed_count": len(suppressed_fps),
            "waf_block_suppressed_count": len(suppressed_waf_blocks),
            "injection_suppressed_count": len(suppressed_injections),
            "injection_suppressed_by_gate": gate_counts,
            "canonicalized_count": canonicalized_count,
            "summary_ar": triage_summary_ar,
            "suppressed_items": suppressed_fps + suppressed_injections,
            "suppressed_false_positives": suppressed_fps + suppressed_waf_blocks + suppressed_injections,
            "waf_suppressed_items": suppressed_waf_blocks,
            "injection_suppressed_items": suppressed_injections,
        }
        try:
            with open(triage_file, "w", encoding="utf-8") as tf:
                json.dump(triage_payload, tf, ensure_ascii=False, indent=2)
        except Exception:
            pass
        print(
            f"[*] [Smart Triage] suppressed={len(suppressed_fps) + len(suppressed_waf_blocks) + len(suppressed_injections)} "
            f"(redirect={len(suppressed_fps)}, waf={len(suppressed_waf_blocks)}, injection={len(suppressed_injections)}), "
            f"canonicalized={canonicalized_count}.",
            flush=True,
        )
    elif os.path.exists(triage_file):
        try:
            os.remove(triage_file)
        except Exception:
            pass
    
    # Check if there are substantive vulnerabilities
    has_substantive_findings = any(
        str(f.get("severity") or "UNKNOWN").upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW") and f.get("id") != "WAP-AUDIT-BASELINE"
        for f in combined_raw
    )
    
    # Group findings by (netloc, archetype)
    unified_map: Dict[Tuple[str, Tuple[str, ...]], Dict[str, Any]] = {}
    
    for finding in combined_raw:
        fid = finding.get("id", "")
        # Drop baseline informational placeholder if substantive flaws were discovered
        if has_substantive_findings and fid == "WAP-AUDIT-BASELINE":
            continue
            
        u = _canonicalize_url_strip_default_port(finding.get("url", ""))
        finding["url"] = u
        netloc = _canonical_dedup_netloc(u)
        archetype = _extract_finding_archetype(finding)
        group_key = (netloc, archetype)
        
        # Determine sources list for single item
        raw_source = finding.get("source", "").lower()
        initial_sources = list(finding.get("sources") or [])
        if not initial_sources:
            if "nuclei" in raw_source:
                initial_sources = ["nuclei"]
            elif "wapiti" in raw_source:
                initial_sources = ["wapiti"]
            else:
                initial_sources = ["nuclei"] if fid.lower().startswith("cve-") else ["wapiti"]

        finding["sources"] = initial_sources

        # Ensure source attribution details are populated
        if "source_severity" not in finding:
            finding["source_severity"] = finding.get("severity") or "UNKNOWN"
        if "source_rule" not in finding:
            finding["source_rule"] = finding.get("id") or finding.get("template_id") or finding.get("title")
        if "source_evidence" not in finding:
            finding["source_evidence"] = finding.get("evidence", [])

        if group_key not in unified_map:
            unified_map[group_key] = dict(finding)
        else:
            existing = unified_map[group_key]
            existing_sev = str(existing.get("severity") or "UNKNOWN").upper()
            new_sev = str(finding.get("severity") or "UNKNOWN").upper()
            
            existing_score = severity_rank.get(existing_sev, -1)
            new_score = severity_rank.get(new_sev, -1)

            # Combine source attribution as structured list
            merged_sources = sorted(list(set(existing.get("sources", []) + finding.get("sources", []))))

            sources = set()
            for s in [existing.get("source", ""), finding.get("source", "")]:
                if s:
                    for sub in s.split(" + "):
                        sources.add(sub.strip())

            merged_source_str = " + ".join(sorted(list(sources))) if len(sources) > 1 else list(sources)[0] if sources else "Security Scanner"

            # Order-independent primary selection: highest severity rank, then highest valid
            # wapiti_level, then HTTPS over HTTP, then deterministic lexical tie-breakers.
            def _unify_tie_key(it: Dict[str, Any], sc: int) -> Tuple[int, int, int, str, str, str]:
                wl = it.get("wapiti_level")
                wl_r = wl if (isinstance(wl, int) and not isinstance(wl, bool)) else -1
                is_https = 1 if str(it.get("url") or "").lower().startswith("https://") else 0
                return (
                    sc,
                    wl_r,
                    is_https,
                    str(it.get("wapiti_subkey") or ""),
                    str(it.get("url") or ""),
                    str(it.get("finding_id") or it.get("id") or ""),
                )

            if _unify_tie_key(finding, new_score) > _unify_tie_key(existing, existing_score):
                primary = dict(finding)
                secondary = existing
            else:
                primary = dict(existing)
                secondary = finding

            # Preserve all observed Wapiti levels & set group level to max valid level (never altering individual evidence)
            obs_lvls: Set[int] = set()
            for item_ref in (primary, secondary):
                wl = item_ref.get("wapiti_level")
                if isinstance(wl, int) and not isinstance(wl, bool):
                    obs_lvls.add(wl)
                for lv in (item_ref.get("wapiti_levels_observed") or []):
                    if isinstance(lv, int) and not isinstance(lv, bool):
                        obs_lvls.add(lv)
                for ev_it in (item_ref.get("evidence") or []):
                    if isinstance(ev_it, dict):
                        ev_l = ev_it.get("wapiti_level")
                        if isinstance(ev_l, int) and not isinstance(ev_l, bool):
                            obs_lvls.add(ev_l)
            if obs_lvls:
                sorted_obs = sorted(obs_lvls)
                primary["wapiti_levels_observed"] = sorted_obs
                primary["wapiti_level"] = sorted_obs[-1]
                # Only update severity from Wapiti levels when Wapiti is the sole source
                if merged_sources == ["wapiti"]:
                    _, max_w_sev = normalize_wapiti_level(sorted_obs[-1])
                    primary["severity"] = max_w_sev
                    primary["scanner_severity"] = max_w_sev
                    primary["source_severity"] = max_w_sev

            # Prefer canonical HTTPS URL over HTTP when deduplicating the same web service
            p_url = (primary.get("url") or "").strip()
            s_url = (secondary.get("url") or "").strip()
            if p_url.lower().startswith("http://") and s_url.lower().startswith("https://"):
                primary["url"] = s_url
                s_origin = normalize_target_origin(s_url)
                if s_origin:
                    primary["target"] = s_origin

            primary["source"] = merged_source_str
            primary["sources"] = merged_sources

            # Preserve source details from both tools in tool_sources
            tool_sources = dict(primary.get("tool_sources") or {})
            for s in primary.get("sources", []):
                tool_sources[s] = {
                    "severity": primary.get("source_severity", primary.get("severity")),
                    "rule": primary.get("source_rule", primary.get("id")),
                    "evidence": primary.get("source_evidence", primary.get("evidence"))
                }
            for s in secondary.get("sources", []):
                tool_sources[s] = {
                    "severity": secondary.get("source_severity", secondary.get("severity")),
                    "rule": secondary.get("source_rule", secondary.get("id")),
                    "evidence": secondary.get("source_evidence", secondary.get("evidence"))
                }
            primary["tool_sources"] = tool_sources
            
            # Combine evidence lists deterministically (order-independent, preserving individual severities)
            ev_map: Dict[str, Any] = {}
            for ev_it in list(primary.get("evidence") or []) + list(secondary.get("evidence") or []):
                k = _canonical_evidence_sort_key(ev_it)
                if k not in ev_map:
                    ev_map[k] = ev_it
            primary["evidence"] = [ev_map[k] for k in sorted(ev_map.keys())]
            
            desc1 = primary.get("description", "").strip()
            desc2 = secondary.get("description", "").strip()
            if desc2 and desc2 not in desc1 and desc1 not in desc2:
                primary["description"] = f"{desc1}\n\n[ملاحظة إضافية من {secondary.get('source', '')}]: {desc2}"
                
            rem1 = primary.get("remediation", "").strip()
            rem2 = secondary.get("remediation", "").strip()
            if rem2 and rem2 not in rem1 and len(rem2) > len(rem1):
                primary["remediation"] = rem2
                
            t1 = set(primary.get("tags", []))
            t2 = set(secondary.get("tags", []))
            primary["tags"] = sorted(list(t1 | t2))
            
            # Preserve response_evidence headers/body across merged group
            p_re = dict(primary.get("response_evidence") or {})
            s_re = dict(secondary.get("response_evidence") or {})
            if s_re:
                if not p_re.get("headers") and s_re.get("headers"):
                    p_re["headers"] = dict(s_re["headers"])
                if not p_re.get("content_type") and s_re.get("content_type"):
                    p_re["content_type"] = s_re["content_type"]
                if p_re.get("status_code") is None and s_re.get("status_code") is not None:
                    p_re["status_code"] = s_re["status_code"]
                if not p_re.get("body_excerpt") and s_re.get("body_excerpt"):
                    p_re["body_excerpt"] = s_re["body_excerpt"]
                primary["response_evidence"] = p_re

            # Merge WAF bypass / Origin attribution
            primary["waf_bypassed"] = bool(primary.get("waf_bypassed") or secondary.get("waf_bypassed"))
            primary["bypassed_origin"] = bool(primary.get("bypassed_origin") or secondary.get("bypassed_origin"))
            if not primary.get("origin_ip") and secondary.get("origin_ip"):
                primary["origin_ip"] = secondary.get("origin_ip")
            
            unified_map[group_key] = primary

    all_vulns_raw = list(unified_map.values())
    if isinstance(timings_out, dict):
        timings_out["dedup_merge_ms"] = round((time.perf_counter() - t_triage) * 1000.0, 2) - timings_out.get("triage_ms", 0.0)

    # --------------------------------------------------------------------------
    # Security Normalization & Reference Standards Enrichment (CVE, CWE, CVSS, OWASP)
    # --------------------------------------------------------------------------
    t_norm = time.perf_counter()
    from core.vuln_normalizer import normalize_vulnerability
    enrich_db = None
    try:
        from database import SessionLocal
        from sqlalchemy import inspect as sa_inspect
        cand_db = SessionLocal()
        if sa_inspect(cand_db.get_bind()).has_table("vulnerability_catalog"):
            enrich_db = cand_db
        else:
            cand_db.close()
    except Exception:
        enrich_db = None

    all_vulns: List[Dict[str, Any]] = []
    try:
        for v in all_vulns_raw:
            norm = normalize_vulnerability(v, db=enrich_db)
            enriched_item = dict(v)

            u = v.get("url", "")
            p_u = urlparse(u)
            v_netloc = (p_u.netloc or "").lower()
            v_path = p_u.path or "/"
            v_origin = normalize_target_origin(u) or f"{p_u.scheme or 'http'}://{v_netloc}"

            # Determine coverage family
            cov_family = v.get("coverage_family")
            if not cov_family:
                fid_low = str(v.get("id", "")).lower()
                if fid_low.startswith("cve-") or fid_low.startswith("cnvd-"):
                    cov_family = "known_cve_signature"
                elif "csrf" in fid_low:
                    cov_family = "csrf"
                elif "redirect" in fid_low:
                    cov_family = "open_redirect"
                elif "env" in fid_low or "config" in fid_low:
                    cov_family = "exposed_configuration"
                elif "panel" in fid_low:
                    cov_family = "exposed_panels"
                elif "backup" in fid_low:
                    cov_family = "backup_file_discovery"
                elif "cookie" in fid_low:
                    cov_family = "cookie_security"
                elif "password" in fid_low or "unsecure" in fid_low:
                    cov_family = "cleartext_password_submission"
                elif "csp" in fid_low:
                    cov_family = "csp_posture"
                elif "header" in fid_low or "hsts" in fid_low:
                    cov_family = "web_headers"
                elif "tech" in fid_low or "version" in fid_low:
                    cov_family = "technology_version_check"
                elif any(cat in fid_low for cat in ["cves", "vulnerabilities"]):
                    cov_family = "product_specific_vulnerability"
                else:
                    cov_family = "safe_signature_based_checks"

            # Deterministic finding_id
            f_id = v.get("finding_id")
            if not f_id:
                seed = f"{v_origin}:{cov_family}:{v_path}::{v.get('id', '')}"
                f_id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

            enriched_item.update({
                "finding_id": f_id,
                "target": v.get("target") or v_origin,
                "coverage_family": cov_family,
                "sources": v.get("sources", ["nuclei"]),
                "scanner_severity": norm.get("scanner_severity"),
                "source_severity": norm.get("scanner_severity"),
                "cvss_severity": norm.get("cvss_severity"),
                "effective_severity": norm.get("effective_severity"),
                "severity": norm.get("effective_severity", "UNKNOWN"),
                "severity_source": norm.get("severity_source"),
                "is_api_context": norm.get("is_api_context", False),
                "source_rule": v.get("source_rule", v.get("id")),
                "source_evidence": v.get("source_evidence", v.get("evidence", [])),
                "tool_sources": v.get("tool_sources", {}),
                "cve_id": norm.get("cve_id"),
                "cve_ids": norm.get("cve_ids") or ([norm["cve_id"]] if norm.get("cve_id") else []),
                "cve_status": norm.get("cve_status"),
                "finding_category": norm.get("finding_category"),
                "cwe_id": norm.get("cwe_id"),
                "cwe_ids": norm.get("cwe_ids") or ([norm["cwe_id"]] if norm.get("cwe_id") else []),
                "scanner_cwe_ids": norm.get("scanner_cwe_ids") or [],
                "cwe_status": norm.get("cwe_status"),
                "cwe_mapping_source": norm.get("cwe_mapping_source"),
                "cwe_mapping_method": norm.get("cwe_mapping_method"),
                "cwe_mapping_usage": norm.get("cwe_mapping_usage"),
                "cwe_review_notes": norm.get("cwe_review_notes") or [],
                "cwe_assessments": norm.get("cwe_assessments") or [],
                "csp_violation_types": norm.get("csp_violation_types") or [],
                "nvd_cwe_placeholders": norm.get("nvd_cwe_placeholders") or [],
                "cvss_score": norm.get("cvss_score"),
                "cvss_vector": norm.get("cvss_vector"),
                "cvss_version": norm.get("cvss_version"),
                "cvss_source": norm.get("cvss_source"),
                "cvss_source_type": norm.get("cvss_source_type"),
                "cvss_status": norm.get("cvss_status"),
                "cvss_assessments": norm.get("cvss_assessments") or [],
                "scanner_cvss_score": norm.get("scanner_cvss_score"),
                "scanner_cvss_vector": norm.get("scanner_cvss_vector"),
                "scanner_cvss_version": norm.get("scanner_cvss_version"),
                "scanner_cvss_source": norm.get("scanner_cvss_source"),
                "scanner_cvss_reference_url": norm.get("scanner_cvss_reference_url"),
                "scanner_cvss_trusted": norm.get("scanner_cvss_trusted"),
                "scanner_cvss_display_eligible": norm.get("scanner_cvss_display_eligible"),
                "scanner_cvss_validation_status": norm.get("scanner_cvss_validation_status"),
                "template_version": norm.get("template_version") or v.get("template_version") or v.get("templates_version"),
                "scanner_epss_score": norm.get("scanner_epss_score"),
                "scanner_epss_percentile": norm.get("scanner_epss_percentile"),
                "owasp_category": norm.get("owasp_category"),
                "owasp_2025_categories": norm.get("owasp_2025_categories") or [],
                "owasp_2021_categories": norm.get("owasp_2021_categories") or [],
                "owasp_api_category": norm.get("owasp_api_category"),
                "owasp_api_2023_categories": norm.get("owasp_api_2023_categories") or [],
                "owasp_mappings_detail": norm.get("owasp_mappings_detail") or [],
                "owasp_mapping_version": norm.get("owasp_mapping_version"),
                "owasp_mapping_source": norm.get("owasp_mapping_source"),
                "owasp_mapping_method": norm.get("owasp_mapping_method"),
                "owasp_status": norm.get("owasp_status"),
                "standard_remediation": norm.get("standard_remediation") or v.get("remediation"),
                "is_cisa_kev": norm.get("is_cisa_kev"),
                "kev_status": norm.get("kev_status"),
                "cisa_kev_date_added": norm.get("cisa_kev_date_added"),
                "cisa_kev_due_date": norm.get("cisa_kev_due_date"),
                "cisa_ransomware_use": norm.get("cisa_ransomware_use"),
                "epss_score": norm.get("epss_score"),
                "epss_percentile": norm.get("epss_percentile"),
                "epss_date": norm.get("epss_date"),
                "epss_status": norm.get("epss_status"),
                "enrichment_status": norm.get("enrichment_status"),
                "enrichment_source": norm.get("enrichment_source"),
                "enrichment_snapshot_type": "initial_local_normalization",
                "fingerprint": norm.get("fingerprint"),
            })
            all_vulns.append(enriched_item)
    finally:
        if enrich_db is not None:
            try:
                enrich_db.close()
            except Exception:
                pass

    # Sort strictly by effective severity: CRITICAL -> HIGH -> MEDIUM -> LOW -> NONE -> INFORMATIONAL -> UNKNOWN
    sort_rank = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "NONE": 5, "INFORMATIONAL": 6, "INFO": 6, "UNKNOWN": 7}
    all_vulns.sort(key=lambda x: sort_rank.get(str(x.get("effective_severity") or x.get("severity") or "UNKNOWN").upper(), 8))

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for v in all_vulns:
        s = str(v.get("effective_severity") or v.get("severity") or "unknown").lower()
        if s in ("informational", "none"):
            severity_counts["info"] += 1
        elif s in severity_counts:
            severity_counts[s] += 1
        else:
            severity_counts["unknown"] += 1
            
    unified_file = output_path or os.path.join(session_dir, "unified_vulnerabilities.json")
    if write_canonical or output_path:
        from core.fs_utils import atomic_write_json
        atomic_write_json(unified_file, all_vulns, indent=2, ensure_ascii=False, fsync=True)
    if isinstance(timings_out, dict):
        timings_out["normalize_enrich_ms"] = round((time.perf_counter() - t_norm) * 1000.0, 2)
        timings_out["unification_total_ms"] = round((time.perf_counter() - uni_t0) * 1000.0, 2)

    print(f"[+] Results unified: {len(all_vulns)} unique finding(s) after integration and deduplication.", flush=True)
    for sev_name, cnt in severity_counts.items():
        if cnt > 0:
            print(f"    - {sev_name.upper()}: {cnt}", flush=True)

    triage_suffix = ""
    if suppressed_fps:
        triage_suffix = f" [Smart Triage: تم استبعاد {len(suppressed_fps)} تنبيهات تحويل كاذبة تلقائياً]"
    elif canonicalized_count > 0:
        triage_suffix = f" [Smart Triage: تم توحيد {canonicalized_count} ملاحظات تحويل مكررة]"

    if update_session_status:
        update_status(
            scan_id,
            log_message=f"تم إعداد التقرير الموحد للثغرات: الإجمالي {len(all_vulns)} ثغرة وملاحظة (تكامل بين Nuclei و Wapiti بدون تكرار).{triage_suffix}",
            stats_update={
                "vulnerabilities_count": len(all_vulns),
                "vuln_by_severity": severity_counts
            }
        )
    print("\n[+] Saved vulnerability findings and JSON reports.\n", flush=True)
    return all_vulns
