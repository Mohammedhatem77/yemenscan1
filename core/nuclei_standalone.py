"""
Standalone Independent Nuclei Execution Engine for YemenScan.

Provides:
1. Catalog-driven independent execution (`run_catalog_nuclei_scan`) strictly bound to
   a frozen PostgreSQL repository version, verified ready templates, SHA-256 snapshot
   integrity verification, isolated Docker execution, honest 7-state lifecycle tracking,
   and full provenance/classification enrichment.
2. Backward-compatible legacy `run_standalone_nuclei` helper preserved for regression tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from core.nuclei_shared import (
    BASE_DIR,
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_RUNTIME_TEMPLATES_DIR,
    NUCLEI_TEMPLATES_OFFICIAL_DIR,
    normalize_target_origin,
    parse_nuclei_json_output,
)
from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.session import get_session_dir, update_status


# Nuclei v3 CLI `-pt` uses `tcp` rather than the catalog's canonical `network` label.
_PROTOCOL_CLI_MAP: Dict[str, str] = {
    "network": "tcp",
}
_SAFE_PROTOCOL_SET = {"http", "dns", "ssl", "tcp", "websocket", "whois", "headless"}


def verify_and_stage_template_bundle(
    source_dir: str,
    bundle_dir: str,
    template_specs: Dict[str, Dict[str, Any]],
) -> List[str]:
    """
    Verifies every selected template file on disk against its authoritative
    PostgreSQL SHA-256 content_hash and stages only verified templates (plus
    referenced helpers/ and .nuclei-ignore) into bundle_dir.
    Fails closed on path traversal, missing files, or checksum mismatch.
    """
    if not source_dir or not os.path.isdir(source_dir):
        raise FileNotFoundError(f"مسار مستودع القوالب غير موجود على الخادم: {source_dir}")

    os.makedirs(bundle_dir, exist_ok=True)
    abs_source_root = os.path.abspath(source_dir)
    abs_bundle_root = os.path.abspath(bundle_dir)
    needs_helpers = False
    verified_ids: List[str] = []

    for tid, spec in template_specs.items():
        raw_rel = str(spec.get("relative_path") or "").strip().replace("\\", "/").lstrip("/")
        expected_hash = str(spec.get("content_hash") or "").strip().lower()
        if (
            not raw_rel
            or ".." in raw_rel.split("/")
            or raw_rel.startswith("/")
            or len(expected_hash) != 64
        ):
            raise ValueError(f"بيانات المسار أو بصمة التحقق للقالب '{tid}' غير صالحة.")

        src_file = os.path.abspath(os.path.join(abs_source_root, raw_rel))
        if not src_file.startswith(abs_source_root + os.sep) or not os.path.isfile(src_file):
            raise FileNotFoundError(f"ملف القالب المعتمد '{raw_rel}' غير موجود في اللقطة المجمّدة.")

        hasher = hashlib.sha256()
        content_bytes: bytes
        with open(src_file, "rb") as fh:
            content_bytes = fh.read()
            hasher.update(content_bytes)
        actual_hash = hasher.hexdigest().lower()
        if actual_hash != expected_hash:
            raise ValueError(
                f"فشل التحقق من سلامة القالب '{tid}' ({raw_rel}): عدم تطابق بصمة SHA-256."
            )

        if b"helpers/" in content_bytes:
            needs_helpers = True

        dst_file = os.path.abspath(os.path.join(abs_bundle_root, raw_rel))
        if not dst_file.startswith(abs_bundle_root + os.sep):
            raise ValueError(f"وجهة نسخ غير صالحة للقالب '{tid}'.")
        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
        shutil.copy2(src_file, dst_file)
        verified_ids.append(tid)

    # Copy helper templates only if referenced by verified templates
    helpers_src = os.path.join(abs_source_root, "helpers")
    if needs_helpers and os.path.isdir(helpers_src):
        helpers_dst = os.path.join(abs_bundle_root, "helpers")
        if os.path.abspath(helpers_src) != os.path.abspath(helpers_dst):
            shutil.copytree(helpers_src, helpers_dst, dirs_exist_ok=True)

    # Preserve official .nuclei-ignore exclusions if present
    ignore_src = os.path.join(abs_source_root, ".nuclei-ignore")
    if os.path.isfile(ignore_src):
        ignore_dst = os.path.join(abs_bundle_root, ".nuclei-ignore")
        if os.path.abspath(ignore_src) != os.path.abspath(ignore_dst):
            shutil.copy2(ignore_src, ignore_dst)

    return verified_ids


def build_catalog_nuclei_args(
    targets_path: str,
    bundle_dir: str,
    output_path: str,
    protocols: Optional[List[str]] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    interactsh_enabled: bool = False,
    isolated_lab_network: bool = False,
    egress_proxy_url: Optional[str] = None,
    resolvers_path: Optional[str] = None,
) -> List[str]:
    """
    Constructs strict CLI arguments for catalog-selected Nuclei execution inside Docker.
    Notice: Does NOT filter out selected info/low templates or force -pt http only;
    executes the exact verified bundle using dynamic approved protocols.
    Restricts local/private network access (`-lna`) by default for public targets,
    omitting it ONLY when inside an externally verified isolated lab network (`isolated_lab_network=True`).
    """
    bounded_rl = max(1, min(300, int(rate_limit or 150)))
    bounded_c = max(1, min(50, int(concurrency or 25)))
    # IAM.5.5 / IAM.6.5: Enforce admin-managed platform Nuclei ceilings
    try:
        from core.platform_settings import apply_nuclei_platform_ceilings
        bounded_rl, bounded_c = apply_nuclei_platform_ceilings(bounded_rl, bounded_c)
    except Exception:
        pass

    clean_protos = sorted({
        _PROTOCOL_CLI_MAP.get(str(p).strip().lower(), str(p).strip().lower())
        for p in (protocols or [])
        if _PROTOCOL_CLI_MAP.get(str(p).strip().lower(), str(p).strip().lower()) in _SAFE_PROTOCOL_SET
    })

    args: List[str] = [
        "-l", targets_path,
        "-t", bundle_dir,
        "-jsonl",
        "-o", output_path,
        "-stats",
        "-sj",
        "-si", "1",
        "-dut",
    ]
    if not isolated_lab_network and not egress_proxy_url:
        args.append("-lna")
    args.extend([
        "-iv", "4",
        "-rl", str(bounded_rl),
        "-c", str(bounded_c),
        "-bs", str(bounded_c),
        "-timeout", "10" if isolated_lab_network else "6",
        "-retries", "1",
        "-duc",
        "-nc",
        "-silent",
    ])
    if clean_protos:
        args.extend(["-pt", ",".join(clean_protos)])
    if not interactsh_enabled:
        args.append("-ni")
    if egress_proxy_url:
        args.extend(["-p", str(egress_proxy_url), "-pi"])
    if resolvers_path:
        args.extend(["-r", str(resolvers_path)])

    return args


def _parse_nuclei_stats_from_output(output_text: str) -> Dict[str, Optional[int]]:
    """
    Extracts execution counters emitted by Nuclei `-stats -sj` when available.
    Returns counts or None if stats lines were not emitted.
    """
    parsed_stats: Dict[str, Optional[int]] = {
        "templates": None,
        "requests": None,
        "total": None,
        "matched": None,
        "errors": None,
    }
    if not output_text:
        return parsed_stats

    for raw_line in str(output_text).splitlines():
        line = raw_line.strip()
        if not line.startswith("{") or not line.endswith("}"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        for key in ("templates", "requests", "total", "matched", "errors"):
            val = obj.get(key)
            if val is not None:
                try:
                    parsed_stats[key] = int(val)
                except (TypeError, ValueError):
                    pass
    return parsed_stats


def _build_nuclei_target_inputs(clean_target: str) -> Tuple[List[str], Set[str]]:
    """Prepares target strings and accepted host origins for provenance checking."""
    t = clean_target.strip()
    targets: List[str] = []
    valid_origins: Set[str] = set()

    if t.startswith("http://") or t.startswith("https://"):
        norm = normalize_target_origin(t)
        parsed = urlparse(t)
        host = (parsed.hostname or "").lower().rstrip(".")
        if norm:
            targets.append(t)
            valid_origins.add(norm)
        if host:
            valid_origins.update({
                f"https://{host}",
                f"http://{host}",
                f"http://{host}:443",
                f"http://{host}:80",
            })
            if parsed.port:
                valid_origins.add(f"http://{host}:{parsed.port}")
                valid_origins.add(f"https://{host}:{parsed.port}")
    else:
        host = t.split("/")[0].split(":")[0].strip().lower().rstrip(".")
        if host:
            https_origin = f"https://{host}"
            http_origin = f"http://{host}"
            targets = [https_origin, http_origin, host]
            valid_origins.update({
                https_origin,
                http_origin,
                f"http://{host}:443",
                f"http://{host}:80",
            })
            if ":" in t:
                valid_origins.add(f"http://{t.lower()}")
                valid_origins.add(f"https://{t.lower()}")

    return targets, valid_origins


def _read_raw_jsonl_records(raw_file: str) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Indexes raw Nuclei JSONL lines by (template_id, matched_at, matcher_name) for metadata enrichment."""
    raw_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    if not os.path.isfile(raw_file):
        return raw_map
    with open(raw_file, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                if not isinstance(rec, dict):
                    continue
                tid = str(rec.get("template-id") or rec.get("template_id") or "").strip()
                mat = str(rec.get("matched-at") or rec.get("matched_at") or rec.get("host") or "").strip()
                mname = str(rec.get("matcher-name") or rec.get("matcher_name") or "").strip()
                if tid and mat:
                    raw_map[(tid, mat, mname)] = rec
            except Exception:
                continue
    return raw_map


def _enrich_catalog_findings(
    findings: List[Dict[str, Any]],
    raw_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    db_rows_by_tid: Dict[str, Any],
    repo_ver_id: str,
    upstream_version: str,
    policy_version: str,
    scan_id: str,
    owner_id: Optional[int],
) -> List[Dict[str, Any]]:
    """Enriches parsed Nuclei findings with provenance, catalog refs, CVE/CWE lists, and evidence."""
    enriched: List[Dict[str, Any]] = []
    for item in findings:
        f = dict(item)
        tid = str(f.get("template_id") or f.get("id") or "").strip()
        mat = str(f.get("matched_at") or f.get("url") or "").strip()
        mname = str(f.get("matcher_name") or "").strip()

        raw_rec = raw_map.get((tid, mat, mname), {})
        info = raw_rec.get("info") if isinstance(raw_rec.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        db_row = db_rows_by_tid.get(tid)

        # References (strictly from template info/catalog, never fabricated)
        raw_refs = info.get("reference") or info.get("references")
        if isinstance(raw_refs, list):
            refs = [str(r).strip() for r in raw_refs if str(r).strip()]
        elif isinstance(raw_refs, str) and raw_refs.strip():
            refs = [raw_refs.strip()]
        elif db_row and isinstance(db_row.template_metadata, dict):
            db_refs = db_row.template_metadata.get("references") or []
            refs = [str(r).strip() for r in db_refs if str(r).strip()] if isinstance(db_refs, list) else []
        else:
            refs = []

        # Preserve full CVE / CWE lists without inventing missing IDs
        cve_ids: List[str] = []
        raw_cves = classification.get("cve-id") or classification.get("cve_id")
        if isinstance(raw_cves, list):
            cve_ids = [str(c).strip().upper() for c in raw_cves if str(c).strip()]
        elif isinstance(raw_cves, str) and raw_cves.strip():
            cve_ids = [raw_cves.strip().upper()]
        elif db_row and db_row.cve_ids:
            cve_ids = [str(c).strip().upper() for c in db_row.cve_ids if str(c).strip()]
        if not cve_ids and f.get("cve_id"):
            cve_ids = [str(f["cve_id"])]

        cwe_ids: List[str] = []
        raw_cwes = classification.get("cwe-id") or classification.get("cwe_id")
        if isinstance(raw_cwes, list):
            cwe_ids = [str(c).strip().upper() for c in raw_cwes if str(c).strip()]
        elif isinstance(raw_cwes, str) and raw_cwes.strip():
            cwe_ids = [raw_cwes.strip().upper()]
        elif db_row and db_row.cwe_ids:
            cwe_ids = [str(c).strip().upper() for c in db_row.cwe_ids if str(c).strip()]
        if not cwe_ids and f.get("cwe_id"):
            cwe_ids = [str(f["cwe_id"])]

        # Supporting evidence (safe fields; never emit arbitrary credentials)
        extracted = f.get("extracted_results")
        curl_cmd = f.get("curl_command")
        evidence_parts: List[str] = []
        if mname:
            evidence_parts.append(f"matcher={mname}")
        if extracted:
            evidence_parts.append(f"extracted={extracted}")
        if curl_cmd:
            evidence_parts.append(str(curl_cmd))
        elif mat:
            evidence_parts.append(f"matched_at={mat}")
        evidence_str = " | ".join(evidence_parts)[:2000]

        f["cve_ids"] = cve_ids
        f["cwe_ids"] = cwe_ids
        f["cve_id"] = f.get("cve_id") or (cve_ids[0] if cve_ids else None)
        f["cwe_id"] = f.get("cwe_id") or (cwe_ids[0] if cwe_ids else None)
        f["references"] = refs
        f["reference"] = refs
        f["affected_url"] = mat
        f["evidence"] = evidence_str
        f["detection_status"] = "confirmed" if (extracted or mname or curl_cmd) else "scanner_match"
        f["scan_id"] = scan_id
        f["owner_id"] = owner_id
        f["repository_version_id"] = repo_ver_id
        f["upstream_version"] = upstream_version
        f["templates_version"] = upstream_version
        f["policy_version"] = policy_version
        enriched.append(f)

    return enriched


def _persist_lifecycle_to_status(scan_id: str, lifecycle: Dict[str, int], log_message: Optional[str] = None) -> None:
    """Safely updates status.json template_lifecycle counters alongside standard session status."""
    status_file = os.path.join(get_session_dir(scan_id), "status.json")
    try:
        if os.path.isfile(status_file):
            with open(status_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            data["template_lifecycle"] = dict(lifecycle)
            if isinstance(data.get("stats"), dict):
                data["stats"]["executed_templates"] = lifecycle.get("executed", 0)
                data["stats"]["failed_templates"] = lifecycle.get("failed", 0)
                data["stats"]["with_findings_templates"] = lifecycle.get("with_findings", 0)
            with open(status_file, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass
    if log_message:
        update_status(scan_id, log_message=log_message)


def run_catalog_nuclei_scan(
    session_dir: str,
    scan_id: str,
    db: Optional[Any] = None,
    run_docker_tool_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executes a verified, catalog-bound independent Nuclei scan:
    - Loads frozen selection manifest (`nuclei_frozen_selection.json`).
    - Re-validates repository version (`active` only), target security, policy eligibility,
      target compatibility, scope authorization, and server capabilities right before execution.
    - Verifies SHA-256 checksums of every template file before launching Docker.
    - Tracks all 7 template lifecycle states accurately without false-success claims.
    """
    from core.standalone_nuclei_service import resolve_server_environment_capabilities
    from core.target_validator import TargetValidationError, evaluate_target_policy, validate_standalone_target
    from core.template_selection_service import ScanMode, TemplateSelectionService
    from database import SessionLocal
    from models.template_catalog import NucleiTemplate

    manifest_path = os.path.join(session_dir, "nuclei_frozen_selection.json")
    if not os.path.isfile(manifest_path):
        err = "ملف تجميد الاختيارات (nuclei_frozen_selection.json) غير موجود؛ يُمنع التراجع للتنفيذ العشوائي."
        return {
            "tool": "nuclei",
            "status": "failed",
            "scan_id": scan_id,
            "error_message": err,
            "total_findings": 0,
            "findings": [],
            "template_lifecycle": {
                "selected": 0, "compatible": 0, "ready": 0,
                "dispatched": 0, "executed": 0, "failed": 0, "with_findings": 0,
            },
        }

    with open(manifest_path, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)

    repo_ver_id = str(manifest.get("repository_version_id") or "")
    raw_target = str(manifest.get("target") or "")
    owner_id = manifest.get("owner_id")
    frozen_selected_ids = list(manifest.get("frozen_selected_ids") or [])
    frozen_ready_ids = list(manifest.get("frozen_ready_ids") or [])
    rate_limit = int(manifest.get("rate_limit") or 150)
    concurrency = int(manifest.get("concurrency") or 25)
    lifecycle = dict(manifest.get("template_lifecycle") or {
        "selected": len(frozen_selected_ids),
        "compatible": len(frozen_ready_ids),
        "ready": len(frozen_ready_ids),
        "dispatched": 0,
        "executed": 0,
        "failed": 0,
        "with_findings": 0,
    })

    def _fail_result(msg: str, ready_cnt: int = 0) -> Dict[str, Any]:
        lifecycle["dispatched"] = lifecycle.get("dispatched", 0)
        lifecycle["executed"] = 0
        lifecycle["failed"] = max(ready_cnt, lifecycle.get("dispatched", 0))
        _persist_lifecycle_to_status(scan_id, lifecycle, log_message=f"❌ {msg}")
        return {
            "tool": "nuclei",
            "status": "failed",
            "scan_id": scan_id,
            "target": raw_target,
            "repository_version_id": repo_ver_id,
            "upstream_version": manifest.get("upstream_version"),
            "policy_version": manifest.get("policy_version"),
            "error_message": msg,
            "total_findings": 0,
            "findings": [],
            "template_lifecycle": lifecycle,
        }

    owns_db = db is None
    if db is None:
        db = SessionLocal()

    try:
        # 1. Re-validate target safety in worker (defense-in-depth)
        try:
            clean_target = validate_standalone_target("nuclei", raw_target)
            pol_decision = evaluate_target_policy(raw_target, check_dns=False, verify_lab_network=True)
        except TargetValidationError as ve:
            return _fail_result(f"فشل التحقق الأمني للهدف: {ve}", len(frozen_ready_ids))

        is_lab_mode = pol_decision.authorization.authorization_mode == "local_lab"
        lab_egress_network: Optional[str] = None
        ext_egress_handle = None
        ext_egress_result = None
        if is_lab_mode:
            from core.nuclei_execution_engine import EgressControllerSpec, EgressIsolationVerifier
            lab_egress_net = (os.getenv("YEMENSCAN_LAB_EGRESS_NETWORK") or "").strip()
            ctrl_id = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_ID") or "").strip()
            ctrl_ep = (os.getenv("YEMENSCAN_EGRESS_CONTROL_ENDPOINT") or "").strip()
            if not (lab_egress_net and ctrl_id and ctrl_ep):
                return _fail_result(
                    "فشل العزل الشبكي للمختبر: لم يتم تكوين وحدة التحكم بالخروج الشبكي المعزولة (YEMENSCAN_LAB_EGRESS_NETWORK).",
                    len(frozen_ready_ids),
                )
            eg_spec = EgressControllerSpec(
                network_name=lab_egress_net,
                proxy_endpoint=ctrl_ep,
                enforced_protocols=("http", "dns", "javascript", "ssl", "network", "headless"),
                controller_id=ctrl_id,
            )
            eg_res = EgressIsolationVerifier().verify_posture(
                scan_job_id=scan_id,
                all_loopback_contract=False,
                allow_loopback_for_tests=False,
                require_egress_isolation=True,
                isolated_egress_network=lab_egress_net,
                egress_controller=eg_spec,
                contract_protocols=["http"],
                authorized_scopes=pol_decision.authorization.authorized_scopes,
                is_real_docker_backend=True,
            )
            if not eg_res.verified:
                return _fail_result(
                    f"فشل التحقق الحي من العزل الشبكي للمختبر ({eg_res.reason}).",
                    len(frozen_ready_ids),
                )
            lab_egress_network = eg_res.network_mode
        elif run_docker_tool_fn is None:
            from core.external_egress_controller import (
                start_external_egress_controller,
                stop_external_egress_controller,
            )
            from core.nuclei_execution_engine import EgressIsolationVerifier
            try:
                ext_egress_handle = start_external_egress_controller(
                    scan_id,
                    pol_decision.authorization.authorized_scopes,
                )
                ext_egress_result = EgressIsolationVerifier().verify_posture(
                    scan_job_id=scan_id,
                    all_loopback_contract=False,
                    allow_loopback_for_tests=False,
                    require_egress_isolation=True,
                    isolated_egress_network=ext_egress_handle.spec.network_name,
                    egress_controller=ext_egress_handle.spec,
                    contract_protocols=["http"],
                    authorized_scopes=pol_decision.authorization.authorized_scopes,
                    is_real_docker_backend=True,
                )
                if not ext_egress_result.verified:
                    stop_external_egress_controller(ext_egress_handle)
                    return _fail_result(
                        f"فشل التحقق الحي من العزل الشبكي الخارجي ({ext_egress_result.reason}).",
                        len(frozen_ready_ids),
                    )
            except Exception as eg_exc:
                stop_external_egress_controller(ext_egress_handle)
                return _fail_result(
                    f"فشل تشغيل وحدة التحكم بالخروج الشبكي الخارجي ({eg_exc}).",
                    len(frozen_ready_ids),
                )

        # 2. Re-validate repository version state (never execute staging)
        svc = TemplateSelectionService(session=db)
        v_info = svc.get_version_info(repo_ver_id)
        if not v_info or v_info.status != "active" or not v_info.is_usable_for_scan:
            st_lbl = v_info.status if v_info else "missing"
            return _fail_result(
                f"إصدار مستودع القوالب '{repo_ver_id}' غير معتمد للتنفيذ الفعلي (الحالة: {st_lbl}).",
                len(frozen_ready_ids),
            )

        # 3. Re-validate policy eligibility & server execution readiness before run
        val = svc.validate_selection(repo_ver_id, frozen_selected_ids, ScanMode.INDEPENDENT)
        if not val.eligible_ids:
            return _fail_result("لا توجد قوالب مؤهلة بعد إعادة التحقق في العامل.", len(frozen_ready_ids))

        caps = resolve_server_environment_capabilities()
        eval_res = svc.evaluate_target_and_readiness(
            repository_version_id=repo_ver_id,
            template_ids=val.eligible_ids,
            target=clean_target,
            scan_mode=ScanMode.INDEPENDENT,
            environment_caps=caps,
        )
        frozen_set = set(frozen_ready_ids)
        verified_ready_ids = [
            item.template_id
            for item in eval_res.templates
            if item.overall_ready and item.template_id in frozen_set
        ]
        lifecycle["selected"] = len(val.eligible_ids)
        lifecycle["compatible"] = max(0, eval_res.total_evaluated - eval_res.incompatible_target_count)
        lifecycle["ready"] = len(verified_ready_ids)

        if not verified_ready_ids:
            return _fail_result("لم تعد أي من القوالب المختارة متوافقة أو جاهزة عند إعادة التقييم.", len(frozen_ready_ids))

        # 4. Load authoritative DB hashes & protocols
        db_rows = (
            db.query(NucleiTemplate)
            .filter(
                NucleiTemplate.repository_version_id == repo_ver_id,
                NucleiTemplate.template_id.in_(verified_ready_ids),
            )
            .all()
        )
        db_rows_by_tid = {r.template_id: r for r in db_rows}
        template_specs: Dict[str, Dict[str, Any]] = {}
        proto_set: Set[str] = set()
        for tid in verified_ready_ids:
            row = db_rows_by_tid.get(tid)
            if not row:
                return _fail_result(f"القالب '{tid}' مفقود من الكتالوج المركزي.", len(verified_ready_ids))
            template_specs[tid] = {
                "relative_path": row.relative_path,
                "content_hash": row.content_hash,
            }
            for p in (row.protocols or []):
                proto_set.add(str(p).strip().lower())

        # Resolve physical template source (repository_path or session_dir/nuclei_bundle)
        staged_session_bundle = os.path.join(session_dir, "nuclei_bundle")
        resolved_repo_path = ""
        if v_info.repository_path:
            cand_repo = (
                v_info.repository_path
                if os.path.isabs(v_info.repository_path)
                else os.path.join(BASE_DIR, v_info.repository_path)
            )
            if os.path.isdir(cand_repo):
                resolved_repo_path = cand_repo
            elif os.path.isdir(v_info.repository_path):
                resolved_repo_path = v_info.repository_path
        source_dir = (
            resolved_repo_path
            if resolved_repo_path
            else (staged_session_bundle if os.path.isdir(staged_session_bundle) else "")
        )
        if not source_dir:
            return _fail_result(
                "تعذر الوصول إلى ملفات لقطة القوالب المجمّدة أو حزمة الجلسة في العامل (تحقق من ربط /app/storage).",
                len(verified_ready_ids),
            )

        # 5. Prepare isolated work directory inside session_dir (DooD safe)
        temp_dir = tempfile.mkdtemp(prefix=".tmp_nuc_exec_", dir=session_dir)
        runner_fn = run_docker_tool_fn or run_docker_tool
        exec_bundle_dir = os.path.join(temp_dir, "nuclei_bundle")

        try:
            verified_ids = verify_and_stage_template_bundle(source_dir, exec_bundle_dir, template_specs)
            targets_list, valid_origins = _build_nuclei_target_inputs(clean_target)
            if not targets_list:
                return _fail_result("تعذر تجهيز قائمة الأهداف الصالحة للتنفيذ.", len(verified_ids))

            tf_path = os.path.join(temp_dir, "nuclei_targets.txt")
            with open(tf_path, "w", encoding="utf-8") as tf:
                for tgt in targets_list:
                    tf.write(f"{tgt}\n")

            egress_proxy_url = None
            resolvers_container_path = None
            if ext_egress_result is not None and ext_egress_result.verified:
                if proto_set & {"network", "ssl", "javascript", "websocket", "whois"}:
                    egress_proxy_url = ext_egress_result.socks5_proxy_endpoint or ext_egress_result.http_proxy_endpoint
                else:
                    egress_proxy_url = ext_egress_result.http_proxy_endpoint or ext_egress_result.socks5_proxy_endpoint
                if "dns" in proto_set and ext_egress_result.dns_resolver_endpoint:
                    res_local = os.path.join(temp_dir, "resolvers.txt")
                    with open(res_local, "w", encoding="utf-8", newline="\n") as rf:
                        rf.write(f"{ext_egress_result.dns_resolver_endpoint}\n")
                    resolvers_container_path = "/data/resolvers.txt"

            args = build_catalog_nuclei_args(
                targets_path="/data/nuclei_targets.txt",
                bundle_dir="/data/nuclei_bundle",
                output_path="/data/nuclei_raw.jsonl",
                protocols=sorted(proto_set),
                rate_limit=rate_limit,
                concurrency=concurrency,
                interactsh_enabled=caps.interactsh_available,
                isolated_lab_network=bool(is_lab_mode and lab_egress_network),
                egress_proxy_url=egress_proxy_url,
                resolvers_path=resolvers_container_path,
            )

            lifecycle["dispatched"] = len(verified_ids)
            _persist_lifecycle_to_status(
                scan_id,
                lifecycle,
                log_message=f"🚀 إرسال {len(verified_ids)} قالب متحقق منه ببصمة SHA-256 إلى محرك Nuclei.",
            )

            cancelled = False
            success = False
            proc_output = ""
            try:
                run_kwargs: Dict[str, Any] = {
                    "image": NUCLEI_DOCKER_IMAGE,
                    "args": args,
                    "volume_dir": temp_dir,
                    "timeout": 600,
                    "scan_id": scan_id,
                }
                if is_lab_mode and lab_egress_network:
                    run_kwargs["network_mode"] = lab_egress_network
                elif ext_egress_result is not None and ext_egress_result.verified:
                    run_kwargs["network_mode"] = ext_egress_result.network_mode
                if run_docker_tool_fn is None:
                    run_kwargs["enforce_timeout"] = True
                    run_kwargs["total_budget_seconds"] = 600.0
                success, proc_output = runner_fn(**run_kwargs)
            except ScanCancelledException as ce:
                cancelled = True
                proc_output = str(ce)

            # Copy raw JSONL output safely into session_dir for auditability & partial recovery
            raw_exec_file = os.path.join(temp_dir, "nuclei_raw.jsonl")
            persisted_raw_file = os.path.join(session_dir, "nuclei_raw.jsonl")
            if os.path.isfile(raw_exec_file):
                shutil.copy2(raw_exec_file, persisted_raw_file)

            raw_target_file = persisted_raw_file if os.path.isfile(persisted_raw_file) else raw_exec_file
            raw_map = _read_raw_jsonl_records(raw_target_file)

            # For network/tcp/ssl templates, Nuclei may match non-80/443 ports on the exact target host
            # (e.g. target:21, target:22). Allow those exact-host origins without weakening host provenance.
            if proto_set & {"network", "tcp", "ssl"}:
                target_host = (
                    (urlparse(clean_target).hostname or "").lower().rstrip(".")
                    if "://" in clean_target
                    else clean_target.split("/")[0].split(":")[0].strip().lower().rstrip(".")
                )
                if target_host:
                    for raw_rec in raw_map.values():
                        rec_type = str(raw_rec.get("type") or "").strip().lower()
                        if rec_type not in ("tcp", "network", "ssl"):
                            continue
                        rec_mat = str(raw_rec.get("matched-at") or raw_rec.get("matched_at") or raw_rec.get("host") or "").strip()
                        rec_origin = normalize_target_origin(rec_mat)
                        if rec_origin:
                            rec_host = (urlparse(rec_origin).hostname or "").lower().rstrip(".")
                            if rec_host == target_host:
                                valid_origins.add(rec_origin)

            parsed_findings, raw_counts = parse_nuclei_json_output(
                raw_target_file,
                valid_target_origins=valid_origins,
            )
            enriched_findings = _enrich_catalog_findings(
                findings=parsed_findings,
                raw_map=raw_map,
                db_rows_by_tid=db_rows_by_tid,
                repo_ver_id=repo_ver_id,
                upstream_version=v_info.upstream_version,
                policy_version=v_info.policy_version or manifest.get("policy_version") or "unknown",
                scan_id=scan_id,
                owner_id=owner_id,
            )

            with_findings_cnt = len({str(item.get("template_id")) for item in enriched_findings if item.get("template_id")})
            stats = _parse_nuclei_stats_from_output(proc_output)
            dispatched_cnt = len(verified_ids)

            if cancelled or is_scan_cancelled(scan_id):
                exec_cnt = stats["templates"] if stats["templates"] is not None else with_findings_cnt
                exec_cnt = min(dispatched_cnt, max(with_findings_cnt, exec_cnt or 0))
                lifecycle["executed"] = exec_cnt
                lifecycle["failed"] = max(0, dispatched_cnt - exec_cnt)
                lifecycle["with_findings"] = with_findings_cnt
                _persist_lifecycle_to_status(scan_id, lifecycle, log_message="🛑 تم إيقاف الفحص مع حفظ النتائج المتاحة.")
                return {
                    "tool": "nuclei",
                    "status": "stopped",
                    "scan_id": scan_id,
                    "target": clean_target,
                    "repository_version_id": repo_ver_id,
                    "upstream_version": v_info.upstream_version,
                    "policy_version": v_info.policy_version,
                    "template_lifecycle": lifecycle,
                    "raw_counts": raw_counts,
                    "total_findings": len(enriched_findings),
                    "findings": enriched_findings,
                    "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
                }

            if not success:
                if enriched_findings:
                    exec_cnt = max(with_findings_cnt, stats["templates"] or 0)
                    lifecycle["executed"] = min(dispatched_cnt, exec_cnt)
                    lifecycle["failed"] = max(1, dispatched_cnt - lifecycle["executed"])
                    lifecycle["with_findings"] = with_findings_cnt
                    _persist_lifecycle_to_status(
                        scan_id,
                        lifecycle,
                        log_message=f"⚠️ انتهى الفحص بشكل جزئي ({proc_output[:200]}).",
                    )
                    return {
                        "tool": "nuclei",
                        "status": "partial",
                        "scan_id": scan_id,
                        "target": clean_target,
                        "repository_version_id": repo_ver_id,
                        "upstream_version": v_info.upstream_version,
                        "policy_version": v_info.policy_version,
                        "template_lifecycle": lifecycle,
                        "raw_counts": raw_counts,
                        "total_findings": len(enriched_findings),
                        "findings": enriched_findings,
                        "error_message": proc_output or "توقف التنفيذ جزئياً قبل إتمام كل القوالب.",
                    }
                return _fail_result(proc_output or "فشل حاوية محرك Nuclei أثناء التنفيذ.", dispatched_cnt)

            # Container succeeded (exit 0): verify stats never report 0 loaded templates or absent execution evidence
            if stats["templates"] is not None and stats["templates"] == 0 and dispatched_cnt > 0:
                return _fail_result("محرك Nuclei لم يحمّل أو ينفّذ أي قالب فعلياً من الحزمة المرسلة.", dispatched_cnt)
            if stats["templates"] is None and with_findings_cnt == 0 and dispatched_cnt > 0:
                return _fail_result(
                    "لم يُصدر محرك Nuclei إحصاءات تنفيذ أو نتائج تُثبت تشغيل القوالب المرسلة.",
                    dispatched_cnt,
                )

            stat_errors = stats["errors"] or 0
            executed_cnt = stats["templates"] if stats["templates"] is not None else max(0, dispatched_cnt - stat_errors)
            executed_cnt = min(dispatched_cnt, max(with_findings_cnt, executed_cnt))
            failed_cnt = max(0, dispatched_cnt - executed_cnt)

            lifecycle["executed"] = executed_cnt
            lifecycle["failed"] = failed_cnt
            lifecycle["with_findings"] = with_findings_cnt

            final_status = "partial" if failed_cnt > 0 else "success"
            _persist_lifecycle_to_status(
                scan_id,
                lifecycle,
                log_message=f"✅ اكتمل تنفيذ {executed_cnt}/{dispatched_cnt} قالب (ثغرات فريدة من {with_findings_cnt} قالب).",
            )
            return {
                "tool": "nuclei",
                "status": final_status,
                "scan_id": scan_id,
                "target": clean_target,
                "repository_version_id": repo_ver_id,
                "upstream_version": v_info.upstream_version,
                "policy_version": v_info.policy_version,
                "template_lifecycle": lifecycle,
                "raw_counts": raw_counts,
                "total_findings": len(enriched_findings),
                "findings": enriched_findings,
                "error_message": "تعذر تنفيذ بعض القوالب المختارة." if final_status == "partial" else None,
            }
        except Exception as stage_err:
            return _fail_result(str(stage_err), len(verified_ready_ids))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
    finally:
        if ext_egress_handle is not None:
            from core.external_egress_controller import stop_external_egress_controller
            stop_external_egress_controller(ext_egress_handle)
        if owns_db:
            db.close()


# ---------------------------------------------------------------------------
# Backward-Compatible Legacy Wrapper (Preserved for existing standalone tests)
# ---------------------------------------------------------------------------

def build_standalone_nuclei_args(
    targets_path: str,
    selected_template_arg: str,
    output_path: str,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    additional_tags: Optional[List[str]] = None,
    isolated_lab_network: bool = False,
    egress_proxy_url: Optional[str] = None,
) -> List[str]:
    """
    Constructs the CLI argument vector for standalone Nuclei Docker container execution.
    Restricts local network access (`-lna`) by default, omitting it ONLY when inside
    an externally verified isolated Docker laboratory network (`isolated_lab_network=True`).
    """
    effective_severity = (severity or "medium,high,critical").strip()
    if effective_severity.lower() in ("all", "*"):
        effective_severity = "info,low,medium,high,critical"

    args = [
        "-l", targets_path,
        "-t", selected_template_arg,
        "-jsonl",
        "-o", output_path,
        "-severity", effective_severity,
        "-pt", "http",
        "-etags", "dos,fuzz,bruteforce,intrusive,local",
        "-dut",
        "-ni",
    ]
    if not isolated_lab_network and not egress_proxy_url:
        args.append("-lna")
    args.extend([
        "-iv", "4",
        "-irr",
        "-rl", str(rate_limit),
        "-c", str(concurrency),
        "-bs", str(concurrency),
        "-timeout", "6",
        "-retries", "1",
        "-duc",
        "-nc",
        "-silent"
    ])

    all_tags = list(additional_tags or [])
    if tags and tags.strip():
        all_tags.append(tags.strip())

    if all_tags:
        combined_tags = ",".join(t for t in all_tags if t)
        args.extend(["-tags", combined_tags])

    return args


def run_standalone_nuclei(
    target_url: str,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    run_docker_tool_fn: Optional[Any] = None,
    network_mode: Optional[str] = None,
    execution_status_out: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Legacy targeted Nuclei scan kept for backward-compatible endpoint callers.
    Supports official template libraries, direct category/tag filtering, configurable severities,
    adaptive rate limiting, and fail-closed Docker network isolation for registered lab targets.
    """
    from core.target_validator import (
        TargetErrorCode,
        TargetValidationError,
        parse_and_normalize_target,
    )
    if not target_url or not target_url.strip():
        raise TargetValidationError(
            "الهدف المطلوب لأداة Nuclei فارغ أو غير صالح.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    runner_fn = run_docker_tool_fn or run_docker_tool
    clean_target = target_url.strip()
    targets: List[str] = []
    valid_origins: Set[str] = set()

    parsed_t = parse_and_normalize_target(clean_target)

    if parsed_t.target_kind == "ipv6":
        # Nuclei container runs strictly with `-iv 4` (IPv4-only): explicitly surface unsupported IPv6.
        raise TargetValidationError(
            f"أداة Nuclei مقيدة حالياً بعناوين IPv4/النطاقات (-iv 4) ولا تدعم أهداف IPv6 ({parsed_t.normalized_host}).",
            status_code=400,
            code=TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            stage="tool_adaptation",
            target_kind="ipv6",
        )

    if parsed_t.origin:
        targets.append(parsed_t.origin)
        valid_origins.add(parsed_t.origin)
    else:
        url_h = parsed_t.url_host
        if parsed_t.explicit_port:
            https_origin = f"https://{url_h}" if parsed_t.explicit_port == 443 else f"https://{url_h}:{parsed_t.explicit_port}"
            http_origin = f"http://{url_h}" if parsed_t.explicit_port == 80 else f"http://{url_h}:{parsed_t.explicit_port}"
        else:
            https_origin = f"https://{url_h}"
            http_origin = f"http://{url_h}"
        targets = [https_origin, http_origin]
        valid_origins = {https_origin, http_origin}

    if not targets:
        return []

    tmp_base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scans", ".tmp"))
    os.makedirs(tmp_base, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="nuclei_single_", dir=tmp_base)
    try:
        tf = os.path.join(temp_dir, "nuclei_targets.txt")
        with open(tf, "w", encoding="utf-8") as f:
            for t in targets:
                f.write(f"{t}\n")

        target_templates_dir = NUCLEI_RUNTIME_TEMPLATES_DIR if os.path.exists(NUCLEI_RUNTIME_TEMPLATES_DIR) else NUCLEI_TEMPLATES_OFFICIAL_DIR
        extra_vols = [(target_templates_dir, "/opt/nuclei-templates")]

        selected_t_arg = "/opt/nuclei-templates"
        additional_tags = []

        if category and category.lower() not in ("all", "", "*", "none"):
            clean_cat = category.strip().lower()
            cat_http_path = os.path.join(target_templates_dir, "http", clean_cat)
            cat_direct_path = os.path.join(target_templates_dir, clean_cat)
            if os.path.exists(cat_http_path):
                selected_t_arg = f"/opt/nuclei-templates/http/{clean_cat}"
            elif os.path.exists(cat_direct_path):
                selected_t_arg = f"/opt/nuclei-templates/{clean_cat}"
            else:
                http_sub = os.path.join(target_templates_dir, "http")
                selected_t_arg = "/opt/nuclei-templates/http" if os.path.exists(http_sub) else "/opt/nuclei-templates"
                additional_tags.append(clean_cat)
        else:
            http_sub = os.path.join(target_templates_dir, "http")
            if os.path.exists(http_sub):
                selected_t_arg = "/opt/nuclei-templates/http"

        args = build_standalone_nuclei_args(
            targets_path="/data/nuclei_targets.txt",
            selected_template_arg=selected_t_arg,
            output_path="/data/nuclei_raw.jsonl",
            severity=severity,
            tags=tags,
            rate_limit=rate_limit,
            concurrency=concurrency,
            additional_tags=additional_tags,
            isolated_lab_network=bool(network_mode),
        )

        docker_kwargs: Dict[str, Any] = {
            "image": NUCLEI_DOCKER_IMAGE,
            "args": args,
            "volume_dir": temp_dir,
            "timeout": 300,
            "extra_volumes": extra_vols,
        }
        if network_mode is not None:
            docker_kwargs["network_mode"] = network_mode

        success, docker_out = runner_fn(**docker_kwargs)
        if not success:
            if execution_status_out is not None:
                execution_status_out["status"] = "failed"
                execution_status_out["error"] = str(docker_out or "").strip() or "Nuclei Docker execution failed"
            return []
        raw_file = os.path.join(temp_dir, "nuclei_raw.jsonl")
        findings, _ = parse_nuclei_json_output(raw_file, valid_target_origins=valid_origins)
        if execution_status_out is not None:
            execution_status_out["status"] = "success"
            execution_status_out["findings_count"] = len(findings)
        return findings
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
