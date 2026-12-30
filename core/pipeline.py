import os
import re
import time
import json
import shutil
import inspect
from typing import Dict, Any, List, Optional, Tuple, Sequence, Set
from core.session import get_session_dir, get_status, update_status
from core.fs_utils import atomic_write_json
from core.runtime_diagnostics import redact_diagnostic_text as _base_redact_diagnostic_text

_ANY_SCHEME_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^@\s/]*)@")


def _redact_diagnostic_text(text: Any, max_chars: int = 500) -> str:
    """Redacts secrets across all URL schemes (including postgresql://) plus runtime diagnostics patterns."""
    cleaned = _base_redact_diagnostic_text(str(text) if text is not None else "", max_chars=0)
    cleaned = _ANY_SCHEME_URL_CREDS_RE.sub(r"\1\2:***REDACTED***@", cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[:max_chars] + "...[truncated]"
    return cleaned
from core.runner import (
    is_scan_cancelled,
    clear_scan_cancelled,
    ScanCancelledException,
    cleanup_scan_containers,
    set_active_execution_context,
    clear_active_execution_context,
)
from core.stage1_discovery import run_subfinder, run_naabu
from core.stage2_web_probing import run_httpx, run_kiterunner_or_api_probing
from core.stage3_vulnerabilities import (
    prepare_nuclei_targets,
    run_nuclei,
    run_optimized_nuclei,
    run_wapiti_dast,
    unify_and_save_vulnerabilities
)
from core.scope_classifier import load_scoped_urls

def _archive_raw_evidence(session_dir: str) -> None:
    """Moves raw tool outputs into raw_evidence/ and cleans temporary wapiti_raw_*.json."""
    evidence_dir = os.path.join(session_dir, "raw_evidence")
    raw_evidence_files = [
        "subfinder_raw.jsonl",
        "naabu_raw.jsonl",
        "httpx_raw.jsonl",
        "kiterunner_raw.jsonl",
        "nuclei_raw.jsonl",
        "wapiti_raw.json",
        "nuclei_stderr.log",
        "kiterunner_stderr.log",
    ]
    if any(os.path.exists(os.path.join(session_dir, f)) for f in raw_evidence_files):
        os.makedirs(evidence_dir, exist_ok=True)
        for rf in raw_evidence_files:
            src = os.path.join(session_dir, rf)
            if os.path.exists(src):
                try:
                    shutil.move(src, os.path.join(evidence_dir, rf))
                except Exception:
                    pass
    try:
        for fname in os.listdir(session_dir):
            if fname.startswith("wapiti_raw_") and fname.endswith(".json"):
                try:
                    os.remove(os.path.join(session_dir, fname))
                except Exception:
                    pass
    except Exception:
        pass


def package_session_evidence_and_metadata(
    session_dir: str,
    scan_id: str,
    domain: str,
    final_status: str,
    tool_statuses: Dict[str, str],
    scan_profile: Optional[str] = None,
    attempt_id: Optional[str] = None,
    fencing_token: Optional[int] = None,
    return_metadata: bool = False,
    write_canonical: bool = True,
    package_raw_evidence: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Consolidates individual tool metadata into a unified scan_metadata.json
    and packages forensic raw outputs into a raw_evidence/ subfolder.
    Preserves existing files for backward-compatibility while organizing evidence.
    """
    unified_meta: Optional[Dict[str, Any]] = None
    try:
        # 1. Consolidate metadata from all 6 tools
        tool_metas: Dict[str, Any] = {}
        meta_map = {
            "subfinder": "subfinder_metadata.json",
            "naabu": "naabu_metadata.json",
            "httpx": "httpx_metadata.json",
            "kiterunner": "kiterunner_metadata.json",
            "nuclei": "nuclei_metadata.json",
            "wapiti": "wapiti_metadata.json"
        }
        for tool, fname in meta_map.items():
            fpath = os.path.join(session_dir, fname)
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8") as mf:
                        tool_metas[tool] = json.load(mf)
                except Exception:
                    tool_metas[tool] = {"status": tool_statuses.get(tool, "unknown")}
            elif tool in tool_statuses:
                tool_metas[tool] = {"status": tool_statuses[tool]}

        from core.security_scan_planner import UNIFIED_SEQUENTIAL_POLICY
        unified_meta = {
            "scan_id": scan_id,
            "target_domain": domain,
            "scan_profile": scan_profile or UNIFIED_SEQUENTIAL_POLICY,
            "sequential_policy": scan_profile or UNIFIED_SEQUENTIAL_POLICY,
            "final_status": final_status,
            "tool_statuses": tool_statuses,
            "tools": tool_metas
        }
        if attempt_id:
            unified_meta["attempt_id"] = attempt_id
        if fencing_token is not None:
            unified_meta["fencing_token"] = int(fencing_token)
        waf_info_meta: Dict[str, Any] = {}
        waf_file = os.path.join(session_dir, "waf_bypass.json")
        if os.path.exists(waf_file):
            try:
                with open(waf_file, "r", encoding="utf-8") as wf:
                    waf_info_meta = json.load(wf) or {}
                    unified_meta["waf_bypass"] = waf_info_meta
            except Exception:
                waf_info_meta = {}

        try:
            from core.waf_evasion import WAFEvasionEngine
            ev_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir)
            unified_meta["waf_evasion"] = {
                "evasion_active": False,
                "policy": ev_cfg.policy,
                "is_behind_waf": bool(waf_info_meta.get("is_behind_waf", ev_cfg.is_behind_waf)),
                "waf_detected": bool(waf_info_meta.get("waf_detected", False)),
                "cdn_detected": bool(waf_info_meta.get("cdn_detected", False)),
                "waf_provider": waf_info_meta.get("waf_provider", ev_cfg.waf_provider or "None detected"),
                "spoofed_headers_count": 0,
                "user_agent_masked": False,
                "nuclei_delay": None
            }
        except Exception:
            pass

        try:
            wap_meta_obj = tool_metas.get("wapiti") if isinstance(tool_metas.get("wapiti"), dict) else {}
            wap_cb = wap_meta_obj.get("waf_circuit_breaker") if isinstance(wap_meta_obj.get("waf_circuit_breaker"), dict) else None
            waf_suppressed_cnt = 0
            triage_path = os.path.join(session_dir, "triage_suppressed.json")
            if os.path.isfile(triage_path):
                with open(triage_path, "r", encoding="utf-8") as tf:
                    tdata = json.load(tf) or {}
                    waf_suppressed_cnt = int(tdata.get("waf_block_suppressed_count") or 0)
            unified_meta["waf_block_telemetry"] = {
                "waf_circuit_breaker": wap_cb,
                "waf_block_suppressed_count": waf_suppressed_cnt,
            }
        except Exception:
            pass
        if write_canonical:
            meta_path = os.path.join(session_dir, "scan_metadata.json")
            atomic_write_json(meta_path, unified_meta, indent=2, ensure_ascii=False, fsync=True)

        # 2. Package raw evidence logs into raw_evidence/ (deferred until commit when fenced)
        if package_raw_evidence:
            _archive_raw_evidence(session_dir)
    except Exception as e:
        print(f"[-] Note: could not archive raw evidence and metadata: {e}", flush=True)
    if return_metadata:
        return unified_meta
    return None

def _invoke_tool_with_profile(tool_func, *args, **kwargs):
    """
    Invokes tool_func passing profile kwargs only if the target callable supports them.
    Protects against legacy test mocks or teammate signatures without swallowing internal TypeErrors.
    """
    target = getattr(tool_func, "side_effect", None)
    if not callable(target):
        target = tool_func
    call_kwargs = kwargs
    try:
        sig = inspect.signature(target)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if not has_var_kw:
            call_kwargs = {k: v for k, v in kwargs.items() if k in params}
    except (ValueError, TypeError):
        call_kwargs = kwargs
    return tool_func(*args, **call_kwargs)

def _try_resume_kiterunner_stage(
    session_dir: str,
    scan_id: str,
    kiterunner_meta_path: str,
    api_endpoints_json_path: str,
    *,
    allow_partial_when_phase3_started: bool = False,
) -> Tuple[bool, bool, List[Dict[str, Any]], Optional[str]]:
    """
    Evaluates whether a previous Kiterunner run is genuinely complete and safe to resume.
    Partial or timed-out runs are never treated as complete — unless Phase 3 has already
    started (`allow_partial_when_phase3_started=True`), in which case we preserve the
    honest partial status and existing endpoints so DAST/Nuclei batch fingerprints remain stable.
    Returns `(resumed_done, ok_api, api_endpoints, tool_status)`.
    """
    if not (os.path.exists(kiterunner_meta_path) and os.path.exists(api_endpoints_json_path)):
        return False, False, [], None
    try:
        with open(kiterunner_meta_path, "r", encoding="utf-8") as kmf:
            kmeta = json.load(kmf)
        eff_exec_status = str(kmeta.get("execution_status") or kmeta.get("status") or "").strip().lower()
        is_complete_kr = (
            eff_exec_status in ("completed", "success")
            and not bool(kmeta.get("partial_execution"))
            and not bool(kmeta.get("timed_out"))
        )
        if not is_complete_kr:
            is_partial_kr = (
                eff_exec_status in ("partial", "timed_out")
                or bool(kmeta.get("partial_execution"))
                or bool(kmeta.get("timed_out"))
            )
            if allow_partial_when_phase3_started and is_partial_kr:
                with open(api_endpoints_json_path, "r", encoding="utf-8") as aef:
                    loaded_eps = json.load(aef)
                if isinstance(loaded_eps, list):
                    tool_st = eff_exec_status if eff_exec_status in ("partial", "timed_out") else "partial"
                    msg = (
                        f"الحفاظ على نتائج Kiterunner الجزئية السابقة ({len(loaded_eps)} مسار API) "
                        "لأن الفحص تجاوز المرحلة إلى Phase 3."
                    )
                    print(f"[+] [Resume] Preserved prior partial Kiterunner results ({len(loaded_eps)} API route(s)) because Phase 3 already started.", flush=True)
                    update_status(
                        scan_id,
                        tool_status={"kiterunner": tool_st},
                        stage_output_counts={"kiterunner": len(loaded_eps)},
                        progress=48,
                        stats_update={"api_endpoints_count": len(loaded_eps)},
                        log_message=msg,
                    )
                    return True, True, loaded_eps, tool_st
            print(
                f"[*] [Resume] Re-running Kiterunner: prior scan was incomplete "
                f"(execution_status={eff_exec_status or 'unknown'}, partial={bool(kmeta.get('partial_execution'))}, timed_out={bool(kmeta.get('timed_out'))}).",
                flush=True,
            )
            return False, False, [], None

        with open(api_endpoints_json_path, "r", encoding="utf-8") as aef:
            loaded_eps = json.load(aef)
        if not isinstance(loaded_eps, list):
            return False, False, [], None
        tool_st = "success" if loaded_eps else "empty"
        print(f"[+] [Resume] Skipped Kiterunner: loaded {len(loaded_eps)} API route(s) from prior run.", flush=True)
        update_status(
            scan_id,
            tool_status={"kiterunner": tool_st},
            stage_output_counts={"kiterunner": len(loaded_eps)},
            progress=48,
            stats_update={"api_endpoints_count": len(loaded_eps)},
            log_message=f"استرجاع نتائج Kiterunner المسبقة ({len(loaded_eps)} مسار API)."
        )
        return True, True, loaded_eps, tool_st
    except Exception as ex:
        print(f"[-] [Resume] Could not read prior Kiterunner results ({ex}); re-running tool.", flush=True)
        return False, False, [], None


def _extract_api_endpoint_keys(endpoints: Any) -> Set[Tuple[str, str]]:
    """Returns canonical (METHOD, url) keys for comparing Kiterunner endpoint discoveries."""
    keys: Set[Tuple[str, str]] = set()
    if not isinstance(endpoints, list):
        return keys
    for item in endpoints:
        if isinstance(item, dict):
            url = str(item.get("url") or item.get("endpoint") or item.get("path") or "").strip()
            method = str(item.get("method") or "GET").strip().upper()
            if url:
                keys.add((method, url))
        elif isinstance(item, str):
            s = item.strip()
            if s:
                keys.add(("GET", s))
    return keys


def _is_stage_checkpoint_complete(
    session_dir: str,
    scan_id: str,
    stage: str,
    meta_filename: str,
    data_filename: str,
    *,
    require_evidence_complete: bool = False,
) -> Tuple[bool, Optional[str]]:
    """
    Validates whether a stage has complete, manifest-consistent checkpoint artifacts on disk.
    Returns `(is_complete, source_attempt_id)`.
    """
    meta_path = os.path.join(session_dir, meta_filename)
    data_path = os.path.join(session_dir, data_filename)
    if not (os.path.isfile(meta_path) and os.path.isfile(data_path)):
        return False, None
    try:
        from core.scan_lifecycle import ExecutionManifestStore
        cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
        if stage in cp_map:
            cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                session_dir, stage, [meta_filename, data_filename]
            )
            if not cp_valid:
                return False, None
        with open(meta_path, "r", encoding="utf-8") as mf:
            meta = json.load(mf)
        if not isinstance(meta, dict):
            return False, None
        if str(meta.get("status") or "").strip().lower() not in ("completed", "success"):
            return False, None
        if require_evidence_complete and meta.get("execution_evidence_complete", True) is not True:
            return False, None
        with open(data_path, "r", encoding="utf-8") as df:
            data_obj = json.load(df)
        if not isinstance(data_obj, list):
            return False, None
        src_att = meta.get("attempt_id") or (cp_map.get(stage) or {}).get("attempt_id")
        return True, (str(src_att) if src_att else None)
    except Exception:
        return False, None


def _guard_stage_boundary(
    scan_id: str,
    lease_manager: Optional[Any],
    budget_plan: Optional[Dict[str, Any]],
    slice_start_mono: float,
    stage_name: str,
    tool_name: str,
    made_progress: bool,
) -> None:
    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} was cancelled.")
    if lease_manager is not None:
        lease_manager.assert_healthy()
        lease_manager.record_progress(stage=stage_name, tool=tool_name)
    if isinstance(budget_plan, dict) and made_progress:
        soft = float(budget_plan.get("slice_soft_limit") or 0)
        can_cont = bool(budget_plan.get("can_continue"))
        if soft > 0 and can_cont:
            guard_margin = min(120.0, soft * 0.25)
            if (time.monotonic() - slice_start_mono) >= max(0.2, soft - guard_margin):
                from core.scan_lifecycle import ScanSliceBudgetExceeded
                raise ScanSliceBudgetExceeded(
                    f"Adaptive slice checkpoint window reached before {stage_name}/{tool_name} "
                    f"(elapsed={time.monotonic() - slice_start_mono:.1f}s, slice_soft={soft}s)."
                )


def _record_checkpoint_safe(
    session_dir: str,
    stage_name: str,
    attempt_context: Optional[Any],
    status: str,
    artifact_files: List[str],
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    if not session_dir or not os.path.isdir(session_dir):
        return
    if status not in ("completed", "success", "empty", "not_applicable"):
        return
    try:
        from core.scan_lifecycle import ExecutionManifestStore
        att_id = getattr(attempt_context, "attempt_id", None) or "direct"
        tok = int(getattr(attempt_context, "fencing_token", 0) or 0)
        ExecutionManifestStore.record_stage_checkpoint(
            session_dir=session_dir,
            stage_name=stage_name,
            attempt_id=att_id,
            fencing_token=tok,
            status=status,
            artifact_files=artifact_files,
            metadata=metadata,
        )
    except Exception:
        pass


_SEQUENTIAL_TOOLS = ("subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei")
_TOOL_META_FILES = {
    "subfinder": "subfinder_metadata.json",
    "naabu": "naabu_metadata.json",
    "httpx": "httpx_metadata.json",
    "kiterunner": "kiterunner_metadata.json",
    "wapiti": "wapiti_metadata.json",
    "nuclei": "nuclei_metadata.json",
}


def _finalize_tool_statuses_on_interruption(
    tool_statuses: Dict[str, str],
    active_tool: Optional[str],
    interrupted_state: str,
) -> None:
    """Marks the interrupted active tool cleanly and marks unstarted tools as `not_started`."""
    if active_tool and tool_statuses.get(active_tool) not in ("success", "empty", "not_applicable", "skipped"):
        tool_statuses[active_tool] = interrupted_state
    for t_name in _SEQUENTIAL_TOOLS:
        if t_name not in tool_statuses:
            tool_statuses[t_name] = "not_started"


def _is_valid_wapiti_finding(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    ident = str(item.get("name") or item.get("title") or item.get("category") or item.get("id") or "").strip()
    loc = str(item.get("url") or item.get("target") or item.get("matched_at") or "").strip()
    return bool(ident and loc)


def _is_valid_nuclei_finding(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    ident = str(item.get("template_id") or item.get("template-id") or item.get("id") or item.get("name") or "").strip()
    loc = str(item.get("matched_at") or item.get("matched-at") or item.get("url") or item.get("host") or "").strip()
    return bool(ident and loc)


def _collect_verified_findings_for_terminal_publish(
    session_dir: str,
    scan_id: str,
    att_id: Optional[str],
    tool_statuses: Dict[str, str],
    in_mem_nuc: Optional[Sequence[Dict[str, Any]]] = None,
    in_mem_wap: Optional[Sequence[Dict[str, Any]]] = None,
    exc_nuc: Optional[Sequence[Dict[str, Any]]] = None,
    max_seconds: float = 5.0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """
    Collects completed/partial verified findings safely without trusting raw unverified outputs.
    Respects checkpoint validation, attempt identity matching, and bounded processing time.
    """
    from core.scan_lifecycle import ExecutionManifestStore

    deadline = time.monotonic() + max(0.5, float(max_seconds or 5.0))
    manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id) if os.path.isdir(session_dir) else {}
    checkpoints = manifest.get("checkpoints") or {}
    provenance: Dict[str, Any] = {
        "wapiti_source": "none",
        "nuclei_source": "none",
        "rejected_unverified_count": 0,
    }

    verified_wap: List[Dict[str, Any]] = []
    wap_candidates = list(in_mem_wap or [])
    if wap_candidates:
        provenance["wapiti_source"] = "in_memory"
    else:
        w_meta_path = os.path.join(session_dir, "wapiti_metadata.json")
        w_find_path = os.path.join(session_dir, "wapiti_findings.json")
        if os.path.isfile(w_meta_path) and os.path.isfile(w_find_path):
            try:
                cp_ok = True
                if "wapiti" in checkpoints:
                    cp_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "wapiti", ["wapiti_metadata.json", "wapiti_findings.json"]
                    )
                with open(w_meta_path, "r", encoding="utf-8") as wmf:
                    wmeta = json.load(wmf) or {}
                w_status = str(wmeta.get("status") or "").strip().lower()
                w_att = wmeta.get("attempt_id")
                att_match = (not w_att) or (not att_id) or (w_att == att_id)
                allowed_uncheckpointed = (
                    "wapiti" in checkpoints
                    or (w_status in ("completed", "success", "partial") and tool_statuses.get("wapiti") in ("success", "partial"))
                    or (
                        w_status in ("partial", "cancelled", "timed_out")
                        and int(wmeta.get("completed_origins_count") or 0) > 0
                        and isinstance(wmeta.get("origin_checkpoints"), list)
                    )
                )
                if cp_ok and att_match and allowed_uncheckpointed:
                    with open(w_find_path, "r", encoding="utf-8") as wff:
                        raw_w = json.load(wff)
                    if isinstance(raw_w, list):
                        wap_candidates = raw_w
                        provenance["wapiti_source"] = "checkpoint_verified_disk" if "wapiti" in checkpoints else "metadata_verified_disk"
                    else:
                        provenance["rejected_unverified_count"] += 1
                else:
                    provenance["wapiti_rejected_reason"] = "checkpoint_or_attempt_mismatch"
            except Exception:
                provenance["rejected_unverified_count"] += 1

    for w_item in wap_candidates:
        if time.monotonic() >= deadline:
            break
        if _is_valid_wapiti_finding(w_item):
            verified_wap.append(dict(w_item))
        else:
            provenance["rejected_unverified_count"] += 1

    verified_nuc: List[Dict[str, Any]] = []
    nuc_candidates: List[Dict[str, Any]] = []
    if isinstance(exc_nuc, (list, tuple)) and len(exc_nuc) > 0:
        nuc_candidates = list(exc_nuc)
        provenance["nuclei_source"] = "exception_normalized_partial"
    elif isinstance(in_mem_nuc, (list, tuple)) and len(in_mem_nuc) > 0:
        nuc_candidates = list(in_mem_nuc)
        provenance["nuclei_source"] = "in_memory"
    else:
        n_meta_path = os.path.join(session_dir, "nuclei_metadata.json")
        n_find_path = os.path.join(session_dir, "nuclei_findings.json")
        if os.path.isfile(n_meta_path) and os.path.isfile(n_find_path):
            try:
                cp_n_ok = True
                if "nuclei" in checkpoints:
                    cp_n_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "nuclei", ["nuclei_metadata.json", "nuclei_findings.json"]
                    )
                with open(n_meta_path, "r", encoding="utf-8") as nmf:
                    nmeta = json.load(nmf) or {}
                n_status = str(nmeta.get("status") or "").strip().lower()
                n_att = nmeta.get("attempt_id")
                att_match = (not n_att) or (not att_id) or (n_att == att_id)
                if cp_n_ok and att_match and n_status in ("completed", "success", "partial", "partial_success", "cancelled", "timed_out"):
                    with open(n_find_path, "r", encoding="utf-8") as nff:
                        raw_n = json.load(nff)
                    if isinstance(raw_n, list):
                        nuc_candidates = raw_n
                        provenance["nuclei_source"] = (
                            "checkpoint_verified_disk"
                            if "nuclei" in checkpoints
                            else f"metadata_verified_{n_status}"
                        )
                    else:
                        provenance["rejected_unverified_count"] += 1
                else:
                    provenance["nuclei_rejected_reason"] = "metadata_or_checkpoint_or_attempt_mismatch"
            except Exception:
                provenance["rejected_unverified_count"] += 1

    for n_item in nuc_candidates:
        if time.monotonic() >= deadline:
            break
        if _is_valid_nuclei_finding(n_item):
            verified_nuc.append(dict(n_item))
        else:
            provenance["rejected_unverified_count"] += 1

    # Also merge verified completed batch checkpoints so executed Nuclei batches are NEVER lost on error/stop/interrupted.
    try:
        from core.stage3_vulnerabilities import load_verified_nuclei_batch_checkpoint_findings
        cp_nuc = load_verified_nuclei_batch_checkpoint_findings(session_dir)
    except Exception:
        cp_nuc = []
    if cp_nuc:
        seen_n_keys = {
            (
                str(it.get("template_id") or it.get("id") or ""),
                str(it.get("matched_at") or it.get("url") or ""),
                str(it.get("matcher_name") or ""),
            )
            for it in verified_nuc
        }
        merged_from_cp = 0
        for cp_item in cp_nuc:
            if time.monotonic() >= deadline:
                break
            if not _is_valid_nuclei_finding(cp_item):
                provenance["rejected_unverified_count"] += 1
                continue
            ckey = (
                str(cp_item.get("template_id") or cp_item.get("id") or ""),
                str(cp_item.get("matched_at") or cp_item.get("url") or ""),
                str(cp_item.get("matcher_name") or ""),
            )
            if ckey not in seen_n_keys:
                seen_n_keys.add(ckey)
                verified_nuc.append(dict(cp_item))
                merged_from_cp += 1
        provenance["nuclei_batch_checkpoints_merged"] = merged_from_cp
        if merged_from_cp > 0 and provenance.get("nuclei_source") == "none":
            provenance["nuclei_source"] = "batch_checkpoints_verified_disk"

    provenance["verified_wapiti_count"] = len(verified_wap)
    provenance["verified_nuclei_count"] = len(verified_nuc)
    return verified_nuc, verified_wap, provenance


def _build_terminal_reason_summary(
    session_dir: str,
    final_status: str,
    tool_statuses: Dict[str, str],
    failed_tools: Sequence[str],
    default_msg: str,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Extracts factual reasons from tool metadata so has_error=True always carries an explicit reason."""
    partial_reasons: List[Dict[str, Any]] = []
    parts: List[str] = []
    for t_name in failed_tools:
        t_st = tool_statuses.get(t_name, "failed")
        detail: Dict[str, Any] = {"tool": t_name, "status": t_st}
        meta_file = _TOOL_META_FILES.get(t_name)
        meta_path = os.path.join(session_dir, meta_file) if meta_file else None
        if meta_path and os.path.isfile(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as mf:
                    mdata = json.load(mf) or {}
                if mdata.get("error"):
                    detail["error"] = _redact_diagnostic_text(str(mdata["error"]), max_chars=240)
                elif mdata.get("status"):
                    detail["meta_status"] = str(mdata["status"])
                if "verified_executed_templates_count" in mdata and "planned_templates_count" in mdata:
                    detail["executed"] = mdata.get("verified_executed_templates_count")
                    detail["planned"] = mdata.get("planned_templates_count")
            except Exception:
                pass
        partial_reasons.append(detail)
        err_frag = detail.get("error") or detail.get("meta_status") or t_st
        parts.append(f"{t_name}={err_frag}")

    reason_code = (
        "partial_tool_incomplete"
        if final_status == "partial"
        else ("all_tools_failed" if final_status == "failed" else final_status)
    )
    summary = default_msg
    if parts:
        summary = f"{default_msg} [{' | '.join(parts)}]"
    return reason_code, summary, partial_reasons


def _is_prior_naabu_spoofed_outage(
    session_dir: str,
    *,
    is_lab: bool = False,
    has_explicit_ports: bool = False,
) -> bool:
    """
    Detects whether a prior run in `session_dir` suffered a TCP port-spoofing outage
    (hundreds/thousands of open ports on a host paired with 0 live HTTP/HTTPS services),
    including legacy pre-fix sessions already saved on disk.
    """
    if is_lab or has_explicit_ports or not session_dir or not os.path.isdir(session_dir):
        return False

    naabu_meta_path = os.path.join(session_dir, "naabu_metadata.json")
    ports_path = os.path.join(session_dir, "ports.txt")
    if not (os.path.isfile(naabu_meta_path) or os.path.isfile(ports_path)):
        return False

    active_urls_txt = os.path.join(session_dir, "active_urls.txt")
    if os.path.isfile(active_urls_txt):
        try:
            with open(active_urls_txt, "r", encoding="utf-8", errors="replace") as auf:
                if any(line.strip() for line in auf):
                    return False
        except Exception:
            pass

    if os.path.isfile(naabu_meta_path):
        try:
            with open(naabu_meta_path, "r", encoding="utf-8") as nmf:
                nmeta = json.load(nmf)
            if isinstance(nmeta, dict):
                if str(nmeta.get("scanned_ports_mode") or "").strip() == "explicit-authorized-ports":
                    return False
                if bool(nmeta.get("port_spoofing_detected")):
                    return True
        except Exception:
            pass

    if os.path.isfile(ports_path):
        try:
            from core.stage1_discovery import get_naabu_spoofing_threshold, split_host_port_endpoint
            thresh = get_naabu_spoofing_threshold()
            counts_by_host: Dict[str, int] = {}
            with open(ports_path, "r", encoding="utf-8", errors="replace") as pf:
                for line in pf:
                    sp = split_host_port_endpoint(line.strip())
                    if sp is None:
                        continue
                    h_key = sp[0]
                    counts_by_host[h_key] = counts_by_host.get(h_key, 0) + 1
                    if counts_by_host[h_key] >= thresh:
                        return True
        except Exception:
            pass

    return False


def _reconcile_spoofed_ports_with_httpx(
    session_dir: str,
    open_ports: List[str],
    active_urls: List[str],
    *,
    is_lab: bool = False,
    has_explicit_ports: bool = False,
) -> Tuple[bool, List[str], bool, Dict[str, Any]]:
    """
    When Naabu detected per-host TCP port flooding/spoofing, reconciles `open_ports`
    against Layer-7 HTTP/TLS evidence verified by HTTPX so only genuine responding
    ports remain in `ports.txt` and `naabu_metadata.json`.
    Returns `(was_spoofed, reconciled_ports, outage_failed, info)`.
    """
    from urllib.parse import urlsplit
    from core.stage1_discovery import detect_and_filter_spoofed_ports, split_host_port_endpoint

    meta_path = os.path.join(session_dir, "naabu_metadata.json")
    nmeta: Optional[Dict[str, Any]] = None
    if session_dir and os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as nmf:
                loaded = json.load(nmf)
            if isinstance(loaded, dict):
                nmeta = loaded
        except Exception:
            nmeta = None

    spoofed_host_keys: Set[str] = set()
    unfiltered_count = len(open_ports or [])
    if isinstance(nmeta, dict) and bool(nmeta.get("port_spoofing_detected")):
        spoofed_host_keys = {
            str(it.get("host") or "").strip().strip("[]").lower().rstrip(".")
            for it in (nmeta.get("spoofed_hosts") or [])
            if isinstance(it, dict) and it.get("host")
        }
        try:
            unfiltered_count = int(nmeta.get("unfiltered_valid_count") or len(open_ports or []))
        except (TypeError, ValueError):
            unfiltered_count = len(open_ports or [])
    elif (not is_lab) and (not has_explicit_ports) and open_ports:
        _, det = detect_and_filter_spoofed_ports(
            list(open_ports),
            scanned_mode="top-1000",
            scanned_ports_volume=1000,
            is_lab=False,
        )
        if det.get("port_spoofing_detected"):
            spoofed_host_keys = {
                str(it.get("host") or "").strip().strip("[]").lower().rstrip(".")
                for it in (det.get("spoofed_hosts") or [])
                if isinstance(it, dict) and it.get("host")
            }
            unfiltered_count = int(det.get("unfiltered_valid_count") or len(open_ports))

    if not spoofed_host_keys:
        return False, list(open_ports or []), False, {}

    verified_l7: Set[Tuple[str, int]] = set()
    for u in (active_urls or []):
        try:
            parsed = urlsplit(str(u).strip())
        except Exception:
            continue
        sch = (parsed.scheme or "").lower()
        h = (parsed.hostname or "").strip("[]").lower().rstrip(".")
        if h and sch in ("http", "https"):
            p = parsed.port or (443 if sch == "https" else 80)
            verified_l7.add((h, int(p)))

    httpx_raw_candidates = [
        os.path.join(session_dir, "httpx_raw.jsonl"),
        os.path.join(session_dir, "raw_evidence", "httpx_raw.jsonl"),
    ]
    for hraw_path in httpx_raw_candidates:
        if not (session_dir and os.path.isfile(hraw_path)):
            continue
        try:
            with open(hraw_path, "r", encoding="utf-8", errors="replace") as hf:
                for line in hf:
                    s_line = line.strip()
                    if not s_line:
                        continue
                    try:
                        data = json.loads(s_line)
                    except Exception:
                        continue
                    if not isinstance(data, dict):
                        continue
                    sc = data.get("status_code")
                    if not (isinstance(sc, int) and sc > 0):
                        continue
                    raw_u = data.get("url")
                    if raw_u:
                        try:
                            pu = urlsplit(str(raw_u).strip())
                            sch = (pu.scheme or "").lower()
                            h = (pu.hostname or "").strip("[]").lower().rstrip(".")
                            if h and sch in ("http", "https"):
                                p = pu.port or (443 if sch == "https" else 80)
                                verified_l7.add((h, int(p)))
                        except Exception:
                            pass
                    raw_inp = data.get("input")
                    if raw_inp:
                        sp_inp = split_host_port_endpoint(str(raw_inp))
                        if sp_inp is not None:
                            verified_l7.add(sp_inp)
            break
        except Exception:
            pass

    reconciled_ports: List[str] = []
    seen_reconciled: Set[Tuple[str, int]] = set()
    for ep in (open_ports or []):
        sp = split_host_port_endpoint(ep)
        if sp is None:
            reconciled_ports.append(ep)
            continue
        h_key, p_num = sp
        if h_key not in spoofed_host_keys or (h_key, p_num) in verified_l7:
            if (h_key, p_num) not in seen_reconciled:
                seen_reconciled.add((h_key, p_num))
                reconciled_ports.append(ep)

    if not reconciled_ports and verified_l7:
        for h_key, p_num in sorted(verified_l7):
            if h_key in spoofed_host_keys:
                fmt_h = f"[{h_key}]" if ":" in h_key else h_key
                reconciled_ports.append(f"{fmt_h}:{p_num}")

    outage_failed = (len(active_urls or []) == 0 and len(reconciled_ports) == 0)

    if session_dir and os.path.isdir(session_dir):
        ports_path = os.path.join(session_dir, "ports.txt")
        try:
            with open(ports_path, "w", encoding="utf-8", newline="\n") as pf:
                for ep in reconciled_ports:
                    pf.write(f"{ep}\n")
        except Exception:
            pass

        meta_out = dict(nmeta) if isinstance(nmeta, dict) else {"tool": "naabu", "engine": "naabu", "version": "v2.6.1"}
        meta_out["port_spoofing_detected"] = True
        meta_out["unfiltered_valid_count"] = unfiltered_count
        meta_out["valid_count"] = len(reconciled_ports)
        meta_out["open_endpoint_count"] = len(reconciled_ports)
        meta_out["unique_port_count"] = len({
            sp[1] for sp in (split_host_port_endpoint(p) for p in reconciled_ports) if sp is not None
        })
        meta_out["httpx_reconciled"] = True
        if outage_failed:
            meta_out["status"] = "failed"
            meta_out["error_code"] = "network_port_spoofing_no_live_services"
            meta_out["error"] = (
                "تم رصد مصافحات TCP وهمية (Port Spoofing / اعتراض الشبكة) "
                "دون أي خدمة حقيقية تستجيب لبروتوكول HTTP/HTTPS."
            )
        try:
            atomic_write_json(meta_path, meta_out, indent=2, ensure_ascii=False)
        except Exception:
            pass

    return True, reconciled_ports, outage_failed, {
        "unfiltered_count": unfiltered_count,
        "spoofed_hosts_count": len(spoofed_host_keys),
    }


def run_full_pipeline(
    domain: str,
    scan_id: str,
    scan_profile: str = "comprehensive",
    resume: bool = False,
    attempt_context: Optional[Any] = None,
    lease_manager: Optional[Any] = None,
    budget_plan: Optional[Dict[str, Any]] = None,
    db_ingest_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executes the end-to-end 3-phase Black-box attack surface management pipeline:
    1. Phase 1: Subfinder (Subdomains) -> Naabu (Ports)
    2. Phase 2: HTTPX (Live Web Servers) -> Kiterunner (API & Route Discovery)
    3. Phase 3: Wapiti (Complementary DAST) -> Unified DAST Input Inventory -> Nuclei (Comprehensive Catalog) -> Unified Report
    Supports atomic lease fencing, real-time cancellation, progress-based monitoring,
    bounded adaptive slice continuation, verified stage checkpoints, and atomic publication.
    Returns a structured outcome dictionary reflecting true terminal status.
    """
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.scan_lifecycle import (
        AttemptResultPublisher,
        ExecutionManifestStore,
        OwnershipLostError,
        ScanSliceBudgetExceeded,
        ScanStalledError,
        compute_adaptive_lifecycle_budget,
    )
    try:
        from celery.exceptions import SoftTimeLimitExceeded as _CelerySoftTimeout
    except Exception:
        class _CelerySoftTimeout(Exception):
            pass

    scan_profile = normalize_sequential_scan_policy(scan_profile)
    session_dir = get_session_dir(scan_id)
    tool_statuses: Dict[str, str] = {}
    ui_stage_statuses: Dict[str, str] = {}
    phase_completed = {"phase1": False, "phase2": False, "phase3": False}
    slice_start_mono = time.monotonic()
    made_progress = False
    current_running_tool: Optional[str] = None
    nuclei_resumed_checkpoint_att_id: Optional[str] = None
    att_id = getattr(attempt_context, "attempt_id", None)
    f_tok = getattr(attempt_context, "fencing_token", None)
    if attempt_context is not None or lease_manager is not None:
        set_active_execution_context(scan_id, att_id, lease_manager=lease_manager)

    def _status_kw() -> Dict[str, Any]:
        kw: Dict[str, Any] = {}
        if att_id is not None:
            kw["attempt_id"] = att_id
        if f_tok is not None:
            kw["fencing_token"] = f_tok
        return kw

    def _publish_terminal_outcome(
        final_status: str,
        has_error: bool,
        msg: str,
        nuc_findings: List[Dict[str, Any]],
        wap_findings: List[Dict[str, Any]],
        *,
        extra_fields: Optional[Dict[str, Any]] = None,
        require_healthy_lease: bool = True,
        error_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        if lease_manager is not None:
            if require_healthy_lease:
                lease_manager.assert_healthy()
            elif not lease_manager.has_ownership():
                raise OwnershipLostError(
                    f"Cannot publish terminal outcome '{final_status}' for {scan_id}: ownership lost."
                )

        from core.session import get_status
        extra_pub: Dict[str, Any] = dict(extra_fields or {})
        eff_terminal_reason = str(extra_pub.get("terminal_reason") or final_status)
        extra_pub["terminal_reason"] = eff_terminal_reason
        extra_pub["execution_finished"] = True
        extra_pub["finalization_in_progress"] = False
        extra_pub["resume_eligible"] = final_status in ("stopped", "cancelled", "interrupted", "partial", "failed", "timed_out")
        extra_pub["publication_state"] = "committed" if attempt_context is not None else "none"
        extra_pub["scan_completed_fully"] = (final_status == "completed")
        if att_id:
            extra_pub["last_attempt_id"] = att_id
        if f_tok is not None:
            extra_pub["last_fencing_token"] = int(f_tok)

        if final_status in ("completed", "blocked_no_targets"):
            eff_progress = 100
        else:
            cur_st_data = get_status(scan_id) or {}
            try:
                eff_progress = max(0, min(99, int(cur_st_data.get("progress_percentage", cur_st_data.get("progress", 0)) or 0)))
            except (TypeError, ValueError):
                eff_progress = 0

        eff_error_text = error_text
        if has_error and not eff_error_text:
            eff_error_text = msg or f"انتهت عملية الفحص بالحالة {final_status} ({eff_terminal_reason})."
        if eff_error_text:
            eff_error_text = _redact_diagnostic_text(str(eff_error_text), max_chars=500)
        if extra_pub.get("terminal_reason_detail"):
            extra_pub["terminal_reason_detail"] = _redact_diagnostic_text(str(extra_pub["terminal_reason_detail"]), max_chars=500)
        elif eff_error_text:
            extra_pub["terminal_reason_detail"] = eff_error_text

        stats_upd: Optional[Dict[str, Any]] = None
        fin_t0 = time.perf_counter()
        fin_timings: Dict[str, Any] = {}
        offline_finalization = final_status in ("stopped", "cancelled", "timed_out")

        if final_status not in ("stopped", "cancelled") and (lease_manager is None or lease_manager.has_ownership()):
            ui_stage_statuses["normalizer"] = "running"
            update_status(
                scan_id,
                tool="normalizer",
                progress=95,
                tool_status={"normalizer": "running"},
                **_status_kw(),
            )

        if attempt_context is not None:
            t_uni = time.perf_counter()
            unified_vulns = unify_and_save_vulnerabilities(
                session_dir,
                scan_id,
                nuc_findings,
                wap_findings,
                write_canonical=False,
                update_session_status=False,
                allow_network_probes=not offline_finalization,
                timings_out=fin_timings,
            ) or []
            fin_timings["unification_ms"] = round((time.perf_counter() - t_uni) * 1000.0, 2)
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
            for v in unified_vulns:
                sv = str(v.get("effective_severity") or v.get("severity") or "unknown").lower()
                if sv in ("informational", "none"):
                    severity_counts["info"] += 1
                elif sv in severity_counts:
                    severity_counts[sv] += 1
                else:
                    severity_counts["unknown"] += 1
            stats_upd = {
                "vulnerabilities_count": len(unified_vulns),
                "vuln_by_severity": severity_counts,
            }
            t_meta = time.perf_counter()
            meta_payload = package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                return_metadata=True,
                write_canonical=False,
                package_raw_evidence=False,
            ) or {
                "scan_id": scan_id,
                "target_domain": domain,
                "final_status": final_status,
                "tool_statuses": tool_statuses,
            }
            fin_timings["metadata_packaging_ms"] = round((time.perf_counter() - t_meta) * 1000.0, 2)
            meta_payload["terminal_reason"] = eff_terminal_reason
            # Execution accounting: scoped strictly to this attempt; allow verified checkpoint reuse in-memory.
            try:
                from core.db_service import build_nuclei_execution_summary
                nuc_meta_for_summary = (meta_payload.get("tools") or {}).get("nuclei")
                nuc_exec_summary = build_nuclei_execution_summary(
                    nuc_meta_for_summary, att_id
                )
                if nuc_exec_summary is None and nuclei_resumed_checkpoint_att_id:
                    nuc_exec_summary = build_nuclei_execution_summary(
                        nuc_meta_for_summary, nuclei_resumed_checkpoint_att_id
                    )
                    if isinstance(nuc_exec_summary, dict) and att_id:
                        nuc_exec_summary["attempt_id"] = att_id
            except Exception:
                nuc_exec_summary = None
            meta_payload["execution_finished"] = True
            meta_payload["scan_completed_fully"] = (final_status == "completed")
            if nuc_exec_summary:
                meta_payload["nuclei_execution_summary"] = nuc_exec_summary
                if "execution_evidence_complete" in nuc_exec_summary:
                    meta_payload["execution_evidence_complete"] = nuc_exec_summary["execution_evidence_complete"]
            stats_upd["nuclei_execution_summary"] = nuc_exec_summary
            meta_payload["progress_percentage"] = eff_progress
            meta_payload["finalization_timings_ms"] = fin_timings
            if extra_pub.get("terminal_reason_detail"):
                meta_payload["terminal_reason_detail"] = extra_pub["terminal_reason_detail"]
            if extra_pub.get("partial_reasons"):
                meta_payload["partial_reasons"] = extra_pub["partial_reasons"]
            if extra_pub.get("cancellation_reason"):
                meta_payload["cancellation_reason"] = extra_pub["cancellation_reason"]

            publisher = AttemptResultPublisher(session_dir, scan_id, attempt_context)
            pub_bundle = publisher.publish_atomic(
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                unified_findings=unified_vulns,
                metadata_dict=meta_payload,
                lease_or_mgr=lease_manager,
                db_session_factory=db_ingest_fn[0] if isinstance(db_ingest_fn, tuple) else None,
                ingest_fn=db_ingest_fn[1] if isinstance(db_ingest_fn, tuple) else None,
                progress=eff_progress,
                terminal_reason=eff_terminal_reason,
                terminal_reason_detail=extra_pub.get("terminal_reason_detail"),
            )
            fin_timings.update(pub_bundle.get("timings_ms") or {})
            fin_timings["total_ms"] = round((time.perf_counter() - fin_t0) * 1000.0, 2)
            extra_pub["finalization_timings_ms"] = fin_timings
            extra_pub["published_attempt_id"] = att_id
            extra_pub["published_at"] = pub_bundle.get("published_at") or meta_payload.get("published_at")
            extra_pub["publication_state"] = "committed"
            print(
                f"[*] [FinalizationTimings] status={final_status} unification_ms={fin_timings.get('unification_ms')} "
                f"triage_ms={fin_timings.get('triage_ms')} db_ingest_ms={fin_timings.get('db_ingest_ms')} "
                f"total_ms={fin_timings.get('total_ms')}",
                flush=True,
            )
            _archive_raw_evidence(session_dir)
        else:
            unified_vulns = unify_and_save_vulnerabilities(
                session_dir, scan_id, nuc_findings, wap_findings, allow_network_probes=not offline_finalization
            ) or []
            package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                write_canonical=True,
                package_raw_evidence=True,
            )
            if db_ingest_fn is not None and callable(db_ingest_fn):
                db_ingest_fn(scan_id, domain)

        _vuln_stage_done_states = ("success", "empty", "skipped", "not_applicable")
        _phase3_vuln_scanners_complete = (
            tool_statuses.get("wapiti") in _vuln_stage_done_states
            and tool_statuses.get("nuclei") in _vuln_stage_done_states
        )
        if final_status == "completed":
            norm_status = "completed"
        elif final_status == "blocked_no_targets":
            norm_status = "skipped"
        elif final_status == "partial" and _phase3_vuln_scanners_complete:
            norm_status = "completed"
        elif len(unified_vulns) > 0:
            norm_status = "partial"
        else:
            norm_status = final_status
        ui_stage_statuses["normalizer"] = norm_status
        if "assessment" not in ui_stage_statuses:
            ui_stage_statuses["assessment"] = "success"
        combined_stage_statuses = {**ui_stage_statuses, **tool_statuses}

        term_stage_counts: Dict[str, int] = {"normalizer": len(unified_vulns)}
        if final_status != "completed" and len(nuc_findings) > 0:
            term_stage_counts["nuclei"] = len(nuc_findings)
            if isinstance(stats_upd, dict):
                stats_upd["nuclei_preliminary_findings_count"] = len(nuc_findings)

        update_status(
            scan_id,
            status=final_status,
            stage=final_status,
            tool="none",
            progress=eff_progress,
            is_completed=True,
            has_error=has_error,
            error=eff_error_text,
            tool_status=combined_stage_statuses,
            stage_output_counts=term_stage_counts,
            log_message=msg,
            stats_update=stats_upd,
            extra_fields=extra_pub or None,
            clear_active_attempt=True,
            **_status_kw(),
        )
        return {
            "status": final_status,
            "attempt_id": att_id,
            "fencing_token": f_tok,
            "published_attempt_id": extra_pub.get("published_attempt_id"),
            "tool_statuses": dict(tool_statuses),
            "findings_count": len(unified_vulns),
            "progress_percentage": eff_progress,
            "terminal_reason": eff_terminal_reason,
            "published_at": extra_pub.get("published_at"),
        }

    try:
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled before starting.")
        if lease_manager is not None:
            lease_manager.assert_healthy()

        if resume:
            prior_st = get_status(scan_id) or {}
            prior_ts = prior_st.get("tool_statuses") if isinstance(prior_st.get("tool_statuses"), dict) else {}
            assessment_already_done = (
                str(prior_ts.get("assessment") or "").strip().lower() in ("success", "completed")
                or any(k in prior_ts for k in ("subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei"))
            )
            init_assessment_st = "success" if assessment_already_done else "running"
            print(f"[*] [Resume] Resuming scan for domain '{domain}' (session={scan_id}, profile={scan_profile})...\n", flush=True)
            ui_stage_statuses["assessment"] = init_assessment_st
            update_status(
                scan_id,
                status="running",
                stage="resuming",
                tool="resuming" if assessment_already_done else "assessment",
                progress=5,
                tool_status={"assessment": init_assessment_st},
                log_message=f"▶️ استئناف فحص النطاق '{domain}' من نقطة التوقف مع فحص المخرجات المسبقة...",
                **_status_kw(),
            )
        else:
            print(f"[*] Starting comprehensive reconnaissance and security scan for domain: {domain}\n", flush=True)
            ui_stage_statuses["assessment"] = "running"
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                tool="assessment",
                progress=2,
                tool_status={"assessment": "running"},
                log_message=f"بدء تنفيذ خط الفحص الشامل للنطاق المستهدف: {domain}",
                **_status_kw(),
            )
        
        from core.target_validator import (
            extract_normalized_host,
            normalize_origin_value,
            parse_and_normalize_target,
            validate_target_decision,
            TargetValidationError,
        )
        from core.session import get_session_execution_context

        exec_ctx = get_session_execution_context(session_dir)
        is_lab = exec_ctx.get("authorization_mode") == "local_lab"
        eff_network_mode = exec_ctx.get("network_mode")
        authorized_ports = exec_ctx.get("authorized_ports") or []
        target_ports_str = (
            ",".join(str(int(p)) for p in authorized_ports if 1 <= int(p) <= 65535)
            if authorized_ports
            else None
        )

        clean_domain = extract_normalized_host(domain) or domain.strip().lower().rstrip(".")
        target_kind = exec_ctx.get("target_kind") or "domain"
        try:
            p_dom = parse_and_normalize_target(domain)
            target_kind = p_dom.target_kind
            clean_domain = p_dom.normalized_host
        except TargetValidationError:
            pass

        # Defense-in-depth worker boundary revalidation when executing from a session target
        if is_lab:
            validate_target_decision(domain, check_dns=False, verify_lab_network=True)

        # -------------------------------------------------------------
        # Phase 1: Discovery (Subfinder -> Post-Subfinder WAF/Origin Recon -> Naabu)
        # -------------------------------------------------------------
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled.")

        ui_stage_statuses["assessment"] = "success"
        update_status(
            scan_id,
            status="running",
            stage="phase1_discovery",
            tool="assessment",
            progress=4,
            tool_status={"assessment": "success"},
            stage_output_counts={"assessment": 1},
            **_status_kw(),
        )

        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase1_discovery", "subfinder", made_progress)

        # 1. Subfinder
        subdomains_file = os.path.join(session_dir, "subdomains.txt")
        subfinder_meta = os.path.join(session_dir, "subfinder_metadata.json")
        subfinder_done = False
        subdomains: List[str] = []
        if resume and os.path.exists(subfinder_meta) and os.path.exists(subdomains_file):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "subfinder" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "subfinder", ["subfinder_metadata.json", "subdomains.txt"]
                    )
                with open(subfinder_meta, "r", encoding="utf-8") as smf:
                    smeta = json.load(smf)
                if cp_valid and smeta.get("status") in ("completed", "success", "not_applicable"):
                    with open(subdomains_file, "r", encoding="utf-8", errors="replace") as sf:
                        subdomains = [line.strip() for line in sf if line.strip()]
                    subfinder_done = True
                    ok_sub = True
                    tool_statuses["subfinder"] = "not_applicable" if smeta.get("status") == "not_applicable" else ("success" if subdomains else "empty")
                    print(f"[+] [Resume] Skipped Subfinder: loaded {len(subdomains)} subdomain(s) from prior run.", flush=True)
                    update_status(
                        scan_id,
                        progress=10,
                        tool_status={"subfinder": tool_statuses["subfinder"]},
                        stage_output_counts={"subfinder": len(subdomains)},
                        stats_update={"subdomains_count": len(subdomains)},
                        log_message=f"استرجاع نتائج Subfinder المسبقة ({len(subdomains)} نطاق فرعي).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] Could not read prior Subfinder results ({ex}); re-running tool.", flush=True)
                subfinder_done = False

        if not subfinder_done:
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                tool="subfinder",
                progress=6,
                tool_status={"subfinder": "running"},
                log_message=f"المرحلة الأولى: تشغيل Subfinder للنطاق: {clean_domain}",
                **_status_kw(),
            )
            current_running_tool = "subfinder"
            ok_sub, subdomains = run_subfinder(clean_domain, session_dir, scan_id)
            made_progress = True
            sub_status_meta = None
            if os.path.exists(subfinder_meta):
                try:
                    with open(subfinder_meta, "r", encoding="utf-8") as smf:
                        sub_status_meta = json.load(smf).get("status")
                except Exception:
                    sub_status_meta = None
            if sub_status_meta == "not_applicable":
                tool_statuses["subfinder"] = "not_applicable"
            elif ok_sub:
                tool_statuses["subfinder"] = "success" if subdomains else "empty"
            else:
                tool_statuses["subfinder"] = "failed"
            current_running_tool = None
            update_status(
                scan_id,
                progress=10,
                tool_status={"subfinder": tool_statuses["subfinder"]},
                stage_output_counts={"subfinder": len(subdomains)},
                stats_update={"subdomains_count": len(subdomains)},
                **_status_kw(),
            )
            _record_checkpoint_safe(
                session_dir, "subfinder", attempt_context, tool_statuses["subfinder"],
                ["subfinder_metadata.json", "subdomains.txt"],
                {"count": len(subdomains)},
            )

        # Post-Subfinder Passive WAF/CDN Detection & In-Scope Origin Exposure Discovery
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled.")

        waf_file = os.path.join(session_dir, "waf_bypass.json")
        waf_done = False
        waf_result: Optional[Dict[str, Any]] = None
        if is_lab or target_kind in ("ipv4", "ipv6", "localhost", "lab_host"):
            waf_done = True
            print(f"[*] [WAF/Origin Recon] Skipping external WAF/Origin recon for target kind '{target_kind}' ({'Local Lab' if is_lab else 'Direct IP/Host'}).", flush=True)
        elif resume and os.path.exists(waf_file) and os.path.getsize(waf_file) > 0:
            try:
                with open(waf_file, "r", encoding="utf-8") as wf:
                    waf_result = json.load(wf)
                waf_done = True
                print("[*] [Resume] Loaded prior passive WAF/Origin inspection results.", flush=True)
            except Exception:
                waf_done = False

        if not waf_done:
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                tool="origin_recon",
                progress=11,
                tool_status={"assessment": "success"},
                log_message=f"رصد جدار الحماية (WAF/CDN) واستكشاف النطاقات المكشوفة للنطاق: {clean_domain}",
                **_status_kw(),
            )
            try:
                from core.origin_recon import run_origin_recon
                waf_result = _invoke_tool_with_profile(
                    run_origin_recon,
                    clean_domain,
                    additional_subdomains=subdomains,
                )
                with open(waf_file, "w", encoding="utf-8") as wf:
                    json.dump(waf_result, wf, ensure_ascii=False, indent=2)

                if waf_result.get("waf_bypassed") and waf_result.get("verified_origins"):
                    orig_ip = waf_result["verified_origins"][0]["origin_ip"]
                    prov = waf_result.get("waf_provider", "WAF")
                    print(f"[+] [Origin Exposure] Verified direct origin server ({orig_ip}) behind {prov} (logged for telemetry; direct scan routing preserved).", flush=True)
                elif waf_result.get("is_behind_waf"):
                    print(f"[*] [WAF/CDN Telemetry] Target fronted by {waf_result.get('waf_provider')}; executing full unmodified comprehensive scan.", flush=True)
                else:
                    print("[*] [WAF/CDN Telemetry] Direct target; no intermediate cloud WAF/CDN detected.", flush=True)
            except Exception as ex:
                print(f"[!] Warning: Origin recon error after Subfinder: {ex}", flush=True)

            ui_stage_statuses["assessment"] = "success"
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                tool="origin_recon",
                progress=11,
                tool_status={"assessment": "success"},
                stage_output_counts={"assessment": 1},
                **_status_kw(),
            )

        # Prepare Naabu targets: Root Domain + Subfinder subdomains + newly uncovered valid in-scope direct subdomains
        # (subdomains.txt remains untouched to preserve Subfinder provenance)
        naabu_targets: List[str] = [clean_domain]
        seen_naabu: Set[str] = {clean_domain.lower()}
        for s in subdomains:
            s_low = s.strip().lower()
            if s_low and s_low not in seen_naabu:
                seen_naabu.add(s_low)
                naabu_targets.append(s)

        promoted_direct_count = 0
        if isinstance(waf_result, dict) and isinstance(waf_result.get("discovered_direct_subdomains"), list):
            from core.stage1_discovery import normalize_and_validate_subdomain
            for cand_sub in waf_result["discovered_direct_subdomains"]:
                if not isinstance(cand_sub, str):
                    continue
                norm_sub = normalize_and_validate_subdomain(cand_sub, clean_domain)
                if norm_sub and norm_sub.lower() not in seen_naabu:
                    seen_naabu.add(norm_sub.lower())
                    naabu_targets.append(norm_sub)
                    promoted_direct_count += 1
        if promoted_direct_count > 0:
            print(f"[+] [Origin Exposure] Promoted {promoted_direct_count} verified direct in-scope subdomain(s) into Naabu/HTTPX/Stage 3 discovery.", flush=True)

        naabu_targets_file = os.path.join(session_dir, "naabu_targets.txt")
        try:
            with open(naabu_targets_file, "w", encoding="utf-8", newline="\n") as f:
                for t in naabu_targets:
                    f.write(f"{t}\n")
        except Exception:
            pass
            
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase1_discovery", "naabu", made_progress)

        force_rerun_naabu_httpx = False
        if resume and _is_prior_naabu_spoofed_outage(
            session_dir,
            is_lab=is_lab,
            has_explicit_ports=bool(target_ports_str),
        ):
            force_rerun_naabu_httpx = True
            print(
                "[*] [Resume] Detected prior network port-spoofing outage (high TCP port flood with 0 live web services); "
                "invalidating stale Naabu/HTTPX checkpoints and re-running discovery.",
                flush=True,
            )
            try:
                ExecutionManifestStore.invalidate_stage_checkpoints(
                    session_dir, ["naabu", "httpx"], fencing_token=f_tok
                )
            except OwnershipLostError:
                raise
            except Exception:
                pass
            update_status(
                scan_id,
                progress=12,
                log_message="إعادة فحص المنافذ وخدمات الويب: الفحص السابق تأثر بتزييف منافذ الشبكة (TCP Port Spoofing) مع غياب خدمات الويب.",
                **_status_kw(),
            )

        # 2. Naabu
        ports_file = os.path.join(session_dir, "ports.txt")
        naabu_meta = os.path.join(session_dir, "naabu_metadata.json")
        naabu_done = False
        open_ports: List[str] = []
        if resume and (not force_rerun_naabu_httpx) and os.path.exists(naabu_meta) and os.path.exists(ports_file):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "naabu" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "naabu", ["naabu_metadata.json", "ports.txt"]
                    )
                with open(naabu_meta, "r", encoding="utf-8") as nmf:
                    nmeta = json.load(nmf)
                if cp_valid and nmeta.get("status") in ("completed", "success"):
                    with open(ports_file, "r", encoding="utf-8", errors="replace") as pf:
                        open_ports = [line.strip() for line in pf if line.strip()]
                    naabu_done = True
                    ok_ports = True
                    tool_statuses["naabu"] = "success" if open_ports else "empty"
                    print(f"[+] [Resume] Skipped Naabu: loaded {len(open_ports)} open port(s) from prior run.", flush=True)
                    update_status(
                        scan_id,
                        progress=20,
                        tool_status={"naabu": tool_statuses["naabu"]},
                        stage_output_counts={"naabu": len(open_ports)},
                        stats_update={"open_ports_count": len(open_ports)},
                        log_message=f"استرجاع نتائج Naabu المسبقة ({len(open_ports)} منفذ مفتوح).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] Could not read prior Naabu results ({ex}); re-running tool.", flush=True)
                naabu_done = False

        if not naabu_done:
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                tool="naabu",
                progress=12,
                tool_status={"naabu": "running"},
                log_message=f"المرحلة الأولى: تشغيل Naabu لفحص المنافذ المفتوحة.",
                **_status_kw(),
            )
            naabu_kw: Dict[str, Any] = {"scan_profile": scan_profile}
            if target_ports_str:
                naabu_kw["target_ports"] = target_ports_str
            if eff_network_mode is not None:
                naabu_kw["network_mode"] = eff_network_mode
            current_running_tool = "naabu"
            ok_ports, open_ports = _invoke_tool_with_profile(run_naabu, naabu_targets, session_dir, scan_id, **naabu_kw)
            made_progress = True
            naabu_meta_st = None
            if os.path.exists(naabu_meta):
                try:
                    with open(naabu_meta, "r", encoding="utf-8") as nmf:
                        naabu_meta_st = json.load(nmf).get("status")
                except Exception:
                    naabu_meta_st = None
            if naabu_meta_st == "unsupported":
                tool_statuses["naabu"] = "unsupported"
            elif ok_ports:
                tool_statuses["naabu"] = "success" if open_ports else "empty"
            else:
                tool_statuses["naabu"] = "failed"
            current_running_tool = None
            update_status(
                scan_id,
                progress=20,
                tool_status={"naabu": tool_statuses["naabu"]},
                stage_output_counts={"naabu": len(open_ports)},
                stats_update={"open_ports_count": len(open_ports)},
                **_status_kw(),
            )
            _record_checkpoint_safe(
                session_dir, "naabu", attempt_context, tool_statuses["naabu"],
                ["naabu_metadata.json", "ports.txt"],
                {"count": len(open_ports)},
            )
            
        if ok_sub or ok_ports:
            phase_completed["phase1"] = True
        
        # -------------------------------------------------------------
        # Phase 2: Web & API Probing
        # -------------------------------------------------------------
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase2_web_probing", "httpx", made_progress)

        active_urls_txt = os.path.join(session_dir, "active_urls.txt")
        httpx_meta = os.path.join(session_dir, "httpx_metadata.json")
        httpx_done = False
        active_urls: List[str] = []
        web_targets: List[str] = []
        if resume and (not force_rerun_naabu_httpx) and os.path.exists(httpx_meta) and os.path.exists(active_urls_txt):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "httpx" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "httpx", ["httpx_metadata.json", "active_urls.txt"]
                    )
                with open(httpx_meta, "r", encoding="utf-8") as hmf:
                    hmeta = json.load(hmf)
                if cp_valid and hmeta.get("status") in ("completed", "success"):
                    with open(active_urls_txt, "r", encoding="utf-8", errors="replace") as auf:
                        active_urls = [line.strip() for line in auf if line.strip()]
                    web_targets = list(active_urls)
                    httpx_done = True
                    ok_http = True
                    tool_statuses["httpx"] = "success" if active_urls else "empty"
                    print(f"[+] [Resume] Skipped HTTPX: loaded {len(active_urls)} live web service(s) from prior run.", flush=True)
                    update_status(
                        scan_id,
                        progress=32,
                        tool_status={"httpx": tool_statuses["httpx"]},
                        stage_output_counts={"httpx": len(active_urls)},
                        stats_update={"live_urls_count": len(active_urls)},
                        log_message=f"استرجاع نتائج HTTPX المسبقة ({len(active_urls)} خدمة ويب نشطة).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] Could not read prior HTTPX results ({ex}); re-running tool.", flush=True)
                httpx_done = False

        if not httpx_done:
            update_status(
                scan_id,
                stage="phase2_web_probing",
                tool="httpx",
                progress=22,
                tool_status={**ui_stage_statuses, **tool_statuses, "httpx": "running"},
                **_status_kw(),
            )
            current_running_tool = "httpx"
            ok_http, web_targets, active_urls = run_httpx(session_dir, scan_id)
            made_progress = True
            if ok_http:
                tool_statuses["httpx"] = "success" if active_urls else "empty"
            else:
                tool_statuses["httpx"] = "failed"
            current_running_tool = None
            update_status(
                scan_id,
                progress=32,
                tool_status={"httpx": tool_statuses["httpx"]},
                stage_output_counts={"httpx": len(active_urls)},
                stats_update={"live_urls_count": len(active_urls)},
                **_status_kw(),
            )
            _record_checkpoint_safe(
                session_dir, "httpx", attempt_context, tool_statuses["httpx"],
                ["httpx_metadata.json", "active_urls.txt"],
                {"count": len(active_urls)},
            )
            
        if ok_http:
            phase_completed["phase2"] = True

        was_spoofed, open_ports, spoofing_outage_failed, spoof_info = _reconcile_spoofed_ports_with_httpx(
            session_dir,
            open_ports,
            active_urls,
            is_lab=is_lab,
            has_explicit_ports=bool(target_ports_str),
        )
        if spoofing_outage_failed:
            print(
                f"[!] [Port-Spoofing Guard] All {spoof_info.get('unfiltered_count', 0)} TCP port(s) on {domain} were "
                "unverified middlebox/network SYN-ACK responses with 0 live HTTP/HTTPS services. Failing cleanly for safe resume.",
                flush=True,
            )
            try:
                ExecutionManifestStore.invalidate_stage_checkpoints(
                    session_dir, ["naabu", "httpx"], fencing_token=f_tok
                )
            except OwnershipLostError:
                raise
            except Exception:
                pass
            tool_statuses["naabu"] = "failed"
            tool_statuses["httpx"] = "empty"
            ui_stage_statuses["scope"] = "skipped"
            tool_statuses["kiterunner"] = "skipped"
            tool_statuses["wapiti"] = "skipped"
            tool_statuses["nuclei"] = "skipped"
            msg = (
                f"تعذّر استكمال الفحص بسبب خلل في الشبكة أو اعتراض البوابة الوسيطة (TCP Port Spoofing): "
                f"استجابت {spoof_info.get('unfiltered_count', 0)} منافذ بمصافحة TCP وهمية دون أي خدمة ويب حقيقية (HTTP/HTTPS). "
                "تم استبعاد المنافذ الوهمية؛ يرجى التحقق من استقرار الإنترنت ثم الضغط على استئناف الفحص (Resume)."
            )
            update_status(
                scan_id,
                progress=32,
                tool_status={**ui_stage_statuses, **tool_statuses},
                stage_output_counts={"naabu": 0, "httpx": 0},
                stats_update={"open_ports_count": 0, "live_urls_count": 0},
                **_status_kw(),
            )
            return _publish_terminal_outcome(
                "failed",
                True,
                msg,
                [],
                [],
                extra_fields={"terminal_reason": "network_port_spoofing_detected"},
                error_text=msg,
            )
        elif was_spoofed:
            tool_statuses["naabu"] = "success" if open_ports else "empty"
            update_status(
                scan_id,
                tool_status={"naabu": tool_statuses["naabu"]},
                stage_output_counts={"naabu": len(open_ports)},
                stats_update={"open_ports_count": len(open_ports)},
                log_message=(
                    f"تم تنقية المنافذ المفتوحة بعد التحقق البروتوكولي (HTTPX): اعتماد {len(open_ports)} منفذ حقيقي "
                    f"من أصل {spoof_info.get('unfiltered_count', 0)} استجابة TCP."
                ),
                **_status_kw(),
            )
            _record_checkpoint_safe(
                session_dir,
                "naabu",
                attempt_context,
                tool_statuses["naabu"],
                ["naabu_metadata.json", "ports.txt"],
                {"count": len(open_ports)},
            )

        # ── Pipeline Zero-Target Guard ────────────────────────────────
        # If no open ports and no live web services were discovered on the target
        if not open_ports and not active_urls:
            print(f"[!] [Zero-Target Guard] No open ports or live web services found for {domain}. Stopping safely to avoid false completion.", flush=True)
            ui_stage_statuses["scope"] = "empty"
            tool_statuses["kiterunner"] = "skipped"
            tool_statuses["nuclei"] = "skipped"
            tool_statuses["wapiti"] = "skipped"

            final_status = "blocked_no_targets"
            has_error = True
            msg = "تنبيه: لم يتم اكتشاف أي منافذ مفتوحة أو خدمات ويب نشطة على الهدف (قد يكون الهدف محجوباً بواسطة جدار حماية أو غير متصل بالشبكة). تم إنهاء الفحص بأمان دون فحص ثغرات."
            return _publish_terminal_outcome(
                final_status,
                has_error,
                msg,
                [],
                [],
                extra_fields={"terminal_reason": "blocked_no_targets"},
                error_text=msg,
            )

        # If non-web open ports exist, but zero live web services (HTTP/HTTPS) were discovered
        if open_ports and not active_urls:
            print(f"[*] [Zero-Target Guard] Discovered {len(open_ports)} open port(s) but no live web services. Skipping web scanners.", flush=True)
            ui_stage_statuses["scope"] = "empty"
            tool_statuses["kiterunner"] = "skipped"
            tool_statuses["nuclei"] = "skipped"
            tool_statuses["wapiti"] = "skipped"

            final_status = "partial"
            has_error = False
            msg = f"اكتمل الفحص جزئياً: تم اكتشاف {len(open_ports)} منفذ نشط، ولكن لا توجد خدمات ويب (HTTP/HTTPS) لفحص ثغرات التطبيقات."
            return _publish_terminal_outcome(
                final_status,
                has_error,
                msg,
                [],
                [],
                extra_fields={"terminal_reason": "non_web_ports_only"},
            )

        # ── Scope Guard: عزل أصول الطرف الثالث وتطبيق نطاق الفحص الصارم قبل Kiterunner ──
        scoped = load_scoped_urls(session_dir)
        in_scope_urls    = scoped.get("in_scope_urls") or []
        third_party_urls = scoped.get("third_party_urls") or []
        excluded_count   = scoped.get("excluded_count") or 0

        # Fallback to active_urls if scoped list is empty
        if not in_scope_urls and active_urls:
            in_scope_urls = [u for u in active_urls if u]

        if excluded_count > 0:
            print(
                f"[Scope Guard] Full pipeline: excluded {excluded_count} third-party/external-redirect asset(s) from Kiterunner and vulnerability scanning (DAST & CVEs).",
                flush=True
            )
        ui_stage_statuses["scope"] = "success" if in_scope_urls else "empty"
        update_status(
            scan_id,
            stage="phase2_web_probing",
            tool="scope",
            progress=35,
            tool_status={"scope": ui_stage_statuses["scope"]},
            stage_output_counts={"scope": len(in_scope_urls)},
            **_status_kw(),
        )

        # 4. Kiterunner API Probing (على الأصول المؤهلة الداخلية فقط)
        api_endpoints_json = os.path.join(session_dir, "api_endpoints.json")
        kiterunner_meta = os.path.join(session_dir, "kiterunner_metadata.json")
        kiterunner_done = False
        api_endpoints: List[Dict[str, Any]] = []
        kiterunner_discovered_new_endpoints = False

        if in_scope_urls:
            _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase2_web_probing", "kiterunner", made_progress)

            wapiti_cp_complete = False
            nuclei_cp_complete = False
            prior_kr_endpoint_keys: Set[Tuple[str, str]] = set()
            if resume:
                cp_kr_ok = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "kiterunner" in _cp_map:
                    cp_kr_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "kiterunner", ["kiterunner_metadata.json", "api_endpoints.json"]
                    )
                nuclei_batch_cp_exists = os.path.isfile(
                    os.path.join(session_dir, "nuclei_batch_checkpoints", "index.json")
                )
                wapiti_cp_complete, _ = _is_stage_checkpoint_complete(
                    session_dir, scan_id, "wapiti", "wapiti_metadata.json", "wapiti_findings.json"
                )
                nuclei_cp_complete, _ = _is_stage_checkpoint_complete(
                    session_dir,
                    scan_id,
                    "nuclei",
                    "nuclei_metadata.json",
                    "nuclei_findings.json",
                    require_evidence_complete=True,
                )
                wapiti_origins_dir = os.path.join(session_dir, "wapiti_origins")
                wapiti_origin_cp_exists = (
                    os.path.isdir(wapiti_origins_dir)
                    and any(fn.startswith("origin_") and fn.endswith(".json") for fn in os.listdir(wapiti_origins_dir))
                )
                # Preserve honest partial Kiterunner while Phase 3 is in progress so batch checkpoints stay stable;
                # allow retry once Phase 3 is completely finished with no active batch checkpoints.
                phase3_already_started = (
                    (nuclei_batch_cp_exists or wapiti_cp_complete or wapiti_origin_cp_exists)
                    and not nuclei_cp_complete
                )
                if cp_kr_ok:
                    resumed_done, resumed_ok, resumed_eps, resumed_st = _try_resume_kiterunner_stage(
                        session_dir,
                        scan_id,
                        kiterunner_meta,
                        api_endpoints_json,
                        allow_partial_when_phase3_started=phase3_already_started,
                    )
                    if resumed_done:
                        kiterunner_done = True
                        ok_api = resumed_ok
                        api_endpoints = resumed_eps
                        if resumed_st:
                            tool_statuses["kiterunner"] = resumed_st

            if not kiterunner_done:
                if resume and (wapiti_cp_complete or nuclei_cp_complete) and os.path.isfile(api_endpoints_json):
                    try:
                        with open(api_endpoints_json, "r", encoding="utf-8") as _pkf:
                            prior_kr_endpoint_keys = _extract_api_endpoint_keys(json.load(_pkf))
                    except Exception:
                        prior_kr_endpoint_keys = set()
                update_status(
                    scan_id,
                    stage="phase2_web_probing",
                    tool="kiterunner",
                    progress=36,
                    tool_status={"kiterunner": "running"},
                    **_status_kw(),
                )
                current_running_tool = "kiterunner"
                ok_api, api_endpoints = run_kiterunner_or_api_probing(in_scope_urls, session_dir, scan_id)
                made_progress = True
                if resume and (wapiti_cp_complete or nuclei_cp_complete):
                    new_kr_endpoint_keys = _extract_api_endpoint_keys(api_endpoints)
                    added_kr_keys = new_kr_endpoint_keys - prior_kr_endpoint_keys
                    if added_kr_keys:
                        kiterunner_discovered_new_endpoints = True
                        print(
                            f"[*] [Resume] Kiterunner discovered {len(added_kr_keys)} new API endpoint(s); Phase 3 will re-run to cover them.",
                            flush=True,
                        )
                    else:
                        print(
                            "[+] [Resume] Kiterunner discovered no new API endpoints; completed Phase 3 checkpoints can be safely reused.",
                            flush=True,
                        )
                kr_meta_status = None
                if os.path.exists(kiterunner_meta):
                    try:
                        with open(kiterunner_meta, "r", encoding="utf-8") as kmf:
                            kmeta_after = json.load(kmf)
                        kr_meta_status = kmeta_after.get("execution_status") or kmeta_after.get("status")
                    except Exception:
                        kr_meta_status = None
                if kr_meta_status in ("partial", "timed_out"):
                    tool_statuses["kiterunner"] = kr_meta_status
                elif ok_api:
                    tool_statuses["kiterunner"] = "success" if api_endpoints else "empty"
                    _record_checkpoint_safe(
                        session_dir, "kiterunner", attempt_context, tool_statuses["kiterunner"],
                        ["kiterunner_metadata.json", "api_endpoints.json"],
                        {"count": len(api_endpoints)},
                    )
                else:
                    tool_statuses["kiterunner"] = kr_meta_status or "failed"
                current_running_tool = None
                update_status(
                    scan_id,
                    progress=48,
                    tool_status={"kiterunner": tool_statuses["kiterunner"]},
                    stage_output_counts={"kiterunner": len(api_endpoints)},
                    stats_update={"api_endpoints_count": len(api_endpoints)},
                    **_status_kw(),
                )
        else:
            print("[Scope Guard] Kiterunner: skipped - no eligible in-scope assets for API discovery.", flush=True)
            tool_statuses["kiterunner"] = "skipped"
            api_endpoints = []
            update_status(
                scan_id,
                progress=48,
                tool_status={"kiterunner": "skipped"},
                stage_output_counts={"kiterunner": 0},
                **_status_kw(),
            )
        
        # Persist refreshed post-discovery estimate for the NEXT slice without mutating the applied slice budget
        if isinstance(budget_plan, dict):
            try:
                from core.scan_lifecycle import _get_accumulated_consumed_seconds
                _cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                _refreshed = compute_adaptive_lifecycle_budget(
                    SecurityScanPlanner().get_profile_config(scan_profile),
                    session_dir=session_dir,
                    completed_stages=[k for k, v in tool_statuses.items() if v in ("success", "empty")],
                    continuations_used=int(budget_plan.get("continuations_used") or 0),
                    consumed_seconds=_get_accumulated_consumed_seconds(session_dir, _cur_manifest),
                )
                ExecutionManifestStore.record_next_slice_estimate(session_dir, scan_id, _refreshed)
            except Exception:
                pass

        # -------------------------------------------------------------
        # Phase 3: Vulnerability Scanning
        # -------------------------------------------------------------
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase3_vulnerabilities", "wapiti", made_progress)
        update_status(
            scan_id,
            stage="phase3_vulnerabilities",
            tool="wapiti",
            progress=49,
            tool_status={**ui_stage_statuses, **tool_statuses},
            **_status_kw(),
        )

        # 1. Wapiti DAST — على الأصول الداخلية فقط (قبل Nuclei لإغناء Unified DAST Input Inventory)
        wapiti_findings_file = os.path.join(session_dir, "wapiti_findings.json")
        wapiti_meta_file = os.path.join(session_dir, "wapiti_metadata.json")
        wapiti_done = False
        wapiti_findings: List[Dict[str, Any]] = []
        dast_targets = in_scope_urls if in_scope_urls else []
        ok_wap = True

        wapiti_resume_allowed = bool(resume and not kiterunner_discovered_new_endpoints)
        if dast_targets:
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} was cancelled.")

            if wapiti_resume_allowed and os.path.exists(wapiti_meta_file) and os.path.exists(wapiti_findings_file):
                try:
                    cp_wap_ok = True
                    _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                    if "wapiti" in _cp_map:
                        cp_wap_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                            session_dir, "wapiti", ["wapiti_metadata.json", "wapiti_findings.json"]
                        )
                    with open(wapiti_meta_file, "r", encoding="utf-8") as wmf:
                        wmeta = json.load(wmf)
                    if cp_wap_ok and wmeta.get("status") in ("completed", "success"):
                        with open(wapiti_findings_file, "r", encoding="utf-8") as wff:
                            wapiti_findings = json.load(wff)
                        wapiti_done = True
                        ok_wap = True
                        tool_statuses["wapiti"] = "success" if wapiti_findings else "empty"
                        print(f"[+] [Resume] Skipped Wapiti: loaded {len(wapiti_findings)} prior DAST finding(s).", flush=True)
                        update_status(
                            scan_id,
                            progress=62,
                            tool_status={"wapiti": tool_statuses["wapiti"]},
                            stage_output_counts={"wapiti": len(wapiti_findings)},
                            stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                            log_message=f"استرجاع نتائج Wapiti المسبقة ({len(wapiti_findings)} ثغرة DAST أولية — بانتظار التوحيد مع Nuclei).",
                            **_status_kw(),
                        )
                except Exception as ex:
                    print(f"[-] [Resume] Could not read prior Wapiti results ({ex}); re-running tool.", flush=True)
                    wapiti_done = False

            if not wapiti_done:
                try:
                    update_status(
                        scan_id,
                        stage="phase3_vulnerabilities",
                        tool="wapiti",
                        progress=49,
                        tool_status={"wapiti": "running"},
                        **_status_kw(),
                    )
                    current_running_tool = "wapiti"
                    ok_wap, wapiti_findings = _invoke_tool_with_profile(run_wapiti_dast, session_dir, scan_id, dast_targets, profile=scan_profile, resume=wapiti_resume_allowed)
                    made_progress = True
                    w_meta_status = None
                    if os.path.exists(wapiti_meta_file):
                        try:
                            with open(wapiti_meta_file, "r", encoding="utf-8") as wmf:
                                w_meta_status = str((json.load(wmf) or {}).get("status") or "").strip().lower()
                        except Exception:
                            w_meta_status = None
                    if w_meta_status == "partial":
                        tool_statuses["wapiti"] = "partial"
                    elif ok_wap:
                        tool_statuses["wapiti"] = "success" if wapiti_findings else "empty"
                        _record_checkpoint_safe(
                            session_dir, "wapiti", attempt_context, tool_statuses["wapiti"],
                            ["wapiti_metadata.json", "wapiti_findings.json"],
                            {"count": len(wapiti_findings)},
                        )
                    else:
                        tool_statuses["wapiti"] = "failed"
                    current_running_tool = None
                except (ScanCancelledException, OwnershipLostError, ScanStalledError, ScanSliceBudgetExceeded, _CelerySoftTimeout):
                    raise
                except Exception as wap_err:
                    print(f"[!] Could not complete Wapiti ({wap_err}); continuing to Nuclei.", flush=True)
                    ok_wap = False
                    wapiti_findings = []
                    tool_statuses["wapiti"] = "failed"
                    current_running_tool = None
                update_status(
                    scan_id,
                    progress=62,
                    tool_status={"wapiti": tool_statuses["wapiti"]},
                    stage_output_counts={"wapiti": len(wapiti_findings)},
                    stats_update={"wapiti_preliminary_findings_count": len(wapiti_findings)},
                    log_message=(
                        f"اكتمل Wapiti ({tool_statuses['wapiti']}): {len(wapiti_findings)} نتيجة أولية "
                        "— بانتظار التوحيد وإزالة التكرار مع Nuclei قبل النشر النهائي."
                    ),
                    **_status_kw(),
                )
        else:
            tool_statuses["wapiti"] = "skipped"
            ok_wap = True
            update_status(
                scan_id,
                progress=62,
                tool_status={"wapiti": "skipped"},
                stage_output_counts={"wapiti": 0},
                **_status_kw(),
            )

        # 2. أصول الطرف الثالث وإعادة التوجيه الخارجية — مستبعدة كلياً من أي فحص شبكي (Zero-Touch Policy)
        if third_party_urls:
            print(
                f"[Scope Guard] Excluded {len(third_party_urls)} third-party/out-of-scope redirect asset(s) from scanning (classification and inventory only).",
                flush=True
            )

        # 3. Nuclei — فحص CVEs وDAST الشامل على الأصول الداخلية ومدخلات Unified DAST Input Inventory
        nuclei_findings_file = os.path.join(session_dir, "nuclei_findings.json")
        nuclei_meta_file = os.path.join(session_dir, "nuclei_metadata.json")
        nuclei_resume_allowed = bool(resume and not kiterunner_discovered_new_endpoints)
        nuclei_done = False
        nuclei_findings: List[Dict[str, Any]] = []
        ok_nuc = True
        all_targets: List[str] = []

        if in_scope_urls:
            _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase3_vulnerabilities", "nuclei", made_progress)

            # Check verified completed Nuclei checkpoint BEFORE calling prepare_nuclei_targets,
            # because prepare_nuclei_targets cleans nuclei_metadata.json and nuclei_findings.json.
            if nuclei_resume_allowed and os.path.exists(nuclei_meta_file) and os.path.exists(nuclei_findings_file):
                try:
                    cp_nuc_ok = True
                    _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                    if "nuclei" in _cp_map:
                        cp_nuc_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                            session_dir, "nuclei", ["nuclei_metadata.json", "nuclei_findings.json"]
                        )
                    with open(nuclei_meta_file, "r", encoding="utf-8") as nmf:
                        nmeta = json.load(nmf)
                    if (
                        cp_nuc_ok
                        and isinstance(nmeta, dict)
                        and nmeta.get("status") in ("completed", "success")
                        and nmeta.get("execution_evidence_complete", True) is True
                    ):
                        with open(nuclei_findings_file, "r", encoding="utf-8") as nff:
                            loaded_nuc = json.load(nff)
                        if isinstance(loaded_nuc, list):
                            nuclei_findings = loaded_nuc
                            nuclei_done = True
                            ok_nuc = True
                            all_targets = list(in_scope_urls)
                            tool_statuses["nuclei"] = "success" if nuclei_findings else "empty"
                            _src_att = nmeta.get("attempt_id") or (_cp_map.get("nuclei") or {}).get("attempt_id")
                            nuclei_resumed_checkpoint_att_id = str(_src_att) if _src_att else None
                            print(f"[+] [Resume] Skipped Nuclei: loaded {len(nuclei_findings)} prior finding(s).", flush=True)
                            update_status(
                                scan_id,
                                progress=94,
                                tool_status={"nuclei": tool_statuses["nuclei"]},
                                stage_output_counts={"nuclei": len(nuclei_findings)},
                                stats_update={"nuclei_preliminary_findings_count": len(nuclei_findings)},
                                log_message=f"استرجاع نتائج Nuclei المسبقة ({len(nuclei_findings)} ثغرة مكتشفة).",
                                **_status_kw(),
                            )
                except Exception as ex:
                    print(f"[-] [Resume] Could not read prior Nuclei results ({ex}); re-running tool.", flush=True)
                    nuclei_done = False

            if not nuclei_done:
                all_targets = _invoke_tool_with_profile(
                    prepare_nuclei_targets,
                    session_dir,
                    preserve_batch_checkpoints=bool(nuclei_resume_allowed),
                )
                if all_targets:
                    in_scope_origins = {normalize_origin_value(u) for u in in_scope_urls if u}
                    in_scope_origins.discard(None)
                    filtered_targets = [t for t in all_targets if normalize_origin_value(t) in in_scope_origins or any(t.startswith(o) or o.startswith(t) for o in in_scope_origins)]
                    if filtered_targets:
                        all_targets = filtered_targets
                        nuclei_txt = os.path.join(session_dir, "nuclei_targets.txt")
                        with open(nuclei_txt, "w", encoding="utf-8") as fh:
                            for t in all_targets:
                                fh.write(f"{t}\n")

                if all_targets:
                    use_comp_nuclei = (
                        os.getenv("YEMENSCAN_USE_COMPREHENSIVE_NUCLEI_PLANNER", "true")
                        .strip()
                        .lower()
                        not in ("0", "false", "no", "off")
                    )
                    update_status(
                        scan_id,
                        stage="phase3_vulnerabilities",
                        tool="nuclei",
                        progress=63,
                        tool_status={"nuclei": "running"},
                        **_status_kw(),
                    )
                    current_running_tool = "nuclei"
                    ok_nuc, nuclei_findings = _invoke_tool_with_profile(
                        run_nuclei,
                        session_dir,
                        scan_id,
                        scan_profile=scan_profile,
                        use_comprehensive_planner=use_comp_nuclei,
                        resume=nuclei_resume_allowed,
                    )
                    made_progress = True
                    if ok_nuc:
                        tool_statuses["nuclei"] = "success" if nuclei_findings else "empty"
                        _record_checkpoint_safe(
                            session_dir, "nuclei", attempt_context, tool_statuses["nuclei"],
                            ["nuclei_metadata.json", "nuclei_findings.json"],
                            {"count": len(nuclei_findings)},
                        )
                    else:
                        nuc_status_token = "failed"
                        if os.path.exists(nuclei_meta_file):
                            try:
                                with open(nuclei_meta_file, "r", encoding="utf-8") as nmf:
                                    nmeta = json.load(nmf)
                                mstat = str(nmeta.get("status") or "").strip().lower()
                                if mstat in ("blocked_pre_execution", "blocked_no_eligible_templates", "blocked"):
                                    nuc_status_token = "blocked"
                                elif mstat == "partial_success":
                                    nuc_status_token = "partial"
                                elif mstat == "timed_out":
                                    nuc_status_token = "timed_out"
                            except Exception:
                                pass
                        tool_statuses["nuclei"] = nuc_status_token
                    current_running_tool = None
                    update_status(
                        scan_id,
                        progress=94,
                        tool_status={"nuclei": tool_statuses["nuclei"]},
                        stage_output_counts={"nuclei": len(nuclei_findings)},
                        stats_update={"nuclei_preliminary_findings_count": len(nuclei_findings)},
                        **_status_kw(),
                    )
                else:
                    tool_statuses["nuclei"] = "skipped"
                    ok_nuc = True
                    update_status(
                        scan_id,
                        progress=94,
                        tool_status={"nuclei": "skipped"},
                        stage_output_counts={"nuclei": 0},
                        **_status_kw(),
                    )
        else:
            tool_statuses["nuclei"] = "skipped"
            ok_nuc = True
            update_status(
                scan_id,
                progress=94,
                tool_status={"nuclei": "skipped"},
                stage_output_counts={"nuclei": 0},
                **_status_kw(),
            )

        if (all_targets and ok_nuc) or (active_urls and ok_wap) or (not all_targets and not active_urls):
            phase_completed["phase3"] = True

        # Accurately compute final status based on tool outcomes (blocked/partial/timed_out NEVER count as clean success)
        failed_tools = [
            t for t, s in tool_statuses.items()
            if s in ("failed", "unsupported", "blocked", "partial", "timed_out")
        ]
        success_tools = [t for t, s in tool_statuses.items() if s in ("success", "empty")]

        term_extra: Dict[str, Any] = {}
        err_text_out: Optional[str] = None
        if failed_tools and not success_tools:
            final_status = "failed"
            has_error = True
            default_fail_msg = "فشلت أو توقفت جميع أدوات الفحص أثناء التنفيذ أو التحقق الأمني."
            term_code, detailed_err, partial_reasons = _build_terminal_reason_summary(
                session_dir, final_status, tool_statuses, failed_tools, default_fail_msg
            )
            msg = default_fail_msg
            err_text_out = detailed_err
            term_extra["terminal_reason"] = term_code
            term_extra["partial_reasons"] = partial_reasons
        elif failed_tools and success_tools:
            final_status = "partial"
            has_error = True
            default_part_msg = (
                f"اكتمل الفحص جزئياً: نجحت {len(success_tools)} أدوات وتعذّر/حُظر استكمال "
                f"{len(failed_tools)} أدوات ({', '.join(failed_tools)})."
            )
            term_code, detailed_err, partial_reasons = _build_terminal_reason_summary(
                session_dir, final_status, tool_statuses, failed_tools, default_part_msg
            )
            msg = default_part_msg
            err_text_out = detailed_err
            term_extra["terminal_reason"] = term_code
            term_extra["partial_reasons"] = partial_reasons
        elif not open_ports and not active_urls:
            final_status = "blocked_no_targets"
            has_error = True
            msg = "تنبيه: لم يتم اكتشاف أي منافذ مفتوحة أو خدمات ويب نشطة على الهدف (قد يكون الهدف محجوباً بواسطة جدار حماية أو غير متصل بالشبكة)."
            err_text_out = msg
            term_extra["terminal_reason"] = "blocked_no_targets"
        else:
            final_status = "completed"
            has_error = False
            msg = "اكتمل الفحص الأمني الشامل بنجاح."
            term_extra["terminal_reason"] = "completed"

        return _publish_terminal_outcome(
            final_status,
            has_error,
            msg,
            nuclei_findings,
            wapiti_findings,
            extra_fields=term_extra,
            error_text=err_text_out,
        )

    except OwnershipLostError as ole:
        # Stale/superseded attempt MUST NOT alter canonical status.json or overwrite outputs!
        print(f"[!] [OwnershipLost] Stopping stale attempt {att_id or ''} for scan {scan_id} without overwriting canonical outputs: {ole}", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        raise

    except ScanSliceBudgetExceeded:
        # Clean checkpointed slice handover; preserve partial artifacts and do not mark failed
        print(f"[*] [AdaptiveSlice] Stopping at checkpoint for session {scan_id} to continue in a new time slice.", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        if lease_manager is None or lease_manager.has_ownership():
            update_status(
                scan_id,
                status="running",
                stage="checkpoint_handoff",
                tool="none",
                tool_status=tool_statuses,
                log_message="⏸️ تم حفظ التقدم عند نقطة حفظ مرحلية وجدولة شريحة تنفيذية تالية لاستكمال الفحص التكيفي.",
                **_status_kw(),
            )
        raise

    except ScanCancelledException as cancel_exc:
        print(f"[*] [STOPPED] Scan stopped for domain: {domain} per user request.\n", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        cancel_reason = getattr(cancel_exc, "cancellation_reason", None) or "user_requested"
        _finalize_tool_statuses_on_interruption(tool_statuses, current_running_tool, "cancelled")
        if lease_manager is not None and not lease_manager.has_ownership():
            raise OwnershipLostError(
                f"Ownership lost before cancelled status publication for {scan_id}.",
                primary_cause="cancelled",
                primary_reason=cancel_reason,
                secondary_ownership_loss_reason="ownership_lost_before_cancelled_publish",
            )
        verified_nuc, verified_wap, provenance = _collect_verified_findings_for_terminal_publish(
            session_dir=session_dir,
            scan_id=scan_id,
            att_id=att_id,
            tool_statuses=tool_statuses,
            in_mem_nuc=locals().get("nuclei_findings"),
            in_mem_wap=locals().get("wapiti_findings"),
            exc_nuc=getattr(cancel_exc, "partial_findings", None),
        )
        total_preserved = len(verified_nuc) + len(verified_wap)
        cancel_msg = (
            f"🛑 تم إيقاف عملية الفحص بناءً على طلب المستخدم؛ تم حفظ ونشر {total_preserved} نتيجة موثقة قبل الإيقاف."
            if total_preserved > 0
            else "🛑 تم إيقاف عملية الفحص بنجاح بناءً على طلب المستخدم."
        )
        cancel_out = _publish_terminal_outcome(
            "stopped",
            False,
            cancel_msg,
            verified_nuc,
            verified_wap,
            extra_fields={
                "cancellation_reason": cancel_reason,
                "terminal_reason": cancel_reason,
                "cancelled_tool": current_running_tool,
                "partial_publication_provenance": provenance,
            },
            require_healthy_lease=False,
        )
        return {
            **cancel_out,
            "cancelled": True,
        }

    except (ScanStalledError, _CelerySoftTimeout) as timeout_exc:
        try:
            cleanup_scan_containers(scan_id, attempt_id=att_id)
        except Exception as cleanup_exc:
            print(f"[!] Warning: container cleanup during timeout handoff encountered error: {cleanup_exc}", flush=True)
        is_stall = isinstance(timeout_exc, ScanStalledError)
        global_can_continue = bool(budget_plan.get("can_continue")) if isinstance(budget_plan, dict) else False
        if not is_stall and global_can_continue:
            try:
                from core.scan_lifecycle import _get_accumulated_consumed_seconds
                _m_to = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                _fresh_b = compute_adaptive_lifecycle_budget(
                    SecurityScanPlanner().get_profile_config(scan_profile),
                    session_dir=session_dir,
                    continuations_used=int(_m_to.get("continuations_used") or 0),
                    consumed_seconds=_get_accumulated_consumed_seconds(session_dir, _m_to),
                )
                global_can_continue = bool(_fresh_b.get("can_continue"))
            except Exception:
                pass
        # On Celery SoftTimeLimitExceeded, convert to bounded slice continuation if eligible & healthy
        if (
            not is_stall
            and isinstance(budget_plan, dict)
            and global_can_continue
            and (
                made_progress
                or bool(getattr(timeout_exc, "batches_executed_count", 0))
                or bool(getattr(timeout_exc, "verified_executed_count", 0))
            )
            and not is_scan_cancelled(scan_id)
            and (lease_manager is None or lease_manager.has_ownership())
        ):
            print(f"[*] [SoftTimeoutHandoff] Soft time slice reached for session {scan_id}; saving progress and scheduling continuation.", flush=True)
            update_status(
                scan_id,
                status="running",
                stage="checkpoint_handoff",
                tool="none",
                tool_status=tool_statuses,
                log_message="⏸️ انتهى الحد الزمني الناعم للشريحة؛ تم حفظ نقاط الحفظ لاستكمال الفحص.",
                **_status_kw(),
            )
            handoff_exc = ScanSliceBudgetExceeded(f"soft_time_limit_checkpoint_handoff: {timeout_exc}")
            setattr(handoff_exc, "partial_findings", list(getattr(timeout_exc, "partial_findings", None) or []))
            raise handoff_exc

        reason_code = "stall_detected" if is_stall else "soft_time_limit_exceeded"
        print(f"[!] [TimedOut:{reason_code}] Scan {scan_id} timed out: {timeout_exc}", flush=True)
        _finalize_tool_statuses_on_interruption(tool_statuses, current_running_tool, "timed_out")
        abort_snap = (
            lease_manager.get_snapshot()
            if (lease_manager is not None and hasattr(lease_manager, "get_snapshot"))
            else {}
        )
        if lease_manager is not None and not lease_manager.has_ownership():
            raise OwnershipLostError(
                f"Ownership lost during {reason_code} cleanup for {scan_id}.",
                primary_cause=abort_snap.get("primary_abort_kind") or ("stalled" if is_stall else "soft_time_limit_exceeded"),
                primary_reason=abort_snap.get("primary_abort_reason") or str(timeout_exc),
                secondary_ownership_loss_reason=abort_snap.get("secondary_ownership_loss_reason") or "ownership_lost_before_timed_out_publish",
            )
        partial_nuc, partial_wap, provenance = _collect_verified_findings_for_terminal_publish(
            session_dir=session_dir,
            scan_id=scan_id,
            att_id=att_id,
            tool_statuses=tool_statuses,
            in_mem_nuc=locals().get("nuclei_findings"),
            in_mem_wap=locals().get("wapiti_findings"),
            exc_nuc=getattr(timeout_exc, "partial_findings", None),
        )
        safe_timeout_err = _redact_diagnostic_text(str(timeout_exc), max_chars=400)
        safe_abort_reason = _redact_diagnostic_text(
            str(abort_snap.get("primary_abort_reason") or safe_timeout_err), max_chars=400
        )
        _publish_terminal_outcome(
            "timed_out",
            True,
            f"⏱️ توقّف الفحص عند المهلة ({reason_code}): {safe_timeout_err}",
            partial_nuc,
            partial_wap,
            extra_fields={
                "timeout_reason": reason_code,
                "terminal_reason": reason_code,
                "original_abort_cause": abort_snap.get("primary_abort_kind") or ("stalled" if is_stall else reason_code),
                "original_abort_reason": safe_abort_reason,
                "partial_publication_provenance": provenance,
            },
            require_healthy_lease=False,
            error_text=safe_timeout_err or reason_code,
        )
        raise

    except Exception as e:
        safe_err_code = type(e).__name__
        safe_err = _redact_diagnostic_text(str(e), max_chars=400)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        if attempt_context is not None:
            try:
                _m_exc = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                if (
                    _m_exc.get("publication_state") == "db_ingest_failed"
                    and (_m_exc.get("attempts") or {}).get(att_id, {}).get("fencing_token") == f_tok
                ):
                    print(f"[!] [Publication] DB ingestion failed for {scan_id}; staged bundle preserved for recovery.", flush=True)
                    return {
                        "status": "failed",
                        "error": safe_err,
                        "publication_state": "db_ingest_failed",
                        "attempt_id": att_id,
                        "fencing_token": f_tok,
                    }
            except Exception:
                pass
        _finalize_tool_statuses_on_interruption(tool_statuses, current_running_tool, "failed")
        has_prior = any(phase_completed.values()) or any(
            v in ("success", "empty") for v in tool_statuses.values()
        )
        terminal_status = "partial" if has_prior else "failed"
        if lease_manager is not None and not lease_manager.has_ownership():
            raise OwnershipLostError(
                f"Ownership lost before '{terminal_status}' error publication for {scan_id}: {safe_err}",
                primary_cause=terminal_status,
                primary_reason=safe_err,
                secondary_ownership_loss_reason="ownership_lost_before_error_publish",
            )
        partial_nuc, partial_wap, provenance = _collect_verified_findings_for_terminal_publish(
            session_dir=session_dir,
            scan_id=scan_id,
            att_id=att_id,
            tool_statuses=tool_statuses,
            in_mem_nuc=locals().get("nuclei_findings"),
            in_mem_wap=locals().get("wapiti_findings"),
        )
        err_msg = f"حدث استثناء غير متوقع أثناء تشغيل خط الفحص ({safe_err_code})."
        out = _publish_terminal_outcome(
            terminal_status,
            True,
            err_msg,
            partial_nuc,
            partial_wap,
            extra_fields={
                "terminal_reason": "pipeline_exception",
                "partial_publication_provenance": provenance,
            },
            require_healthy_lease=False,
            error_text=err_msg,
        )
        return {
            **out,
            "error": safe_err,
        }
    finally:
        if attempt_context is not None or lease_manager is not None:
            clear_active_execution_context()
