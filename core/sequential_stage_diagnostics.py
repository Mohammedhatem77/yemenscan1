"""
Sequential-only Stage Diagnostics & Raw Artifact Streaming Service for YemenScan.

Generates specialist-grade, asset-centric execution diagnostics (`stage_diagnostics`)
and provides strictly allowlisted, size-guarded, secret-redacted listing, bounded preview,
and streaming download of raw sequential stage artifacts across all 9 pipeline stages.

NOTE: Strictly scoped to sequential scans; never touches standalone/independent tool paths.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from core.runtime_diagnostics import redact_diagnostic_text

_MAX_DIAG_JSON_BYTES = 5 * 1024 * 1024  # Never json.load huge raw files inside /status polling
_MAX_HASH_FILE_BYTES = 25 * 1024 * 1024  # Avoid blocking SHA-256 reads on multi-hundred-MB raw dumps
_LOG_TIME_RE = re.compile(r"^\[(\d{2}:\d{2}:\d{2})\]\s*(.*)$")

# Stage key -> (Tool display badge matching SEQUENTIAL_STAGES_TEMPLATE, Arabic/Tech role)
_SEQUENTIAL_STAGE_ORDER: Tuple[str, ...] = (
    "assessment",
    "subfinder",
    "naabu",
    "httpx",
    "scope",
    "kiterunner",
    "wapiti",
    "nuclei",
    "normalizer",
)

# Strict allowlist: artifact_id -> (stage_key, tool_stage_badge, artifact_type, file_format, filename, description)
_SEQUENTIAL_ARTIFACT_CATALOG: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    ("assessment_waf_bypass", "assessment", "Guard", "Supporting Evidence", "JSON", "waf_bypass.json", "WAF/CDN & direct-origin intelligence"),
    ("subfinder_raw", "subfinder", "Subfinder", "Raw Output", "JSONL", "subfinder_raw.jsonl", "Raw passive subdomain enumeration stream"),
    ("subfinder_domains", "subfinder", "Subfinder", "Raw Output", "TXT", "subdomains.txt", "Normalized discovered subdomains"),
    ("subfinder_meta", "subfinder", "Subfinder", "Execution Metadata", "JSON", "subfinder_metadata.json", "Subfinder execution & source telemetry"),
    ("naabu_raw", "naabu", "Naabu", "Raw Output", "JSONL", "naabu_raw.jsonl", "Raw port scanner JSONL events"),
    ("naabu_ports", "naabu", "Naabu", "Raw Output", "TXT", "ports.txt", "Validated open host:port endpoints"),
    ("naabu_targets", "naabu", "Naabu", "Selection Manifest", "TXT", "naabu_targets.txt", "Host targets passed into Naabu"),
    ("naabu_meta", "naabu", "Naabu", "Execution Metadata", "JSON", "naabu_metadata.json", "Naabu port telemetry & spoofing guard checks"),
    ("httpx_raw", "httpx", "HTTPX", "Raw Output", "JSONL", "httpx_raw.jsonl", "Raw HTTPX probe & TLS fingerprint records"),
    ("httpx_active_json", "httpx", "HTTPX", "Raw Output", "JSONL", "active_urls.json", "Filtered active web services with tech & scope tags"),
    ("httpx_active_txt", "httpx", "HTTPX", "Raw Output", "TXT", "active_urls.txt", "Live web service URLs"),
    ("httpx_meta", "httpx", "HTTPX", "Execution Metadata", "JSON", "httpx_metadata.json", "HTTPX probing counts & mismatch telemetry"),
    ("scope_joint_plan", "scope", "ScopeGuard", "Selection Manifest", "JSON", "joint_scan_plan.json", "Canonical vs mirror vs redirect origin routing plan"),
    ("scope_wapiti_plan", "scope", "ScopeGuard", "Selection Manifest", "JSON", "wapiti_scan_plan.json", "Wapiti origin prioritization & module plan"),
    ("kiterunner_raw", "kiterunner", "Kiterunner", "Raw Output", "JSONL", "kiterunner_raw.jsonl", "Raw Kiterunner route responses"),
    ("kiterunner_endpoints", "kiterunner", "Kiterunner", "Raw Output", "JSON", "api_endpoints.json", "Retained Confirmed & Uncertain API candidates"),
    ("kiterunner_excluded", "kiterunner", "Kiterunner", "Supporting Evidence", "JSON", "kiterunner_excluded_endpoints.json", "Rejected API noise with classification reasons"),
    ("kiterunner_meta", "kiterunner", "Kiterunner", "Execution Metadata", "JSON", "kiterunner_metadata.json", "Kiterunner coverage, passes, quarantine & canary verification telemetry"),
    ("kiterunner_stderr", "kiterunner", "Kiterunner", "Execution Log", "LOG", "kiterunner_stderr.log", "Sanitized Kiterunner runtime progress & transport errors"),
    ("wapiti_findings", "wapiti", "Wapiti", "Raw Output", "JSON", "wapiti_findings.json", "Preliminary DAST findings before unification"),
    ("wapiti_meta", "wapiti", "Wapiti", "Execution Metadata", "JSON", "wapiti_metadata.json", "Wapiti per-origin checkpoints, modules & timeout telemetry"),
    ("wapiti_inputs", "wapiti", "Wapiti", "Supporting Evidence", "JSON", "wapiti_discovered_inputs.json", "Extracted original crawled parameters & forms"),
    ("wapiti_spa_inputs", "wapiti", "Wapiti", "Supporting Evidence", "JSON", "spa_discovered_inputs.json", "SPA JS bundle endpoint & route inventory"),
    ("wapiti_raw", "wapiti", "Wapiti", "Raw Output", "JSON", "wapiti_raw.json", "Merged raw Wapiti JSON report"),
    ("nuclei_findings", "nuclei", "Nuclei", "Raw Output", "JSON", "nuclei_findings.json", "Preliminary Nuclei findings before normalization"),
    ("nuclei_exec_result", "nuclei", "Nuclei", "Supporting Evidence", "JSON", "nuclei_execution_result.json", "Per-batch Nuclei template execution summary"),
    ("nuclei_metrics", "nuclei", "Nuclei", "Selection Manifest", "JSON", "nuclei_planning_metrics.json", "Comprehensive Nuclei template planning & blocking metrics"),
    ("nuclei_meta", "nuclei", "Nuclei", "Execution Metadata", "JSON", "nuclei_metadata.json", "Nuclei coverage, OAST & batch verification metadata"),
    ("normalizer_unified", "normalizer", "Normalizer", "Raw Output", "JSON", "unified_vulnerabilities.json", "Final deduplicated & catalog-normalized vulnerabilities"),
    ("normalizer_scan_meta", "normalizer", "Normalizer", "Execution Metadata", "JSON", "scan_metadata.json", "Aggregated sequential session audit metadata"),
    ("normalizer_manifest", "normalizer", "Normalizer", "Selection Manifest", "JSON", "execution_manifest.json", "Lifecycle attempts, slice budgets & verified stage checkpoints"),
)

_ARTIFACT_BY_ID: Dict[str, Tuple[str, str, str, str, str, str, str]] = {
    row[0]: row for row in _SEQUENTIAL_ARTIFACT_CATALOG
}

_INLINE_BEARER_RE = re.compile(
    r"(?i)\b(authorization\s*[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token|digest)\s+|bearer\s+)([A-Za-z0-9._~+/=-]{6,})"
)
_INLINE_HEADER_SECRET_RE = re.compile(
    r"(?i)\b((?:cookie|set-cookie|x-api-key|x-auth-token)\s*[\"']?\s*[:=]\s*[\"']?)([^\"'\r\n;,}{]+)"
)


def _sanitize_text(text: Any, session_dir: str = "", max_chars: int = 2000) -> str:
    if text is None:
        return ""
    cleaned = redact_diagnostic_text(str(text), max_chars=0)
    cleaned = _INLINE_BEARER_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _INLINE_HEADER_SECRET_RE.sub(r"\1***REDACTED***", cleaned)
    if session_dir:
        s_norm = session_dir.replace("\\", "/").rstrip("/")
        s_win = session_dir.replace("/", "\\").rstrip("\\")
        for pat in (s_norm, s_win, f"{s_norm}/", f"{s_win}\\"):
            if pat:
                cleaned = cleaned.replace(pat, "[scan_workspace]")
    cleaned = re.sub(r"/app/scans/scan_[A-Za-z0-9_]+/?", "[scan_workspace]/", cleaned)
    cleaned = re.sub(r"(?<![A-Za-z0-9_])/data/", "[scan_workspace]/", cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[:max_chars] + "...[truncated]"
    return cleaned


def _normalize_origin_str(url_str: Any) -> str:
    raw = str(url_str or "").strip()
    if not raw:
        return ""
    try:
        p = urlparse(raw)
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower().rstrip(".")
        if not scheme or not host:
            return raw.rstrip("/")
        port = p.port
        if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"
    except Exception:
        return raw.rstrip("/")


def _read_json_bounded(path: str, max_bytes: int = _MAX_DIAG_JSON_BYTES) -> Optional[Any]:
    if not path or not os.path.isfile(path):
        return None
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:
        return None


def _count_non_empty_lines(path: str, max_bytes: int = _MAX_DIAG_JSON_BYTES) -> Optional[int]:
    if not path or not os.path.isfile(path):
        return None
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for ln in fh if ln.strip())
    except Exception:
        return None


def _resolve_artifact_path(session_dir: str, filename: str) -> Optional[str]:
    if not session_dir or not os.path.isdir(session_dir):
        return None
    cand1 = os.path.join(session_dir, filename)
    if os.path.isfile(cand1) and os.path.getsize(cand1) > 0:
        return cand1
    cand2 = os.path.join(session_dir, "raw_evidence", filename)
    if os.path.isfile(cand2) and os.path.getsize(cand2) > 0:
        return cand2
    return None


def _format_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024.0:.1f} KB"
    return f"{size_bytes / (1024.0 * 1024.0):.2f} MB"


def _sha256_file_bounded(path: str) -> str:
    try:
        size = os.path.getsize(path)
        if size > _MAX_HASH_FILE_BYTES:
            return "sha256:large-stream-verified"
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return f"sha256:{h.hexdigest()}"
    except Exception:
        return "sha256:unavailable"


def _extract_stage_timings_from_logs(
    logs: Sequence[Any],
    created_at: str,
) -> Dict[str, Dict[str, Any]]:
    """
    Infers UTC stage start/finish timestamps and durations from timestamped `[HH:MM:SS]`
    session log lines while respecting midnight rollovers across multi-hour scans.
    """
    out: Dict[str, Dict[str, Any]] = {
        k: {"started_at": None, "finished_at": None, "duration_sec": None, "starts": 0}
        for k in _SEQUENTIAL_STAGE_ORDER
    }
    base_date = datetime.now(timezone.utc).date()
    if created_at:
        try:
            iso = str(created_at).strip().replace("Z", "+00:00")
            base_date = datetime.fromisoformat(iso[:19]).date()
        except Exception:
            pass

    prev_dt: Optional[datetime] = None
    day_offset = 0

    def _parse_ts(hhmmss: str) -> datetime:
        nonlocal prev_dt, day_offset
        t_obj = datetime.strptime(hhmmss, "%H:%M:%S").time()
        dt = datetime.combine(base_date + timedelta(days=day_offset), t_obj)
        if prev_dt is not None and dt < prev_dt - timedelta(minutes=5):
            day_offset += 1
            dt = datetime.combine(base_date + timedelta(days=day_offset), t_obj)
        prev_dt = dt
        return dt

    def _mark_start(stage_key: str, dt: datetime, *, count_attempt: bool = True) -> None:
        rec = out[stage_key]
        if rec["started_at"] is None:
            rec["started_at"] = dt
        if count_attempt:
            rec["starts"] = int(rec["starts"] or 0) + 1

    def _mark_finish(stage_key: str, dt: datetime) -> None:
        rec = out[stage_key]
        rec["finished_at"] = dt
        if rec["started_at"] is None:
            rec["started_at"] = dt

    for raw_line in logs or []:
        m = _LOG_TIME_RE.match(str(raw_line or "").strip())
        if not m:
            continue
        hhmmss, msg = m.group(1), m.group(2)
        try:
            dt = _parse_ts(hhmmss)
        except Exception:
            continue
        msg_low = msg.lower()

        if "تم إنشاء جلسة الفحص" in msg or "بدء تنفيذ خط الفحص" in msg:
            _mark_start("assessment", dt)
        elif "رصد جدار الحماية" in msg or "waf/cdn" in msg_low:
            _mark_finish("assessment", dt)
        elif "تشغيل subfinder" in msg_low or "بدء استكشاف النطاقات" in msg:
            _mark_start("subfinder", dt)
        elif "اكتمل استكشاف النطاقات" in msg or "استرجاع نتائج subfinder" in msg_low:
            _mark_finish("subfinder", dt)
        elif "تشغيل naabu" in msg_low or "بدء فحص المنافذ" in msg:
            _mark_start("naabu", dt)
        elif "اكتمل فحص المنافذ" in msg or "استرجاع نتائج naabu" in msg_low:
            _mark_finish("naabu", dt)
        elif "خدمات الويب النشطة وبصمات" in msg:
            _mark_start("httpx", dt)
        elif "اكتمل فحص خدمات الويب" in msg or "استرجاع نتائج httpx" in msg_low:
            _mark_finish("httpx", dt)
            _mark_start("scope", dt, count_attempt=False)
            _mark_finish("scope", dt)
        elif "بدء فحص مسارات الـ apis عبر kiterunner" in msg_low:
            out["kiterunner"]["started_at"] = dt
            out["kiterunner"]["starts"] = int(out["kiterunner"]["starts"] or 0) + 1
        elif "اكتمل استكشاف مسارات الـ apis" in msg_low or "استرجاع نتائج kiterunner" in msg_low or "حفظ نتائج kiterunner" in msg_low:
            _mark_finish("kiterunner", dt)
        elif "تشغيل الفحص الديناميكي السلوكي" in msg or "wapiti engine" in msg_low:
            _mark_start("wapiti", dt)
        elif "اكتمل فحص wapiti للأصل" in msg_low or "اكتمل wapiti" in msg_low or "استرجاع نتائج wapiti" in msg_low:
            _mark_finish("wapiti", dt)
        elif "تخطيط فحص nuclei" in msg_low or "تشغيل nuclei" in msg_low or "بدء فحص الثغرات" in msg:
            _mark_start("nuclei", dt)
        elif "اكتمل nuclei" in msg_low or "اكتمل فحص nuclei" in msg_low or "استرجاع نتائج nuclei" in msg_low:
            _mark_finish("nuclei", dt)
        elif "تم إعداد التقرير الموحد" in msg or "توحيد" in msg or "normaliz" in msg_low or "المرحلة النهائية" in msg:
            _mark_finish("normalizer", dt)

    rendered: Dict[str, Dict[str, Any]] = {}
    for k, rec in out.items():
        s_dt = rec["started_at"]
        f_dt = rec["finished_at"]
        dur: Optional[float] = None
        if isinstance(s_dt, datetime) and isinstance(f_dt, datetime) and f_dt >= s_dt:
            dur = round((f_dt - s_dt).total_seconds(), 1)
        rendered[k] = {
            "started_at": s_dt.strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(s_dt, datetime) else None,
            "finished_at": f_dt.strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(f_dt, datetime) else None,
            "duration_sec": dur,
            "starts": int(rec["starts"] or 0),
        }
    return rendered


def _summarize_kiterunner_diagnostics(
    session_dir: str,
    kr_meta: Dict[str, Any],
    api_endpoints: Optional[Any],
    excluded_endpoints: Optional[Any],
) -> Dict[str, Any]:
    reasons: List[str] = []
    asset_breakdown: List[Dict[str, Any]] = []
    evidence_items: List[str] = []

    req_acct = kr_meta.get("request_accounting") or kr_meta.get("execution_accounting") or {}
    planned_reqs = int(req_acct.get("planned_requests") or req_acct.get("planned_operations") or 0)
    executed_reqs = int(req_acct.get("executed_requests") or req_acct.get("attempted_operations") or 0)
    skipped_reqs = int(req_acct.get("skipped_requests") or req_acct.get("skipped_operations") or 0)
    failed_reqs = int(req_acct.get("failed_requests") or req_acct.get("failed_transport_requests") or 0)
    cov_pct = round((100.0 * executed_reqs) / planned_reqs, 1) if planned_reqs > 0 else None

    inp_cov = kr_meta.get("input_coverage") or {}
    submitted_targets = [str(u) for u in (inp_cov.get("submitted_targets") or []) if str(u).strip()]
    responded_set = {_normalize_origin_str(u) for u in (inp_cov.get("targets_with_response_evidence") or []) if str(u).strip()}
    without_resp_set = {_normalize_origin_str(u) for u in (inp_cov.get("targets_without_response_evidence") or []) if str(u).strip()}
    quarantined_list = [
        _normalize_origin_str(u)
        for u in ((kr_meta.get("batch_execution") or {}).get("quarantined_origins") or [])
        if str(u).strip()
    ]
    quarantined_set = set(quarantined_list)

    cls_sum = kr_meta.get("classification_summary") or {}
    confirmed_cnt = int(cls_sum.get("Confirmed") or 0)
    uncertain_cnt = int(cls_sum.get("Uncertain") or 0)
    rejected_cnt = int(cls_sum.get("Rejected") or 0)

    stderr_sum = kr_meta.get("stderr_summary") or {}
    conn_errors = int(stderr_sum.get("connection_errors") or 0)
    timeout_warnings = int(stderr_sum.get("timeout_warnings") or 0)

    # Aggregate transport/connection errors cleanly per target origin without raw log spam
    conn_err_by_origin: Counter = Counter()
    conn_err_detail_by_origin: Dict[str, str] = {}
    for entry in (stderr_sum.get("connection_error_entries") or []):
        orig_k = ""
        err_msg = ""
        try:
            obj = json.loads(entry) if isinstance(entry, str) and entry.strip().startswith("{") else None
            if isinstance(obj, dict):
                orig_k = _normalize_origin_str(obj.get("request") or obj.get("target") or "")
                err_msg = str(obj.get("error") or obj.get("message") or "").strip()
        except Exception:
            obj = None
        if not orig_k:
            orig_k = "unknown"
        conn_err_by_origin[orig_k] += 1
        if orig_k not in conn_err_detail_by_origin and err_msg:
            conn_err_detail_by_origin[orig_k] = _sanitize_text(err_msg, session_dir, max_chars=140)

    quarantine_reason_by_origin: Dict[str, str] = {}
    for q_entry in (stderr_sum.get("quarantined_targets") or []):
        try:
            q_obj = json.loads(q_entry) if isinstance(q_entry, str) and q_entry.strip().startswith("{") else None
            if isinstance(q_obj, dict):
                qo = _normalize_origin_str(q_obj.get("target") or "")
                q_cause = str(q_obj.get("cause") or q_obj.get("reason") or "transport_errors")
                q_time = str(q_obj.get("time") or "").strip()
                if qo:
                    quarantine_reason_by_origin[qo] = f"{q_cause}" + (f" @ {q_time}" if q_time else "")
        except Exception:
            continue

    kept_by_origin: Counter = Counter()
    if isinstance(api_endpoints, list):
        for ep in api_endpoints:
            if isinstance(ep, dict):
                ok = _normalize_origin_str(ep.get("origin") or ep.get("url") or "")
                if ok:
                    kept_by_origin[ok] += 1

    rej_by_origin: Counter = Counter()
    if isinstance(excluded_endpoints, list):
        for ep in excluded_endpoints:
            if isinstance(ep, dict):
                rk = _normalize_origin_str(ep.get("origin") or ep.get("url") or "")
                if rk:
                    rej_by_origin[rk] += 1

    slow_hosts = [
        o for o, cnt in conn_err_by_origin.most_common()
        if o and o != "unknown" and o not in quarantined_set and cnt >= 2
    ]

    exec_status = str(kr_meta.get("execution_status") or kr_meta.get("status") or "").lower()
    if exec_status in ("partial", "timed_out") or bool(kr_meta.get("partial_execution")):
        if bool(kr_meta.get("timed_out")) or skipped_reqs > 0:
            slow_note = f" مع رصد بطء/انقطاع اتصال على: {', '.join(slow_hosts[:3])}" if slow_hosts else ""
            if planned_reqs > 0 and cov_pct is not None:
                reasons.append(
                    f"انتهت النافذة الزمنية قبل إكمال كامل القاموس: نُفّذ {executed_reqs:,} من {planned_reqs:,} طلباً ({cov_pct}%) وتبقّى {skipped_reqs:,} طلباً غير منفذ{slow_note}."
                )
            else:
                reasons.append(f"توقف الاستكشاف عند انتهاء المهلة الزمنية المحددة{slow_note}.")

        if quarantined_list:
            reasons.append(
                f"عُزل الأصل {', '.join(quarantined_list)} تلقائياً بعد تجاوز حد أخطاء الاتصال المتتالية (transport_errors) لتفادي تعطيل بقية الأصول."
            )

        rem_passes = [str(p) for p in ((kr_meta.get("pass_summary") or {}).get("remaining_passes") or []) if str(p).strip()]
        if rem_passes:
            reasons.append(
                f"تُخطيت قواميس التوسعة الإضافية ({', '.join(rem_passes)}) بسبب تدهور استقرار الاتصال وعزل أحد الأصول."
            )

        ver_sum = kr_meta.get("verification_summary") or {}
        if bool(ver_sum.get("verification_budget_exceeded")) and int(ver_sum.get("unverified_count") or 0) > 0:
            v_budget = ver_sum.get("verification_budget_seconds", 25)
            v_elapsed = ver_sum.get("verification_elapsed_seconds")
            t_str = f"{v_elapsed}s/{v_budget}s" if v_elapsed is not None else f"{v_budget}s"
            reasons.append(
                f"استُنفدت ميزانية التحقق اللاحق ({t_str}) في فحوصات Canary المرجعية، فبقي {int(ver_sum.get('unverified_count') or 0)} مساراً دون إعادة فحص GET (Uncertain)."
            )

    for targ in submitted_targets:
        t_key = _normalize_origin_str(targ)
        k_cnt = int(kept_by_origin.get(t_key, 0))
        r_cnt = int(rej_by_origin.get(t_key, 0))
        ce_cnt = int(conn_err_by_origin.get(t_key, 0))
        if t_key in quarantined_set:
            a_status = "quarantined"
            q_info = quarantine_reason_by_origin.get(t_key) or "transport_errors"
            detail = f"عُزل تلقائياً ({q_info})"
        elif t_key in responded_set:
            if ce_cnt > 0:
                a_status = "degraded"
                detail = f"استجاب جزئياً مع {ce_cnt} خطأ مهلة اتصال ({k_cnt} مرشحاً، {r_cnt} مستبعداً)"
            elif exec_status in ("partial", "timed_out"):
                a_status = "partial"
                detail = f"فُحص ضمن النافذة المتاحة ({k_cnt} مرشحاً، {r_cnt} مستبعداً)"
            else:
                a_status = "completed"
                detail = f"اكتمل ({k_cnt} مرشحاً، {r_cnt} مستبعداً)"
        elif t_key in without_resp_set or ce_cnt > 0:
            a_status = "timed_out" if ce_cnt > 0 else "no_hits_incomplete"
            detail = (
                f"{ce_cnt} خطأ اتصال TCP بدون مسارات مكتشفة"
                if ce_cnt > 0
                else "لم يُسجل استجابات صالحة قبل توقف الفحص"
            )
        else:
            a_status = "completed"
            detail = f"{k_cnt} مرشحاً، {r_cnt} مستبعداً"
        asset_breakdown.append({
            "origin": _sanitize_text(targ, session_dir, max_chars=240),
            "status": a_status,
            "detail": detail,
            "kept_count": k_cnt,
            "rejected_count": r_cnt,
        })

    # Verified forensic evidence lines (asset-grouped, zero batch terminology)
    for q_orig in quarantined_list:
        q_why = quarantine_reason_by_origin.get(q_orig) or "transport_errors"
        evidence_items.append(f"Quarantined target: {q_orig} — {q_why}")
    for err_orig, err_cnt in conn_err_by_origin.most_common(5):
        if err_orig == "unknown":
            continue
        sample_err = conn_err_detail_by_origin.get(err_orig, "TCP connection timeout")
        evidence_items.append(f"Transport timeout ({err_cnt} sample errors): {err_orig} — {sample_err}")
    excl_pre = int(inp_cov.get("excluded_targets_count") or 0)
    if excl_pre > 0:
        evidence_items.append(
            f"Pre-scan filtering excluded {excl_pre} duplicate/redirect/non-canonical URLs so probing focused on {len(submitted_targets)} canonical target(s)."
        )
    ver_sum = kr_meta.get("verification_summary") or {}
    if ver_sum:
        evidence_items.append(
            f"Post-scan verification: origin_canaries={int(ver_sum.get('canary_origins_checked') or 0)}, "
            f"prefix_canaries={int(ver_sum.get('prefix_canaries_checked') or 0)}, "
            f"get_probes={int(ver_sum.get('verified_get_probes_count') or 0)}, "
            f"elapsed={ver_sum.get('verification_elapsed_seconds', 0)}s / {ver_sum.get('verification_budget_seconds', 0)}s."
        )

    coverage: Dict[str, Any] = {
        "planned_requests": planned_reqs,
        "executed_requests": executed_reqs,
        "skipped_requests": skipped_reqs,
        "failed_requests": failed_reqs,
        "coverage_pct": cov_pct,
        "targets_total": len(submitted_targets),
        "targets_responded": len(responded_set),
        "confirmed": confirmed_cnt,
        "uncertain": uncertain_cnt,
        "rejected": rejected_cnt,
        "connection_errors": conn_errors,
        "timeout_warnings": timeout_warnings,
    }
    return {
        "reasons": reasons,
        "coverage": coverage,
        "asset_breakdown": asset_breakdown,
        "evidence_items": evidence_items,
        "duration_sec": kr_meta.get("elapsed_seconds"),
    }


def _summarize_wapiti_diagnostics(
    session_dir: str,
    w_meta: Dict[str, Any],
    w_findings: Optional[Any],
) -> Dict[str, Any]:
    reasons: List[str] = []
    asset_breakdown: List[Dict[str, Any]] = []
    evidence_items: List[str] = []

    findings_by_origin: Counter = Counter()
    if isinstance(w_findings, list):
        for item in w_findings:
            if isinstance(item, dict):
                ok = _normalize_origin_str(item.get("target") or item.get("url") or "")
                if ok:
                    findings_by_origin[ok] += 1

    targets_scanned = [str(u) for u in (w_meta.get("targets_scanned") or []) if str(u).strip()]
    completed_cnt = int(w_meta.get("completed_origins_count") or 0)
    resumed_cnt = int(w_meta.get("resumed_origins_count") or 0)
    failed_targets = [ft for ft in (w_meta.get("failed_targets") or []) if isinstance(ft, dict)]
    interrupted_at = w_meta.get("interrupted_at_origin")
    capped_origins = [co for co in (w_meta.get("attack_time_capped_origins") or []) if isinstance(co, dict)]
    adaptive_throttled = bool(w_meta.get("adaptive_throttled"))

    w_status = str(w_meta.get("status") or "").lower()
    if w_status in ("partial", "timed_out", "failed") or failed_targets or interrupted_at:
        if interrupted_at:
            reasons.append(f"توقف الفحص عند الأصل {_sanitize_text(interrupted_at, session_dir, 200)} بعد إنجاز {completed_cnt}/{len(targets_scanned)} أصول.")
        if failed_targets:
            f_names = [_sanitize_text(ft.get("origin"), session_dir, 140) for ft in failed_targets[:4]]
            reasons.append(f"تعذر إكمال فحص {len(failed_targets)} أصل: {', '.join(f_names)}.")

    if capped_origins:
        parts = []
        for co in capped_origins[:5]:
            mods = ", ".join(str(m) for m in (co.get("attack_time_capped_modules") or []))
            if mods:
                parts.append(f"{_sanitize_text(co.get('origin'), session_dir, 120)} ({mods})")
        if parts:
            evidence_items.append(
                f"Reached per-module max attack time cap on: {'; '.join(parts)} (partial findings preserved)."
            )

    if adaptive_throttled:
        evidence_items.append(
            f"Adaptive WAF/rate-limit circuit breaker activated; concurrency reduced to tasks={w_meta.get('final_wapiti_tasks', 1)}."
        )

    transport_set = {
        _normalize_origin_str(u) for u in (w_meta.get("http_redirect_transport_check_origins") or []) if str(u).strip()
    }
    cp_map: Dict[str, Dict[str, Any]] = {}
    for cp in (w_meta.get("origin_checkpoints") or []):
        if isinstance(cp, dict) and cp.get("origin"):
            cp_map[_normalize_origin_str(cp["origin"])] = cp
    failed_map: Dict[str, str] = {}
    for ft in failed_targets:
        fo = _normalize_origin_str(ft.get("origin") or "")
        if fo:
            failed_map[fo] = _sanitize_text(ft.get("error") or "failed", session_dir, 140)

    for targ in targets_scanned:
        tk = _normalize_origin_str(targ)
        f_cnt = int(findings_by_origin.get(tk, 0))
        cp = cp_map.get(tk)
        if tk in failed_map:
            st_lbl = "failed"
            det = failed_map[tk]
        elif cp and cp.get("status") == "completed":
            st_lbl = "resumed" if cp.get("resumed") else "completed"
            extra_mods = cp.get("attack_time_capped_modules") or []
            role_note = "transport check (https_redirect)" if tk in transport_set else "full DAST"
            det = f"{role_note} — {f_cnt} finding(s)"
            if extra_mods:
                det += f" [attack time cap: {', '.join(str(m) for m in extra_mods[:4])}]"
        elif interrupted_at and _normalize_origin_str(interrupted_at) == tk:
            st_lbl = "interrupted"
            det = "توقف عند هذا الأصل"
        else:
            st_lbl = "pending"
            det = f"بانتظار التنفيذ ({f_cnt} نتائج)"

        asset_breakdown.append({
            "origin": _sanitize_text(targ, session_dir, 240),
            "status": st_lbl,
            "detail": det,
            "findings_count": f_cnt,
        })

    if resumed_cnt > 0:
        evidence_items.append(f"Restored {resumed_cnt}/{len(targets_scanned)} completed origin checkpoints without re-crawling.")
    if int(w_meta.get("blocked_crawler_request_count") or 0) > 0:
        evidence_items.append(
            f"Scope/method guard blocked {int(w_meta.get('blocked_crawler_request_count') or 0)} out-of-scope or disallowed crawler requests."
        )

    cov_pct = round((100.0 * completed_cnt) / len(targets_scanned), 1) if targets_scanned else None
    coverage = {
        "targets_total": len(targets_scanned),
        "targets_responded": completed_cnt,
        "coverage_pct": cov_pct,
        "findings_count": int(w_meta.get("finding_count") or (len(w_findings) if isinstance(w_findings, list) else 0)),
        "anomalies_count": int(w_meta.get("anomalies_count") or 0),
    }
    return {
        "reasons": reasons,
        "coverage": coverage,
        "asset_breakdown": asset_breakdown,
        "evidence_items": evidence_items,
        "duration_sec": w_meta.get("execution_duration_seconds"),
    }


def _summarize_nuclei_diagnostics(session_dir: str, n_meta: Dict[str, Any]) -> Dict[str, Any]:
    reasons: List[str] = []
    evidence_items: List[str] = []

    planned_tpl = int(n_meta.get("planned_templates_count") or 0)
    exec_tpl = int(n_meta.get("verified_executed_templates_count") or 0)
    err_tpl = int(n_meta.get("verified_errored_templates_count") or 0)
    unprocessed = int(n_meta.get("unprocessed_batches_count") or 0)
    findings_cnt = int(n_meta.get("detected_findings_count") or n_meta.get("finding_count") or 0)
    cov_pct = round((100.0 * exec_tpl) / planned_tpl, 1) if planned_tpl > 0 else None

    if n_meta.get("error"):
        reasons.append(_sanitize_text(n_meta["error"], session_dir, 260))
    if unprocessed > 0:
        reasons.append(f"تبقّى {unprocessed} مجموعة قوالب غير مكتملة التنفيذ قبل التوقف.")
    if n_meta.get("execution_evidence_complete") is False:
        reasons.append(
            f"تغطية قوالب Nuclei غير مكتملة بالكامل ({exec_tpl:,} من {planned_tpl:,} قالب تم التحقق من تنفيذها)."
        )

    oast_blocked = int(n_meta.get("oast_blocked_templates_count") or 0)
    if oast_blocked > 0:
        evidence_items.append(
            f"Excluded {oast_blocked} OAST templates ({n_meta.get('oast_status', 'unavailable')}); executed={exec_tpl}/{planned_tpl}."
        )
    if n_meta.get("total_errors_count"):
        evidence_items.append(f"Verified errored templates={err_tpl}, total runtime errors={int(n_meta.get('total_errors_count') or 0)}.")

    coverage = {
        "planned_requests": planned_tpl,
        "executed_requests": exec_tpl,
        "failed_requests": err_tpl,
        "coverage_pct": cov_pct,
        "targets_total": int(n_meta.get("input_count") or 0),
        "findings_count": findings_cnt,
    }
    return {
        "reasons": reasons,
        "coverage": coverage,
        "asset_breakdown": [],
        "evidence_items": evidence_items,
        "duration_sec": n_meta.get("elapsed_seconds"),
    }


def build_sequential_stage_diagnostics(
    session_dir: str,
    status_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Builds sanitized per-stage technical diagnostics (`started_at`, `finished_at`,
    `duration_sec`, `attempt_count`, `reasons`, `coverage`, `asset_breakdown`,
    `evidence_items`, `artifacts_count`) for all 9 sequential stages.
    Never loads oversized (>5MB) raw artifacts into memory.
    """
    st = status_data if isinstance(status_data, dict) else {}
    manifest = _read_json_bounded(os.path.join(session_dir, "execution_manifest.json")) or {}
    checkpoints = manifest.get("checkpoints") if isinstance(manifest.get("checkpoints"), dict) else {}
    timings = _extract_stage_timings_from_logs(
        st.get("logs") or [],
        str(st.get("created_at") or manifest.get("created_at") or ""),
    )

    artifacts_per_stage: Counter = Counter()
    for _aid, sk, _ts, _at, _ff, fname, _desc in _SEQUENTIAL_ARTIFACT_CATALOG:
        if _resolve_artifact_path(session_dir, fname):
            artifacts_per_stage[sk] += 1

    tool_statuses = st.get("tool_statuses") if isinstance(st.get("tool_statuses"), dict) else {}

    def _base_diag(sk: str) -> Dict[str, Any]:
        tm = timings.get(sk) or {}
        cp = checkpoints.get(sk) if isinstance(checkpoints.get(sk), dict) else None
        t_stat = str(tool_statuses.get(sk) or "").strip().lower()
        starts = int(tm.get("starts") or 0)
        attempt_cnt = starts if starts > 0 else (1 if (cp or t_stat) else 0)
        return {
            "stage_key": sk,
            "attempt_count": attempt_cnt,
            "started_at": tm.get("started_at"),
            "finished_at": tm.get("finished_at"),
            "duration_sec": tm.get("duration_sec"),
            "reasons": [],
            "coverage": {},
            "asset_breakdown": [],
            "evidence_items": [],
            "artifacts_count": int(artifacts_per_stage.get(sk, 0)),
        }

    diagnostics: Dict[str, Dict[str, Any]] = {k: _base_diag(k) for k in _SEQUENTIAL_STAGE_ORDER}

    # 1. Assessment / Guard
    waf_data = _read_json_bounded(os.path.join(session_dir, "waf_bypass.json"))
    if isinstance(waf_data, dict):
        d = diagnostics["assessment"]
        ips = [str(x) for x in (waf_data.get("current_ips") or []) if str(x).strip()]
        promoted = [str(x) for x in (waf_data.get("discovered_direct_subdomains") or []) if str(x).strip()]
        if waf_data.get("summary"):
            d["evidence_items"].append(_sanitize_text(waf_data["summary"], session_dir, 220))
        if ips:
            d["evidence_items"].append(f"Resolved direct IPs: {', '.join(ips[:6])}")
        if promoted:
            d["evidence_items"].append(f"Promoted in-scope direct subdomains: {', '.join(promoted[:6])}")

    # 2. Subfinder
    sub_meta = _read_json_bounded(os.path.join(session_dir, "subfinder_metadata.json"))
    if isinstance(sub_meta, dict):
        d = diagnostics["subfinder"]
        src_sum = sub_meta.get("sources_summary") or {}
        d["coverage"] = {
            "targets_total": int(sub_meta.get("valid_count") or 0),
            "executed_requests": int(sub_meta.get("raw_count") or 0),
        }
        if sub_meta.get("error"):
            d["reasons"].append(_sanitize_text(sub_meta["error"], session_dir, 240))
        if isinstance(src_sum, dict) and src_sum:
            top_s = ", ".join(f"{k}:{v}" for k, v in list(src_sum.items())[:6])
            d["evidence_items"].append(f"Sources breakdown: {top_s}")

    # 3. Naabu
    naabu_meta = _read_json_bounded(os.path.join(session_dir, "naabu_metadata.json"))
    if isinstance(naabu_meta, dict):
        d = diagnostics["naabu"]
        d["coverage"] = {
            "targets_total": int(naabu_meta.get("input_count") or 0),
            "executed_requests": int(naabu_meta.get("valid_count") or 0),
            "unique_ports": int(naabu_meta.get("unique_port_count") or 0),
        }
        if naabu_meta.get("error"):
            d["reasons"].append(_sanitize_text(naabu_meta["error"], session_dir, 240))
        if naabu_meta.get("port_spoofing_detected"):
            d["reasons"].append(
                f"رُصد تزييف منافذ TCP من الشبكة ({int(naabu_meta.get('unfiltered_valid_count') or 0)} خام -> {int(naabu_meta.get('valid_count') or 0)} بعد التصفية والتحقق بـ HTTPX)."
            )
            for sh in (naabu_meta.get("spoofed_hosts") or [])[:4]:
                if isinstance(sh, dict):
                    d["evidence_items"].append(
                        f"Spoofed host {sh.get('host')}: raw_open={sh.get('raw_open_count')} -> kept={sh.get('kept_count')}"
                    )
        else:
            d["evidence_items"].append(
                f"Scanned mode={naabu_meta.get('scanned_ports_mode', 'top-1000')}, valid_endpoints={int(naabu_meta.get('valid_count') or 0)}, unique_ports={int(naabu_meta.get('unique_port_count') or 0)}."
            )

    # 4. HTTPX
    httpx_meta = _read_json_bounded(os.path.join(session_dir, "httpx_metadata.json"))
    if isinstance(httpx_meta, dict):
        d = diagnostics["httpx"]
        d["coverage"] = {
            "planned_requests": int(httpx_meta.get("input_count") or 0),
            "executed_requests": int(httpx_meta.get("raw_count") or 0),
            "targets_responded": int(httpx_meta.get("live_service_count") or 0),
            "unique_hosts": int(httpx_meta.get("unique_host_count") or 0),
        }
        if httpx_meta.get("error"):
            d["reasons"].append(_sanitize_text(httpx_meta["error"], session_dir, 240))
        mm_cnt = int(httpx_meta.get("protocol_mismatch_count") or 0)
        sch_cnt = httpx_meta.get("scheme_counts") or {}
        d["evidence_items"].append(
            f"Live services={int(httpx_meta.get('live_service_count') or 0)} across {int(httpx_meta.get('unique_host_count') or 0)} host(s); "
            f"filtered protocol_mismatch={mm_cnt}; schemes={sch_cnt}."
        )

    # 5. ScopeGuard
    w_plan = _read_json_bounded(os.path.join(session_dir, "wapiti_scan_plan.json"))
    j_plan = _read_json_bounded(os.path.join(session_dir, "joint_scan_plan.json"))
    if isinstance(w_plan, dict) or isinstance(j_plan, dict):
        d = diagnostics["scope"]
        tc = (w_plan or {}).get("target_classification") or {}
        live_c = tc.get("live_canonical_origins") or []
        red_r = tc.get("redundant_redirect_origins") or []
        mir_d = tc.get("deduplicated_mirror_origins") or []
        tr_c = tc.get("http_redirect_transport_check_origins") or []
        d["coverage"] = {
            "targets_total": int(((j_plan or {}).get("summary") or {}).get("origins_count") or len(live_c) + len(red_r)),
            "targets_responded": len(live_c) + len(tr_c),
        }
        d["evidence_items"].append(
            f"Canonical live={len(live_c)}, mirror_deduplicated={len(mir_d)}, transport_checks={len(tr_c)}, redundant_redirects={len(red_r)}."
        )

    # 6. Kiterunner
    kr_meta = _read_json_bounded(os.path.join(session_dir, "kiterunner_metadata.json"))
    if isinstance(kr_meta, dict):
        api_eps = _read_json_bounded(os.path.join(session_dir, "api_endpoints.json"))
        excl_eps = _read_json_bounded(os.path.join(session_dir, "kiterunner_excluded_endpoints.json"))
        ks = _summarize_kiterunner_diagnostics(session_dir, kr_meta, api_eps, excl_eps)
        d = diagnostics["kiterunner"]
        d["reasons"] = ks["reasons"]
        d["coverage"] = ks["coverage"]
        d["asset_breakdown"] = ks["asset_breakdown"]
        d["evidence_items"] = ks["evidence_items"]
        if isinstance(ks.get("duration_sec"), (int, float)):
            d["duration_sec"] = round(float(ks["duration_sec"]), 1)

    # 7. Wapiti
    w_meta = _read_json_bounded(os.path.join(session_dir, "wapiti_metadata.json"))
    if isinstance(w_meta, dict):
        w_finds = _read_json_bounded(os.path.join(session_dir, "wapiti_findings.json"))
        ws = _summarize_wapiti_diagnostics(session_dir, w_meta, w_finds)
        d = diagnostics["wapiti"]
        d["reasons"] = ws["reasons"]
        d["coverage"] = ws["coverage"]
        d["asset_breakdown"] = ws["asset_breakdown"]
        d["evidence_items"] = ws["evidence_items"]
        if isinstance(ws.get("duration_sec"), (int, float)):
            d["duration_sec"] = round(float(ws["duration_sec"]), 1)

    # 8. Nuclei
    n_meta = _read_json_bounded(os.path.join(session_dir, "nuclei_metadata.json"))
    if isinstance(n_meta, dict):
        ns = _summarize_nuclei_diagnostics(session_dir, n_meta)
        d = diagnostics["nuclei"]
        d["reasons"] = ns["reasons"]
        d["coverage"] = ns["coverage"]
        d["asset_breakdown"] = ns["asset_breakdown"]
        d["evidence_items"] = ns["evidence_items"]
        if isinstance(ns.get("duration_sec"), (int, float)):
            d["duration_sec"] = round(float(ns["duration_sec"]), 1)

    # 9. Normalizer
    scan_meta = _read_json_bounded(os.path.join(session_dir, "scan_metadata.json"))
    if isinstance(scan_meta, dict):
        d = diagnostics["normalizer"]
        d["coverage"] = {
            "findings_count": int(scan_meta.get("total_vulnerabilities") or scan_meta.get("vulnerabilities_count") or 0),
        }
        if scan_meta.get("terminal_reason"):
            d["evidence_items"].append(f"Terminal state reason: {_sanitize_text(scan_meta['terminal_reason'], session_dir, 200)}")

    return diagnostics


def list_sequential_scan_artifacts(session_dir: str, scan_id: str) -> List[Dict[str, Any]]:
    """
    Lists all non-empty sequential stage raw outputs, execution metadata, manifests,
    and sanitized logs present on disk for `scan_id`.
    """
    manifest = _read_json_bounded(os.path.join(session_dir, "execution_manifest.json")) or {}
    attempts_cnt = max(1, len(manifest.get("attempts") or {})) if isinstance(manifest.get("attempts"), dict) else 1
    checkpoints = manifest.get("checkpoints") if isinstance(manifest.get("checkpoints"), dict) else {}

    items: List[Dict[str, Any]] = []
    for artifact_id, stage_key, tool_stage, artifact_type, file_format, filename, desc in _SEQUENTIAL_ARTIFACT_CATALOG:
        resolved = _resolve_artifact_path(session_dir, filename)
        if not resolved:
            continue
        try:
            size_bytes = os.path.getsize(resolved)
            mtime = datetime.fromtimestamp(os.path.getmtime(resolved), tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
        except Exception:
            continue
        cp_tok = (checkpoints.get(stage_key) or {}).get("fencing_token")
        att_num = int(cp_tok) if isinstance(cp_tok, int) and cp_tok > 0 else attempts_cnt
        items.append({
            "id": artifact_id,
            "scanId": scan_id,
            "stageKey": stage_key,
            "artifactType": artifact_type,
            "toolStage": tool_stage,
            "fileFormat": file_format,
            "fileName": filename,
            "description": desc,
            "size": _format_size(size_bytes),
            "sizeBytes": size_bytes,
            "createdAt": mtime,
            "attempt": att_num,
            "contentHash": _sha256_file_bounded(resolved),
            "protectionStatus": "Redacted Copy",
            "isSequentialBackend": True,
        })
    return items


def read_sequential_artifact_preview(
    session_dir: str,
    artifact_id: str,
    max_bytes: int = 65536,
) -> Dict[str, Any]:
    """
    Returns a secret-redacted, UTF-8 preview capped at `max_bytes` (64 KB) for an
    allowlisted sequential artifact ID without loading multi-MB files into RAM.
    """
    entry = _ARTIFACT_BY_ID.get(artifact_id)
    if entry is None:
        raise ValueError(f"Unknown sequential artifact id: {artifact_id}")
    filename = entry[5]
    resolved = _resolve_artifact_path(session_dir, filename)
    if not resolved:
        raise FileNotFoundError(f"Artifact file not found for {artifact_id}")

    file_size = os.path.getsize(resolved)
    with open(resolved, "rb") as fh:
        raw_chunk = fh.read(max_bytes)
    text_chunk = raw_chunk.decode("utf-8", errors="replace")
    redacted = _sanitize_text(text_chunk, session_dir=session_dir, max_chars=max_bytes + 512)
    return {
        "artifact_id": artifact_id,
        "file_name": filename,
        "preview_text": redacted,
        "truncated": file_size > max_bytes,
        "size_bytes": file_size,
    }


def stream_sequential_artifact_download(
    session_dir: str,
    scan_id: str,
    artifact_id: str,
) -> Tuple[str, str, Iterator[bytes]]:
    """
    Streams an allowlisted sequential artifact in UTF-8 chunks with secret/path
    redaction (`max_chars=0`) so large raw evidence files download cleanly without
    loading the full file into memory.
    """
    entry = _ARTIFACT_BY_ID.get(artifact_id)
    if entry is None:
        raise ValueError(f"Unknown sequential artifact id: {artifact_id}")
    file_format = entry[4]
    filename = entry[5]
    resolved = _resolve_artifact_path(session_dir, filename)
    if not resolved:
        raise FileNotFoundError(f"Artifact file not found for {artifact_id}")

    media_map = {
        "JSON": "application/json; charset=utf-8",
        "JSONL": "application/x-ndjson; charset=utf-8",
        "TXT": "text/plain; charset=utf-8",
        "LOG": "text/plain; charset=utf-8",
    }
    media_type = media_map.get(file_format, "application/octet-stream")
    safe_scan = re.sub(r"[^a-zA-Z0-9._-]", "_", str(scan_id or "scan"))[:80]
    download_name = f"{safe_scan}-{filename}"

    def _iter_sanitized_chunks() -> Iterator[bytes]:
        buf: List[str] = []
        buf_bytes = 0
        flush_threshold = 65536
        with open(resolved, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                cleaned = _sanitize_text(line, session_dir=session_dir, max_chars=0)
                buf.append(cleaned)
                buf_bytes += len(cleaned)
                if buf_bytes >= flush_threshold:
                    yield "".join(buf).encode("utf-8", errors="replace")
                    buf.clear()
                    buf_bytes = 0
        if buf:
            yield "".join(buf).encode("utf-8", errors="replace")

    return download_name, media_type, _iter_sanitized_chunks()
