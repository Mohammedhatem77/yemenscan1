"""
Pure, zero-DB scan data normalization helpers shared by live_runtime and offline tests.

Specifically guarantees:
- Real technology extraction from `Assets.tech_stack` JSONB without leaking metadata keys.
- Accurate scanner tool attribution (Wapiti, Nuclei, HTTPX, Kiterunner, Naabu, Subfinder, Origin Recon).
- Dict-safe and string-safe HTTP(S) reference URL extraction.
"""

from __future__ import annotations

from typing import Any, List, Literal, Optional, Sequence, Tuple

_VALID_TOOL_NAMES: Tuple[str, ...] = (
    "origin_recon",
    "subfinder",
    "naabu",
    "httpx",
    "kiterunner",
    "nuclei",
    "wapiti",
)

_TECH_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "title",
        "webserver",
        "tech",
        "technologies",
        "detected_technologies",
        "status_code",
        "content_length",
        "content_type",
        "cpe",
        "scope_tag",
        "is_third_party",
        "provider",
        "hosting_type",
        "cname",
        "asn",
        "cdn",
        "cdn_name",
        "has_redirect",
        "redirect_type",
        "redirect_url",
        "scope_badge",
        "path",
        "is_swagger_or_doc",
        "is_auth_endpoint",
        "is_actuator",
        "type",
        "headers",
        "raw",
        "metadata",
    }
)


def _extract_tech_and_webserver(raw_tech: Any) -> Tuple[Tuple[str, ...], Optional[str], bool]:
    """
    Extracts actual technology names and webserver banner from `Assets.tech_stack` JSONB
    (as written by `db_service.py` for HTTPX / Kiterunner) WITHOUT ever emitting metadata
    dictionary field names (such as 'title', 'status_code', 'scope_tag', 'content_length').
    """
    if not raw_tech:
        return (), None, False

    techs: List[str] = []
    webserver: Optional[str] = None
    is_swagger = False

    def _add_tech(val: Any) -> None:
        if not isinstance(val, str):
            return
        cleaned = val.strip()
        if not cleaned or len(cleaned) > 120:
            return
        if cleaned.lower() in _TECH_METADATA_KEYS:
            return
        if cleaned not in techs:
            techs.append(cleaned)

    if isinstance(raw_tech, list):
        for item in raw_tech:
            if isinstance(item, str):
                _add_tech(item)
            elif isinstance(item, dict):
                _add_tech(item.get("name") or item.get("technology") or item.get("product"))
    elif isinstance(raw_tech, dict):
        ws_raw = raw_tech.get("webserver") or raw_tech.get("server")
        if isinstance(ws_raw, str) and ws_raw.strip():
            webserver = ws_raw.strip()[:120]
        if raw_tech.get("is_swagger_or_doc") is True:
            is_swagger = True
        for list_key in ("tech", "technologies", "detected_technologies", "frameworks", "cms"):
            val = raw_tech.get(list_key)
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        _add_tech(item)
                    elif isinstance(item, dict):
                        _add_tech(item.get("name") or item.get("technology") or item.get("product"))
            elif isinstance(val, str):
                _add_tech(val)
        cdn_name = raw_tech.get("cdn_name")
        if isinstance(cdn_name, str) and cdn_name.strip():
            _add_tech(cdn_name)
        if webserver:
            _add_tech(webserver)
    elif isinstance(raw_tech, str) and raw_tech.strip():
        _add_tech(raw_tech)

    return tuple(techs[:30]), webserver, is_swagger


def _safe_parse_tech_stack(raw_tech: Any) -> Tuple[str, ...]:
    return _extract_tech_and_webserver(raw_tech)[0]


def _normalize_tool_name(raw_tool: Optional[str]) -> Optional[str]:
    """Maps scanner tool labels (e.g. 'Wapiti', 'wapiti_web', 'Nuclei v3') to canonical tool_name."""
    if not raw_tool or not isinstance(raw_tool, str):
        return None
    tl = raw_tool.strip().lower()
    if not tl:
        return None
    if tl in _VALID_TOOL_NAMES:
        return tl
    if "wapiti" in tl:
        return "wapiti"
    if "nuclei" in tl:
        return "nuclei"
    if "httpx" in tl:
        return "httpx"
    if "kiterunner" in tl or tl == "kr":
        return "kiterunner"
    if "naabu" in tl:
        return "naabu"
    if "subfinder" in tl:
        return "subfinder"
    if "origin" in tl:
        return "origin_recon"
    return None


def _resolve_live_scan_mode_and_tool(
    scan_id: str,
    stats_summary: Any = None,
) -> Tuple[Literal["sequential", "independent"], Optional[str]]:
    """
    Deterministically classifies a live ScanSessions row as 'sequential' or 'independent'
    and resolves the canonical standalone tool name when running in independent mode.
    Matches main.py / core/tasks.py / core/standalone_nuclei_service.py metadata conventions.
    """
    summary_dict = stats_summary if isinstance(stats_summary, dict) else {}
    exec_spec = summary_dict.get("_exec_spec") if isinstance(summary_dict.get("_exec_spec"), dict) else {}

    raw_mode = str(exec_spec.get("mode") or summary_dict.get("session_type") or "").strip().lower()
    scan_id_low = str(scan_id or "").strip().lower()

    is_independent = (
        raw_mode in ("standalone", "independent")
        or scan_id_low.startswith(("standalone_", "indep_", "tool_"))
    )
    if not is_independent:
        return "sequential", None

    raw_tool = exec_spec.get("tool") or summary_dict.get("tool")
    if not raw_tool and scan_id_low.startswith(("standalone_", "indep_", "tool_")):
        parts = scan_id_low.split("_")
        if len(parts) >= 2 and parts[1]:
            raw_tool = parts[1]
    normalized_tool = _normalize_tool_name(str(raw_tool)) if raw_tool else None
    return "independent", normalized_tool


def _safe_http_urls(links: Sequence[Any]) -> Tuple[str, ...]:
    out: List[str] = []
    for item in links:
        if isinstance(item, dict):
            u = str(item.get("url") or item.get("href") or item.get("link") or "").strip()
        else:
            u = str(item or "").strip()
        if u.startswith(("https://", "http://")) and len(u) <= 1024 and u not in out:
            out.append(u)
        if len(out) >= 12:
            break
    return tuple(out)


__all__ = [
    "_VALID_TOOL_NAMES",
    "_TECH_METADATA_KEYS",
    "_extract_tech_and_webserver",
    "_safe_parse_tech_stack",
    "_normalize_tool_name",
    "_resolve_live_scan_mode_and_tool",
    "_safe_http_urls",
]
