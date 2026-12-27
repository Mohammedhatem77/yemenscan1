"""
YemScan — Task 02 (FIX-01): Authorized Isolated HTTP Fetch Helper.

Separates read-only HTTP GET transport from OpenAPI discovery & parsing logic so that:
  1. Local laboratory origins NEVER attempt direct HTTP calls from the Worker process
     (Worker isolation from `yemenscan_lab_net` is strictly preserved) and instead
     execute through an ephemeral container attached to the verified `Internal=True`
     lab Docker network (`verify_lab_network_isolation` + `run_docker_tool`).
  2. Public authorized origins enforce Scope Guard & SSRF checks and record
     explicit operational errors instead of swallowing exceptions silently.
  3. All network, DNS, TLS, proxy, timeout, and policy denial errors are mapped
     via `core.runtime_diagnostics.classify_operational_error`.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from core.runner import (
    check_active_lifecycle,
    is_lifecycle_abort_exception,
    report_lifecycle_liveness,
)
from core.runtime_diagnostics import (
    OperationalErrorCategory,
    classify_operational_error,
    redact_diagnostic_text,
)
from core.target_validator import (
    is_host_authorized_for_session_assets,
    is_safe_host_or_ip,
    verify_lab_network_isolation,
)

logger = logging.getLogger("yemenscan.authorized_http_helper")

_BLOCKED_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "fd00:ec2::254",
})

_DEFAULT_HEADERS: Dict[str, str] = {
    "User-Agent": "YemScan-OpenAPI-Check/1.0",
    "Accept": "application/json, text/yaml, application/javascript, text/html",
}


@dataclass
class HelperFetchResult:
    url: str
    ok: bool
    status_code: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    transport: str = "unknown"
    error_category: Optional[str] = None
    error_reason: Optional[str] = None
    detail: Optional[str] = None

    def to_tuple(self) -> Optional[Tuple[int, Dict[str, str], str]]:
        if not self.ok or self.status_code is None:
            return None
        return int(self.status_code), dict(self.headers), str(self.body or "")


_DOCKER_LAB_HELPER_GET_PY = r'''
import json, ssl, sys, urllib.error, urllib.request
from urllib.parse import urlsplit

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
allowed_hosts = {str(h).strip().lower().rstrip(".") for h in (cfg.get("authorized_hosts") or []) if str(h).strip()}
allowed_ports = {int(p) for p in (cfg.get("authorized_ports") or [])}
blocked_meta = {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"}
verify_ssl = bool(cfg.get("verify_ssl", False))
req_timeout = float(cfg.get("timeout", 5.0) or 5.0)
max_bytes = int(cfg.get("max_body_bytes", 2097152) or 2097152)

ssl_ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl_ctx),
    NoRedir(),
)

def allowed_target(u):
    p = urlsplit(u)
    h = (p.hostname or "").strip().lower().rstrip(".")
    sch = (p.scheme or "").lower()
    port = p.port or (443 if sch == "https" else 80)
    if sch not in ("http", "https") or not h or h in blocked_meta:
        return False, "invalid_or_blocked_target"
    if allowed_hosts and h not in allowed_hosts and not any(
        h.endswith("." + ah) for ah in allowed_hosts if not any(c.isdigit() for c in ah.replace(".", ""))
    ):
        return False, "outside_session_authorized_hosts"
    if allowed_ports and port not in allowed_ports:
        return False, "outside_session_authorized_ports"
    return True, None

def fetch_one(u):
    ok_t, reason = allowed_target(u)
    if not ok_t:
        return {"url": u, "ok": False, "error_type": "PolicyRefusal", "error_message": reason}
    req = urllib.request.Request(
        u,
        method="GET",
        headers={
            "User-Agent": "YemScan-OpenAPI-Check/1.0",
            "Accept": "application/json, text/yaml, application/javascript, text/html",
        },
    )
    try:
        with opener.open(req, timeout=req_timeout) as resp:
            sc = int(getattr(resp, "status", None) or resp.getcode())
            hdrs = {str(k).lower(): str(v) for k, v in (resp.headers.items() if resp.headers else ())}
            raw = resp.read(max_bytes) or b""
            return {"url": u, "ok": True, "status_code": sc, "headers": hdrs, "body": raw.decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as he:
        hdrs = {str(k).lower(): str(v) for k, v in (he.headers.items() if he.headers else ())}
        try:
            raw = he.read(max_bytes) or b""
        except Exception:
            raw = b""
        return {"url": u, "ok": True, "status_code": int(he.code), "headers": hdrs, "body": raw.decode("utf-8", errors="replace")}
    except Exception as exc:
        inner = getattr(exc, "reason", None)
        etype = type(inner).__name__ if inner is not None else type(exc).__name__
        emsg = str(inner if inner is not None else exc)
        return {"url": u, "ok": False, "error_type": etype, "error_message": emsg[:400]}

for u in (cfg.get("urls") or []):
    print(json.dumps(fetch_one(u), ensure_ascii=False))
'''


def _default_direct_http_get(
    url: str,
    timeout: float = 5.0,
    verify_ssl: bool = False,
    max_body_bytes: int = 2097152,
) -> Optional[Tuple[int, Dict[str, str], str]]:
    cap = max(1024, min(4194304, int(max_body_bytes or 2097152)))
    resp = requests.get(
        url,
        timeout=timeout,
        verify=verify_ssl,
        allow_redirects=False,
        headers=_DEFAULT_HEADERS,
        stream=True,
    )
    try:
        hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        chunks: List[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                break
            remaining = cap - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        enc = resp.encoding or "utf-8"
        return int(resp.status_code), hdrs, raw.decode(enc, errors="replace")
    finally:
        resp.close()


class AuthorizedHttpFetcher:
    """
    Executes read-only same-origin HTTP GET fetches strictly within the
    target's authorized connectivity context (`isolated_lab_docker` for
    Docker-isolated lab networks; `direct_authorized_public` or loopback test
    transport otherwise). Never bridges Worker onto `yemenscan_lab_net`.
    """

    def __init__(
        self,
        *,
        origin: str,
        authorized_scopes: Sequence[str] = (),
        allow_loopback_for_tests: bool = False,
        target_domain: str = "",
        session_dir: Optional[str] = None,
        exec_ctx: Optional[Dict[str, Any]] = None,
        verify_ssl: bool = False,
        timeout: float = 5.0,
        scan_id: Optional[str] = None,
        custom_http_get_fn: Optional[Callable[[str, float, bool], Optional[Tuple[int, Dict[str, str], str]]]] = None,
        max_body_bytes: int = 2097152,
    ) -> None:
        self.origin = (origin or "").strip().rstrip("/")
        self.authorized_scopes = [str(s).strip() for s in authorized_scopes if str(s).strip()]
        self.allow_loopback_for_tests = bool(allow_loopback_for_tests)
        self.target_domain = target_domain
        self.session_dir = session_dir
        self.exec_ctx = dict(exec_ctx or {})
        self.verify_ssl = bool(verify_ssl)
        self.timeout = max(1.0, float(timeout or 5.0))
        self.scan_id = scan_id
        self.custom_http_get_fn = custom_http_get_fn
        self.max_body_bytes = max(1024, min(4194304, int(max_body_bytes or 2097152)))
        self._cache: Dict[str, HelperFetchResult] = {}

        sp = urlsplit(self.origin)
        self.origin_host = (sp.hostname or "").strip().lower().rstrip(".")
        self.origin_scheme = (sp.scheme or "http").lower()
        self.origin_port = sp.port or (443 if self.origin_scheme == "https" else 80)

        self.auth_mode = str(self.exec_ctx.get("authorization_mode") or "public").strip().lower()
        self.network_mode = (str(self.exec_ctx.get("network_mode") or "").strip() or None)
        self.egress_controller_active = False

        scopes = list(self.authorized_scopes) or ([self.origin_host] if self.origin_host else [])
        self.origin_authorized = False
        self.auth_block_reason: Optional[str] = None
        if not self.origin or not self.origin_host or self.origin_scheme not in ("http", "https"):
            self.auth_block_reason = "invalid_origin_url"
        elif self.origin_host in _BLOCKED_METADATA_HOSTS:
            self.auth_block_reason = "blocked_metadata_endpoint"
        else:
            ok_host, reason = is_host_authorized_for_session_assets(
                self.origin_host,
                target_domain=self.target_domain or self.origin_host,
                authorized_scopes=scopes,
                session_dir=self.session_dir,
                exec_ctx=self.exec_ctx,
                allow_loopback_for_tests=self.allow_loopback_for_tests,
                verify_lab_network=True,
                ssrf_check_fn=is_safe_host_or_ip,
            )
            self.origin_authorized = bool(ok_host)
            self.auth_block_reason = None if ok_host else (reason or "target_policy_rejected")

        self.transport_mode = self._resolve_transport_mode()

    def _resolve_transport_mode(self) -> str:
        if self.custom_http_get_fn is not None:
            return "custom_injected"
        if not self.origin_authorized:
            return "blocked"
        net_low = (self.network_mode or "").strip().lower()
        if net_low == "none":
            return "blocked"
        if self.auth_mode == "local_lab":
            if (
                self.allow_loopback_for_tests
                and self.origin_host in ("127.0.0.1", "localhost", "::1")
                and not net_low
            ):
                return "loopback_test"
            return "isolated_lab_docker"
        if net_low and net_low not in ("bridge", "default"):
            # Custom isolated network passed explicitly
            return "isolated_lab_docker"
        return "direct_authorized_public"

    def _validate_request_url(self, url: str) -> Tuple[bool, Optional[str]]:
        if not self.origin_authorized:
            return False, self.auth_block_reason or "target_policy_rejected"
        sp = urlsplit((url or "").strip())
        host = (sp.hostname or "").strip().lower().rstrip(".")
        scheme = (sp.scheme or "").lower()
        port = sp.port or (443 if scheme == "https" else 80)
        if not host or scheme not in ("http", "https"):
            return False, "invalid_scheme_or_host"
        if host in _BLOCKED_METADATA_HOSTS:
            return False, "blocked_metadata_endpoint"
        if host != self.origin_host or scheme != self.origin_scheme or port != self.origin_port:
            return False, "cross_origin_helper_request_blocked"
        if self.auth_mode != "local_lab" and not (
            self.allow_loopback_for_tests and host in ("127.0.0.1", "localhost", "::1")
        ):
            is_safe, safe_reason = is_safe_host_or_ip(host)
            if not is_safe:
                return False, safe_reason or "ssrf_private_or_unsafe_host"
        return True, None

    def _make_dood_temp_dir(self) -> Tuple[str, bool]:
        if self.session_dir and os.path.isdir(self.session_dir):
            return self.session_dir, False
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        parent = None
        if os.getenv("HOST_PROJECT_DIR", "").strip():
            shared_scans = os.path.join(base_dir, "scans")
            if os.path.isdir(shared_scans):
                parent = os.path.join(shared_scans, ".helper_tmp")
                os.makedirs(parent, mode=0o755, exist_ok=True)
        return tempfile.mkdtemp(prefix="ys_http_helper_", dir=parent), True

    def _execute_isolated_lab_batch(self, urls: List[str]) -> Dict[str, HelperFetchResult]:
        check_active_lifecycle(self.scan_id)
        report_lifecycle_liveness(
            self.scan_id,
            state="running_silent",
        )
        results: Dict[str, HelperFetchResult] = {}
        net_mode = self.network_mode or ""
        if not net_mode:
            err = classify_operational_error(
                egress_denied=True,
                error_message="lab_network_isolation_unverified:missing_network_mode",
            )
            for u in urls:
                results[u] = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="blocked",
                    error_category=err.category.value,
                    error_reason=err.reason,
                )
            return results

        ok_net, net_msg, _ = verify_lab_network_isolation(net_mode)
        if not ok_net:
            err = classify_operational_error(
                egress_denied=True,
                error_message=f"lab_network_isolation_unverified:{net_msg}",
            )
            for u in urls:
                results[u] = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="blocked",
                    error_category=err.category.value,
                    error_reason=err.reason,
                )
            return results

        from core.runner import is_docker_available, run_docker_tool

        if not is_docker_available():
            err = classify_operational_error(
                dependency_missing=True,
                error_message="Docker daemon unavailable for isolated lab HTTP helper.",
            )
            for u in urls:
                results[u] = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="isolated_lab_docker",
                    error_category=err.category.value,
                    error_reason=err.reason,
                )
            return results

        work_dir, owns_dir = self._make_dood_temp_dir()
        req_name = f"_ys_openapi_helper_{secrets.token_hex(4)}.json"
        req_path = os.path.join(work_dir, req_name)
        auth_hosts = list(self.exec_ctx.get("authorized_hosts") or self.authorized_scopes or [self.origin_host])
        auth_ports = list(self.exec_ctx.get("authorized_ports") or [self.origin_port])
        verify_image = os.getenv("YEMENSCAN_LAB_VERIFY_IMAGE", "yemenscan1-web:latest").strip() or "yemenscan1-web:latest"

        try:
            with open(req_path, "w", encoding="utf-8") as rf:
                json.dump(
                    {
                        "authorized_hosts": auth_hosts,
                        "authorized_ports": auth_ports,
                        "verify_ssl": self.verify_ssl,
                        "timeout": self.timeout,
                        "max_body_bytes": self.max_body_bytes,
                        "urls": urls,
                    },
                    rf,
                    ensure_ascii=False,
                )

            exec_meta: Dict[str, Any] = {}
            docker_timeout = max(15, min(60, int(len(urls) * self.timeout) + 10))
            ok_run, out_run = run_docker_tool(
                verify_image,
                ["python", "-c", _DOCKER_LAB_HELPER_GET_PY, f"/data/{req_name}"],
                work_dir,
                timeout=docker_timeout,
                scan_id=self.scan_id,
                retries=0,
                network_mode=net_mode,
                exec_meta=exec_meta,
                enforce_timeout=True,
                resource_profile="helper",
            )

            parsed_any = False
            for line in (out_run or "").splitlines():
                ls = line.strip()
                if not ls.startswith("{"):
                    continue
                try:
                    row = json.loads(ls)
                except Exception:
                    continue
                u = str(row.get("url") or "")
                if not u:
                    continue
                parsed_any = True
                if row.get("ok"):
                    results[u] = HelperFetchResult(
                        url=u,
                        ok=True,
                        status_code=int(row["status_code"]),
                        headers=dict(row.get("headers") or {}),
                        body=str(row.get("body") or ""),
                        transport="isolated_lab_docker",
                    )
                else:
                    etype = str(row.get("error_type") or "")
                    emsg = str(row.get("error_message") or "")
                    op_err = classify_operational_error(
                        egress_denied=(etype == "PolicyRefusal"),
                        error_message=f"{etype}: {emsg}" if etype else emsg,
                        is_http_helper=True,
                    )
                    results[u] = HelperFetchResult(
                        url=u,
                        ok=False,
                        transport="isolated_lab_docker",
                        error_category=op_err.category.value,
                        error_reason=op_err.reason,
                        detail=redact_diagnostic_text(emsg, max_chars=240),
                    )

            if not parsed_any:
                meta_err = exec_meta.get("operational_error") if isinstance(exec_meta, dict) else None
                if exec_meta.get("cancelled"):
                    cat = OperationalErrorCategory.USER_CANCELLATION.value
                    rsn = "isolated_helper_cancelled"
                elif exec_meta.get("timed_out"):
                    cat = OperationalErrorCategory.PROCESS_TIMEOUT.value
                    rsn = "isolated_helper_batch_timeout"
                elif isinstance(meta_err, dict) and meta_err.get("category"):
                    cat = str(meta_err.get("category"))
                    rsn = str(meta_err.get("reason") or "isolated_helper_operational_error")[:240]
                elif not ok_run:
                    cat = OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING.value
                    rsn = "isolated_helper_container_failed"
                else:
                    cat = OperationalErrorCategory.UNKNOWN_CAUSE.value
                    rsn = "isolated_helper_no_parseable_output"
                for u in urls:
                    if u not in results:
                        results[u] = HelperFetchResult(
                            url=u,
                            ok=False,
                            transport="isolated_lab_docker",
                            error_category=cat,
                            error_reason=rsn,
                        )
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise
            op_err = classify_operational_error(exception=exc, error_message=str(exc), is_http_helper=True)
            for u in urls:
                if u not in results:
                    results[u] = HelperFetchResult(
                        url=u,
                        ok=False,
                        transport="isolated_lab_docker",
                        error_category=op_err.category.value,
                        error_reason=op_err.reason,
                    )
        finally:
            try:
                if os.path.isfile(req_path):
                    os.remove(req_path)
            except Exception:
                pass
            if owns_dir:
                import shutil
                try:
                    shutil.rmtree(work_dir, ignore_errors=True)
                except Exception:
                    pass

        for u in urls:
            self._cache[u] = results.get(
                u,
                HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="isolated_lab_docker",
                    error_category=OperationalErrorCategory.UNKNOWN_CAUSE.value,
                    error_reason="missing_helper_batch_result",
                ),
            )
        return results

    def prefetch(self, urls: Iterable[str]) -> None:
        if self.transport_mode != "isolated_lab_docker":
            return
        pending: List[str] = []
        for raw_u in urls:
            u = str(raw_u or "").strip()
            if not u or u in self._cache:
                continue
            ok_u, reason = self._validate_request_url(u)
            if not ok_u:
                err = classify_operational_error(egress_denied=True, error_message=reason)
                self._cache[u] = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="blocked",
                    error_category=err.category.value,
                    error_reason=err.reason,
                )
            else:
                pending.append(u)
        if pending:
            self._execute_isolated_lab_batch(pending)

    def fetch(self, url: str) -> HelperFetchResult:
        u = str(url or "").strip()
        if u in self._cache:
            return self._cache[u]

        if self.custom_http_get_fn is not None:
            try:
                check_active_lifecycle(self.scan_id)
                report_lifecycle_liveness(
                    self.scan_id,
                    state="running_silent",
                )
                res = self.custom_http_get_fn(u, self.timeout, self.verify_ssl)
                if not res or len(res) < 3:
                    out = HelperFetchResult(
                        url=u,
                        ok=False,
                        transport="custom_injected",
                        error_category=OperationalErrorCategory.UNKNOWN_CAUSE.value,
                        error_reason="empty_helper_response",
                    )
                else:
                    out = HelperFetchResult(
                        url=u,
                        ok=True,
                        status_code=int(res[0]),
                        headers=dict(res[1] or {}),
                        body=str(res[2] or ""),
                        transport="custom_injected",
                    )
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise
                op_err = classify_operational_error(exception=exc, error_message=str(exc), is_http_helper=True)
                out = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport="custom_injected",
                    error_category=op_err.category.value,
                    error_reason=op_err.reason,
                    detail=redact_diagnostic_text(str(exc), max_chars=240),
                )
            self._cache[u] = out
            return out

        ok_u, reason = self._validate_request_url(u)
        if not ok_u:
            err = classify_operational_error(egress_denied=True, error_message=reason)
            out = HelperFetchResult(
                url=u,
                ok=False,
                transport="blocked",
                error_category=err.category.value,
                error_reason=err.reason,
            )
            self._cache[u] = out
            return out

        if self.transport_mode == "blocked":
            err = classify_operational_error(
                egress_denied=True,
                error_message="helper_fetch_blocked_network_none",
            )
            out = HelperFetchResult(
                url=u,
                ok=False,
                transport="blocked",
                error_category=err.category.value,
                error_reason=err.reason,
            )
            self._cache[u] = out
            return out

        if self.transport_mode == "isolated_lab_docker":
            batch_res = self._execute_isolated_lab_batch([u])
            return batch_res[u]

        # direct_authorized_public or loopback_test
        try:
            check_active_lifecycle(self.scan_id)
            report_lifecycle_liveness(
                self.scan_id,
                state="running_silent",
            )
            res = _default_direct_http_get(
                u,
                timeout=self.timeout,
                verify_ssl=self.verify_ssl,
                max_body_bytes=self.max_body_bytes,
            )
            if not res or len(res) < 3:
                out = HelperFetchResult(
                    url=u,
                    ok=False,
                    transport=self.transport_mode,
                    error_category=OperationalErrorCategory.UNKNOWN_CAUSE.value,
                    error_reason="empty_helper_response",
                )
            else:
                out = HelperFetchResult(
                    url=u,
                    ok=True,
                    status_code=int(res[0]),
                    headers=dict(res[1] or {}),
                    body=str(res[2] or ""),
                    transport=self.transport_mode,
                )
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise
            op_err = classify_operational_error(exception=exc, error_message=str(exc), is_http_helper=True)
            out = HelperFetchResult(
                url=u,
                ok=False,
                transport=self.transport_mode,
                error_category=op_err.category.value,
                error_reason=op_err.reason,
                detail=redact_diagnostic_text(str(exc), max_chars=240),
            )
        self._cache[u] = out
        return out
