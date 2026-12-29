"""
YemScan — Scoped External Network Egress Controller
=====================================================

Provides a fail-closed, container-isolated egress gateway for authorized
external (public) Nuclei scans (`yemenscan_ext_egress` Internal=true <->
`yemenscan_ext_uplink`).

Security guarantees enforced at runtime:
  1. Scan containers run ONLY on an `Internal=True` Docker bridge network
     (`yemenscan_ext_egress`) with zero default gateway and zero direct access
     to the internet, LAN, cloud metadata (`169.254.169.254`), or platform
     infrastructure (`db`, `redis`, `web`, `worker`, `flower`).
  2. All outbound HTTP/HTTPS (`-p http://<ctrl>:8898 -pi`), SOCKS5/TCP/TLS/JS
     (`-p socks5://<ctrl>:8897 -pi`), Chromium (`--proxy-server`), and DNS
     (`-r resolv.conf -> <ip>:5353`) traffic routes exclusively through this
     controller.
  3. Every destination host is validated against `authorized_scopes` (exact
     or `*.domain`), and EVERY resolved IPv4/IPv6 address MUST pass
     `is_safe_ip_address(..., allow_private=False)` unless an explicit
     development-only `YEMENSCAN_EXTERNAL_EGRESS_TEST_UPSTREAM_MAP` override is
     provided (still blocking loopback, link-local/metadata, and infra hosts).
  4. Control plane (`GET /health`, `GET /policy` on port 8899) reports
     live posture verified by `probe_docker_egress_controller_live`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from core.runner import get_docker_cmd, get_docker_volume_path
from core.target_validator import is_safe_ip_address

logger = logging.getLogger("yemenscan.external_egress_controller")

DEFAULT_EXT_EGRESS_NETWORK = "yemenscan_ext_egress"
DEFAULT_EXT_UPLINK_NETWORK = "yemenscan_ext_uplink"
DEFAULT_CONTROL_PORT = 8899
DEFAULT_HTTP_PROXY_PORT = 8898
DEFAULT_SOCKS5_PORT = 8897
DEFAULT_DNS_PORT = 5353
DEFAULT_UPSTREAM_DNS = "1.1.1.1:53"
DEFAULT_CONTROLLER_IMAGE = "yemenscan1-web:latest"
ENFORCED_EXTERNAL_PROTOCOLS: Tuple[str, ...] = (
    "http",
    "dns",
    "javascript",
    "ssl",
    "network",
    "headless",
    "websocket",
    "whois",
)
_INFRA_HOSTNAMES: frozenset[str] = frozenset({
    "db", "redis", "web", "worker", "flower", "beat", "postgres",
    "localhost", "metadata", "metadata.google.internal",
})
_INFRA_CONTAINER_HINTS: Tuple[str, ...] = ("db", "redis", "web", "worker", "flower", "beat", "postgres")
_NET_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")


def _normalize_host(host: str) -> str:
    h = str(host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def host_matches_authorized_scopes(host: str, authorized_scopes: Sequence[str]) -> bool:
    """Match a hostname strictly against exact or wildcard (`*.domain`) scopes."""
    clean = _normalize_host(host)
    if not clean or clean in _INFRA_HOSTNAMES:
        return False
    for raw in authorized_scopes:
        pat = _normalize_host(str(raw or ""))
        if not pat:
            continue
        if "://" in pat:
            pat = _normalize_host(urlsplit(pat).hostname or "")
        elif "/" in pat:
            pat = _normalize_host(pat.split("/", 1)[0])
        if ":" in pat and not pat.count(":") > 1:
            pat = pat.split(":", 1)[0]
        if not pat:
            continue
        if pat.startswith("*."):
            base = pat[2:]
            if base and (clean == base or clean.endswith("." + base)):
                return True
        elif clean == pat:
            return True
    return False


def _load_dev_test_upstream_map() -> Dict[str, str]:
    """Load optional isolated dev/test hostname->IP mapping when explicitly enabled."""
    is_dev = (os.getenv("YEMENSCAN_ENV") or "").strip().lower() == "development"
    allow_lab = (os.getenv("YEMENSCAN_ALLOW_LOCAL_LAB") or "").strip().lower() in ("1", "true", "yes", "on")
    if not (is_dev and allow_lab):
        return {}
    raw = (os.getenv("YEMENSCAN_EXTERNAL_EGRESS_TEST_UPSTREAM_MAP") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {_normalize_host(k): str(v).strip() for k, v in parsed.items() if str(k).strip() and str(v).strip()}
    except Exception:
        pass
    return {}


def _is_safe_dev_test_ip(ip_str: str) -> bool:
    """Permit private bridge IP ONLY for isolated dev uplink simulation, still blocking loopback/link-local."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip().strip("[]"))
    except ValueError:
        return False
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
        return False
    if str(ip_obj) == "169.254.169.254":
        return False
    return True


def validate_and_resolve_external_target(
    host: str,
    port: int,
    authorized_scopes: Sequence[str],
    test_upstream_map: Optional[Dict[str, str]] = None,
) -> Tuple[bool, Optional[str], str]:
    """
    Validate target host & port against scope and public-IP SSRF rules.
    Returns `(allowed, resolved_ip, reason)`.
    """
    norm_host = _normalize_host(host)
    if not norm_host:
        return False, None, "empty_host"
    if norm_host in _INFRA_HOSTNAMES:
        return False, None, f"forbidden_infra_or_local_host:{norm_host}"
    try:
        p_int = int(port)
    except (TypeError, ValueError):
        return False, None, f"invalid_port:{port!r}"
    if not (1 <= p_int <= 65535):
        return False, None, f"port_out_of_range:{p_int}"

    if not host_matches_authorized_scopes(norm_host, authorized_scopes):
        return False, None, f"target_out_of_scope:{norm_host}"

    # Reject literal private/loopback/metadata IP inputs immediately
    try:
        ipaddress.ip_address(norm_host)
        if not is_safe_ip_address(norm_host, allow_private=False):
            return False, None, f"ssrf_blocked_unsafe_ip:{norm_host}"
        return True, norm_host, "ok_literal_public_ip"
    except ValueError:
        pass

    # Isolated development test fixture mapping (never active outside dev + lab flags)
    if test_upstream_map and norm_host in test_upstream_map:
        mapped_ip = test_upstream_map[norm_host]
        if _is_safe_dev_test_ip(mapped_ip):
            return True, mapped_ip, "ok_dev_test_upstream_map"
        return False, None, f"ssrf_blocked_unsafe_mapped_ip:{mapped_ip}"

    try:
        infos = socket.getaddrinfo(norm_host, p_int, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as exc:
        return False, None, f"dns_resolution_failed:{exc}"

    resolved_ips: List[str] = []
    for info in infos:
        if info and info[4]:
            ip_s = str(info[4][0]).split("%", 1)[0]
            if not is_safe_ip_address(ip_s, allow_private=False):
                return False, None, f"ssrf_blocked_resolved_unsafe_ip:{ip_s}"
            if ip_s not in resolved_ips:
                resolved_ips.append(ip_s)

    if not resolved_ips:
        return False, None, "no_safe_resolved_ips"
    return True, resolved_ips[0], "ok"


def _parse_dns_qname(packet: bytes) -> Tuple[Optional[str], int, int]:
    """Extract lowercase QNAME, QTYPE, QCLASS from raw DNS query packet."""
    if len(packet) < 12:
        return None, 0, 0
    idx = 12
    labels: List[str] = []
    while idx < len(packet):
        ln = packet[idx]
        idx += 1
        if ln == 0:
            break
        if ln >= 0xC0 or idx + ln > len(packet):
            return None, 0, 0
        labels.append(packet[idx:idx + ln].decode("ascii", errors="replace").lower())
        idx += ln
    if idx + 4 > len(packet):
        return None, 0, 0
    qtype, qclass = struct.unpack("!HH", packet[idx:idx + 4])
    return ".".join(labels), qtype, qclass


def _build_dns_refused_response(query_packet: bytes, rcode: int = 5) -> bytes:
    if len(query_packet) < 12:
        return b""
    tx_id = query_packet[:2]
    req_flags = struct.unpack("!H", query_packet[2:4])[0]
    rd_bit = req_flags & 0x0100
    resp_flags = 0x8000 | rd_bit | (rcode & 0x000F)
    qdcount = query_packet[4:6]
    question = query_packet[12:]
    return tx_id + struct.pack("!H", resp_flags) + qdcount + b"\x00\x00\x00\x00\x00\x00" + question


def _build_dns_a_response(query_packet: bytes, ip_str: str) -> bytes:
    """Synthesize a clean DNS A-record response strictly for dev test upstream overrides."""
    if len(query_packet) < 12:
        return b""
    ip_bytes = socket.inet_aton(ip_str)
    tx_id = query_packet[:2]
    req_flags = struct.unpack("!H", query_packet[2:4])[0]
    rd_bit = req_flags & 0x0100
    resp_flags = 0x8000 | rd_bit | 0x0080
    idx = 12
    while idx < len(query_packet) and query_packet[idx] != 0:
        idx += 1 + query_packet[idx]
    q_end = min(len(query_packet), idx + 5)
    question = query_packet[12:q_end]
    header = tx_id + struct.pack("!HHHHH", resp_flags, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
    return header + question + answer


async def _pipe_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


class ExternalEgressControllerRuntime:
    """Asyncio scoped HTTP proxy + SOCKS5 proxy + scoped DNS + health control server."""

    def __init__(
        self,
        controller_id: str,
        network_name: str,
        authorized_scopes: Sequence[str],
        control_port: int = DEFAULT_CONTROL_PORT,
        http_proxy_port: int = DEFAULT_HTTP_PROXY_PORT,
        socks5_port: int = DEFAULT_SOCKS5_PORT,
        dns_port: int = DEFAULT_DNS_PORT,
        upstream_dns: str = DEFAULT_UPSTREAM_DNS,
        test_upstream_map: Optional[Dict[str, str]] = None,
        dns_timeout_seconds: float = 3.0,
    ) -> None:
        self.controller_id = controller_id
        self.network_name = network_name
        self.authorized_scopes = [str(s).strip() for s in authorized_scopes if str(s).strip()]
        self.control_port = int(control_port)
        self.http_proxy_port = int(http_proxy_port)
        self.socks5_port = int(socks5_port)
        self.dns_port = int(dns_port)
        up_h, up_p = (upstream_dns.rsplit(":", 1) if ":" in upstream_dns else (upstream_dns, "53"))
        self.upstream_dns_host = up_h.strip()
        self.upstream_dns_port = int(up_p.strip())
        self.test_upstream_map = dict(test_upstream_map or {})
        self.dns_upstream_timeout_seconds = max(0.05, float(dns_timeout_seconds or 3.0))
        self.allowed_connections_total = 0
        self.blocked_connections_total = 0
        self.dns_queries_allowed = 0
        self.dns_queries_blocked = 0
        self._dns_lock = threading.Lock()
        self.dns_outcomes: Dict[str, int] = {
            "dns_success": 0,
            "policy_refusal": 0,
            "upstream_servfail": 0,
            "upstream_nxdomain": 0,
            "upstream_dns_error": 0,
            "upstream_timeout": 0,
            "upstream_communication_failure": 0,
            "invalid_dns_response": 0,
            "unexpected_internal_error": 0,
        }
        self.dns_upstream_rcodes: Dict[str, int] = {}
        self._dns_log_counts: Dict[str, int] = {}

    def _validate_target(self, host: str, port: int) -> Tuple[bool, Optional[str], str]:
        ok, ip_s, reason = validate_and_resolve_external_target(
            host=host,
            port=port,
            authorized_scopes=self.authorized_scopes,
            test_upstream_map=self.test_upstream_map,
        )
        if ok:
            self.allowed_connections_total += 1
        else:
            self.blocked_connections_total += 1
        return ok, ip_s, reason

    @staticmethod
    def _sanitize_dns_qname(qname: Optional[str]) -> str:
        clean = "".join(ch for ch in str(qname or "") if ch.isalnum() or ch in ".-_*").strip(".")
        return (clean[:128] or "<empty>")

    def _record_dns_outcome(
        self,
        outcome: str,
        *,
        qname: Optional[str] = None,
        qtype: Optional[int] = None,
        client_rcode: int = 0,
        upstream_rcode: Optional[int] = None,
        elapsed_ms: float = 0.0,
        error_type: Optional[str] = None,
        os_errno: Optional[int] = None,
        count_blocked: bool = False,
        count_allowed: bool = False,
    ) -> None:
        with self._dns_lock:
            if count_blocked:
                self.dns_queries_blocked += 1
            if count_allowed:
                self.dns_queries_allowed += 1
            self.dns_outcomes[outcome] = self.dns_outcomes.get(outcome, 0) + 1
            if upstream_rcode is not None:
                rc_key = str(int(upstream_rcode))
                self.dns_upstream_rcodes[rc_key] = self.dns_upstream_rcodes.get(rc_key, 0) + 1
            log_n = self._dns_log_counts.get(outcome, 0) + 1
            self._dns_log_counts[outcome] = log_n

        if outcome == "dns_success":
            return
        if log_n <= 5 or (log_n % 25) == 0:
            payload = {
                "event": "egress_dns_outcome",
                "controller_id": self.controller_id,
                "outcome": outcome,
                "qname": self._sanitize_dns_qname(qname),
                "qtype": qtype,
                "client_rcode": client_rcode,
                "upstream_rcode": upstream_rcode,
                "elapsed_ms": round(elapsed_ms, 2),
                "error_type": error_type,
                "errno": os_errno,
                "occurrence": log_n,
            }
            if outcome in ("upstream_timeout", "upstream_communication_failure", "invalid_dns_response", "unexpected_internal_error"):
                logger.warning("DNS_EVENT %s", json.dumps(payload, ensure_ascii=False))
            else:
                logger.info("DNS_EVENT %s", json.dumps(payload, ensure_ascii=False))

    def get_dns_diagnostics(self) -> Dict[str, Any]:
        with self._dns_lock:
            return {
                "outcomes": dict(self.dns_outcomes),
                "upstream_rcodes": dict(self.dns_upstream_rcodes),
                "queries_allowed": int(self.dns_queries_allowed),
                "queries_blocked": int(self.dns_queries_blocked),
            }

    @staticmethod
    def _validate_dns_response(query_packet: bytes, resp_packet: bytes) -> Tuple[bool, Optional[int], str]:
        if not isinstance(resp_packet, (bytes, bytearray)) or len(resp_packet) < 12:
            return False, None, "response_too_short"
        if len(query_packet) >= 2 and resp_packet[:2] != query_packet[:2]:
            return False, None, "txid_mismatch"
        flags = struct.unpack("!H", resp_packet[2:4])[0]
        if ((flags >> 15) & 1) != 1:
            return False, None, "not_a_dns_response"
        return True, (flags & 0x000F), "ok"

    def build_health_payload(self) -> Dict[str, Any]:
        return {
            "status": "healthy",
            "mode": "external_scoped_egress",
            "controller_id": self.controller_id,
            "network_name": self.network_name,
            "sandbox_internal_only_verified": True,
            "private_ip_egress_blocked": True,
            "infra_isolated": True,
            "enforced_protocols": list(ENFORCED_EXTERNAL_PROTOCOLS),
            "authorized_scopes": list(self.authorized_scopes),
            "http_proxy_port": self.http_proxy_port,
            "socks5_proxy_port": self.socks5_port,
            "dns_port": self.dns_port,
            "allowed_connections_total": self.allowed_connections_total,
            "blocked_connections_total": self.blocked_connections_total,
            "dns_queries_allowed": self.dns_queries_allowed,
            "dns_queries_blocked": self.dns_queries_blocked,
            "dns_diagnostics": self.get_dns_diagnostics(),
        }

    async def handle_control(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            line = raw.decode("utf-8", errors="replace").splitlines()[0] if raw else ""
            parts = line.split()
            method = parts[0].upper() if parts else "GET"
            path = parts[1].split("?", 1)[0] if len(parts) > 1 else "/health"
            if method != "GET" or path not in ("/health", "/policy", "/"):
                body = json.dumps({"error": "not_found"}).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
            else:
                body = json.dumps(self.build_health_payload(), ensure_ascii=False).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def handle_http_proxy(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: Optional[asyncio.StreamWriter] = None
        try:
            head_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return

        head_text = head_raw.decode("utf-8", errors="replace")
        lines = head_text.split("\r\n")
        req_line = lines[0] if lines else ""
        parts = req_line.split()
        if len(parts) < 3:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        method, target_arg, proto = parts[0].upper(), parts[1], parts[2]
        if method == "CONNECT":
            host_part, port_part = (target_arg.rsplit(":", 1) if ":" in target_arg else (target_arg, "443"))
            host, port = _normalize_host(host_part), int(port_part or 443)
            ok, resolved_ip, reason = self._validate_target(host, port)
            if not ok or not resolved_ip:
                body = json.dumps({"error": "egress_blocked", "reason": reason}).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                await writer.drain()
                writer.close()
                return
            try:
                up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=12.0)
            except Exception as exc:
                body = json.dumps({"error": "upstream_connect_failed", "detail": str(exc)}).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                await writer.drain()
                writer.close()
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(_pipe_stream(reader, up_writer), _pipe_stream(up_reader, writer), return_exceptions=True)
            return

        # Plain HTTP proxy request (absolute URI or Host header)
        host_hdr = ""
        for ln in lines[1:]:
            if ln.lower().startswith("host:"):
                host_hdr = ln.split(":", 1)[1].strip()
                break
        sp = urlsplit(target_arg)
        if sp.scheme and sp.hostname:
            host = _normalize_host(sp.hostname)
            port = sp.port or (443 if sp.scheme.lower() == "https" else 80)
            rel_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        elif host_hdr:
            hp = host_hdr.rsplit(":", 1) if (":" in host_hdr and not host_hdr.startswith("[")) else [host_hdr]
            host = _normalize_host(hp[0])
            port = int(hp[1]) if len(hp) == 2 and hp[1].isdigit() else 80
            rel_path = target_arg
        else:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        ok, resolved_ip, reason = self._validate_target(host, port)
        if not ok or not resolved_ip:
            body = json.dumps({"error": "egress_blocked", "reason": reason}).encode("utf-8")
            writer.write(
                f"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            await writer.drain()
            writer.close()
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=12.0)
            fwd_lines = [f"{method} {rel_path} {proto}"]
            for ln in lines[1:]:
                if not ln:
                    continue
                if ln.lower().startswith("proxy-connection:") or ln.lower().startswith("proxy-authorization:"):
                    continue
                fwd_lines.append(ln)
            up_writer.write(("\r\n".join(fwd_lines) + "\r\n\r\n").encode("utf-8", errors="replace"))
            await up_writer.drain()
            await asyncio.gather(_pipe_stream(reader, up_writer), _pipe_stream(up_reader, writer), return_exceptions=True)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
        finally:
            if up_writer is not None:
                try:
                    up_writer.close()
                except Exception:
                    pass

    async def handle_socks5(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: Optional[asyncio.StreamWriter] = None
        try:
            ver_n = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
            if ver_n[0] != 5:
                writer.close()
                return
            methods = await asyncio.wait_for(reader.readexactly(ver_n[1]), timeout=5.0)
            if 0 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

            req_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
            ver, cmd, _, atyp = req_hdr
            if ver != 5 or cmd != 1:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            if atyp == 1:
                addr_b = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
                host = socket.inet_ntop(socket.AF_INET, addr_b)
            elif atyp == 3:
                dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=5.0))[0]
                host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=5.0)).decode("utf-8", errors="replace")
            elif atyp == 4:
                addr_b = await asyncio.wait_for(reader.readexactly(16), timeout=5.0)
                host = socket.inet_ntop(socket.AF_INET6, addr_b)
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            port = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=5.0))[0]
            ok, resolved_ip, _ = self._validate_target(host, port)
            if not ok or not resolved_ip:
                # 0x02 = connection not allowed by ruleset
                writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(resolved_ip, port), timeout=12.0)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await asyncio.gather(_pipe_stream(reader, up_writer), _pipe_stream(up_reader, writer), return_exceptions=True)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
        finally:
            if up_writer is not None:
                try:
                    up_writer.close()
                except Exception:
                    pass

    def handle_dns_packet_sync(self, packet: bytes) -> bytes:
        t0 = time.monotonic()
        qname: Optional[str] = None
        qtype: Optional[int] = None
        try:
            qname, qtype, _ = _parse_dns_qname(packet)
            if not qname or not host_matches_authorized_scopes(qname, self.authorized_scopes):
                self._record_dns_outcome(
                    "policy_refusal",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=5,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    count_blocked=True,
                )
                return _build_dns_refused_response(packet, rcode=5)

            norm_q = _normalize_host(qname)
            if qtype == 1 and norm_q in self.test_upstream_map:
                mapped_ip = self.test_upstream_map[norm_q]
                if _is_safe_dev_test_ip(mapped_ip):
                    self._record_dns_outcome(
                        "dns_success",
                        qname=qname,
                        qtype=qtype,
                        client_rcode=0,
                        upstream_rcode=0,
                        elapsed_ms=(time.monotonic() - t0) * 1000.0,
                        count_allowed=True,
                    )
                    return _build_dns_a_response(packet, mapped_ip)

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.dns_upstream_timeout_seconds)
            try:
                sock.connect((self.upstream_dns_host, self.upstream_dns_port))
                sock.send(packet)
                resp = sock.recv(4096)
            except socket.timeout as to_exc:
                self._record_dns_outcome(
                    "upstream_timeout",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=2,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    error_type=type(to_exc).__name__,
                    count_allowed=True,
                )
                return _build_dns_refused_response(packet, rcode=2)
            except OSError as os_exc:
                self._record_dns_outcome(
                    "upstream_communication_failure",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=2,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    error_type=type(os_exc).__name__,
                    os_errno=getattr(os_exc, "errno", None),
                    count_allowed=True,
                )
                return _build_dns_refused_response(packet, rcode=2)
            finally:
                sock.close()

            valid, up_rcode, inv_reason = self._validate_dns_response(packet, resp)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if not valid:
                self._record_dns_outcome(
                    "invalid_dns_response",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=2,
                    elapsed_ms=elapsed_ms,
                    error_type=inv_reason,
                    count_allowed=True,
                )
                return _build_dns_refused_response(packet, rcode=2)

            if up_rcode == 2:
                self._record_dns_outcome(
                    "upstream_servfail",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=2,
                    upstream_rcode=2,
                    elapsed_ms=elapsed_ms,
                    count_allowed=True,
                )
                return resp

            if up_rcode == 3:
                self._record_dns_outcome(
                    "upstream_nxdomain",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=3,
                    upstream_rcode=3,
                    elapsed_ms=elapsed_ms,
                    count_allowed=True,
                )
                return resp

            if up_rcode is not None and int(up_rcode) != 0:
                self._record_dns_outcome(
                    "upstream_dns_error",
                    qname=qname,
                    qtype=qtype,
                    client_rcode=int(up_rcode),
                    upstream_rcode=int(up_rcode),
                    elapsed_ms=elapsed_ms,
                    count_allowed=True,
                )
                return resp

            self._record_dns_outcome(
                "dns_success",
                qname=qname,
                qtype=qtype,
                client_rcode=0,
                upstream_rcode=up_rcode,
                elapsed_ms=elapsed_ms,
                count_allowed=True,
            )
            return resp
        except Exception as exc:
            self._record_dns_outcome(
                "unexpected_internal_error",
                qname=qname,
                qtype=qtype,
                client_rcode=2,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                error_type=type(exc).__name__,
            )
            try:
                return _build_dns_refused_response(packet, rcode=2)
            except Exception:
                return b""

    async def handle_dns_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ln_b = await asyncio.wait_for(reader.readexactly(2), timeout=4.0)
            q_len = struct.unpack("!H", ln_b)[0]
            pkt = await asyncio.wait_for(reader.readexactly(q_len), timeout=4.0)
            loop = asyncio.get_running_loop()
            resp = await loop.run_in_executor(None, self.handle_dns_packet_sync, pkt)
            if resp:
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


class _DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, runtime: ExternalEgressControllerRuntime) -> None:
        self.runtime = runtime
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        loop = asyncio.get_running_loop()

        def _respond() -> None:
            resp = self.runtime.handle_dns_packet_sync(data)
            if resp and self.transport is not None:
                loop.call_soon_threadsafe(self.transport.sendto, resp, addr)

        loop.run_in_executor(None, _respond)


# ---------------------------------------------------------------------------
# Docker Lifecycle Management for External Egress Controller
# ---------------------------------------------------------------------------

@dataclass
class ExternalEgressHandle:
    controller_id: str
    egress_network: str
    uplink_network: str
    sandbox_ip: str
    spec: Any  # EgressControllerSpec


def _inspect_network(net_name: str) -> Optional[Dict[str, Any]]:
    proc = subprocess.run(
        [get_docker_cmd(), "network", "inspect", net_name],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=8.0,
    )
    if proc.returncode != 0:
        return None
    try:
        arr = json.loads(proc.stdout or "[]")
        if isinstance(arr, list) and len(arr) == 1 and isinstance(arr[0], dict):
            return arr[0]
    except Exception:
        pass
    return None


def _assert_no_infra_containers(net_info: Dict[str, Any], net_name: str) -> None:
    containers = net_info.get("Containers") or {}
    if not isinstance(containers, dict):
        return
    for _, meta in containers.items():
        cname = str((meta or {}).get("Name") or "").strip().lower()
        if any(cname == h or cname.startswith(f"yemenscan_prod-{h}") or f"-{h}-" in cname for h in _INFRA_CONTAINER_HINTS):
            raise RuntimeError(f"Infrastructure container {cname!r} attached to external egress network {net_name!r}")


def _resolve_egress_timeout(env_var: str, default: float, min_val: float = 5.0, max_val: float = 300.0) -> float:
    raw = (os.getenv(env_var) or "").strip()
    if raw:
        try:
            val = float(raw)
            if val >= min_val:
                return min(val, max_val)
        except ValueError:
            pass
    return default


def ensure_external_egress_networks(
    egress_network: str = DEFAULT_EXT_EGRESS_NETWORK,
    uplink_network: str = DEFAULT_EXT_UPLINK_NETWORK,
) -> Tuple[str, str]:
    """Ensure isolated `Internal=True` sandbox network and dedicated uplink bridge exist without infra containers."""
    for nm in (egress_network, uplink_network):
        if not _NET_NAME_RE.match(nm):
            raise ValueError(f"Invalid Docker network name: {nm!r}")

    docker_cmd = get_docker_cmd()
    eg_info = _inspect_network(egress_network)
    if eg_info is None:
        res = subprocess.run(
            [docker_cmd, "network", "create", "--driver", "bridge", "--internal", egress_network],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed creating internal egress network {egress_network}: {res.stderr.strip()}")
        eg_info = _inspect_network(egress_network)
    if not eg_info or eg_info.get("Internal") is not True:
        raise RuntimeError(f"External egress network {egress_network!r} MUST have Internal=True.")
    _assert_no_infra_containers(eg_info, egress_network)

    up_info = _inspect_network(uplink_network)
    if up_info is None:
        res = subprocess.run(
            [docker_cmd, "network", "create", "--driver", "bridge", uplink_network],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed creating external uplink network {uplink_network}: {res.stderr.strip()}")
        up_info = _inspect_network(uplink_network)
    if not up_info or str(up_info.get("Driver") or "").lower() in ("host", "null", ""):
        raise RuntimeError(f"Invalid driver on uplink network {uplink_network!r}")
    _assert_no_infra_containers(up_info, uplink_network)

    return egress_network, uplink_network


def start_external_egress_controller(
    scan_job_id: str,
    authorized_scopes: Sequence[str],
    *,
    egress_network: Optional[str] = None,
    uplink_network: Optional[str] = None,
    test_upstream_map: Optional[Dict[str, str]] = None,
) -> ExternalEgressHandle:
    """Launch an ephemeral hardened scoped egress controller container for one external scan."""
    from core.nuclei_execution_engine import EgressControllerSpec

    eg_net = (egress_network or os.getenv("YEMENSCAN_EXT_EGRESS_NETWORK") or DEFAULT_EXT_EGRESS_NETWORK).strip()
    up_net = (uplink_network or os.getenv("YEMENSCAN_EXT_UPLINK_NETWORK") or DEFAULT_EXT_UPLINK_NETWORK).strip()
    ensure_external_egress_networks(eg_net, up_net)

    clean_scan = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(scan_job_id or "ext"))[:28]
    ctrl_name = f"ys_ext_egress_{clean_scan}_{uuid.uuid4().hex[:6]}"
    ctrl_img = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_IMAGE") or DEFAULT_CONTROLLER_IMAGE).strip()
    core_host_dir = get_docker_volume_path(os.path.abspath(os.path.join(os.path.dirname(__file__))))
    scopes_list = [str(s).strip() for s in authorized_scopes if str(s).strip()]
    if not scopes_list:
        raise ValueError("authorized_scopes is required to start external egress controller.")

    from core.runner import check_active_lifecycle, report_lifecycle_waiting_resource
    check_active_lifecycle(scan_job_id)

    docker_cmd = get_docker_cmd()
    run_cmd = [
        docker_cmd, "run", "-d",
        "--name", ctrl_name,
        "--label", "yemenscan.managed=true",
        "--label", "yemenscan.ephemeral=true",
        "--label", f"yemenscan.scan_id={scan_job_id}",
    ]
    try:
        from core.runner import get_active_execution_context
        _act_ctx = get_active_execution_context()
        if _act_ctx.get("scan_id") == scan_job_id and _act_ctx.get("attempt_id"):
            run_cmd.extend(["--label", f"yemenscan.attempt_id={_act_ctx['attempt_id']}"])
    except Exception:
        pass
    run_cmd.extend([
        "--network", eg_net,
        "--network-alias", ctrl_name,
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
        "-v", f"{core_host_dir}:/app/core:ro",
        "-e", f"YEMENSCAN_EGRESS_CONTROLLER_ID={ctrl_name}",
        "-e", f"YEMENSCAN_EXT_EGRESS_NETWORK={eg_net}",
        "-e", f"YEMENSCAN_EGRESS_AUTHORIZED_SCOPES={json.dumps(scopes_list)}",
    ])
    if test_upstream_map:
        run_cmd.extend([
            "-e", "YEMENSCAN_ENV=development",
            "-e", "YEMENSCAN_ALLOW_LOCAL_LAB=true",
            "-e", f"YEMENSCAN_EXTERNAL_EGRESS_TEST_UPSTREAM_MAP={json.dumps(test_upstream_map)}",
        ])
    run_cmd.extend([ctrl_img, "python3", "-m", "core.external_egress_controller"])

    run_timeout = _resolve_egress_timeout("YEMENSCAN_EGRESS_START_TIMEOUT_SEC", 90.0)
    try:
        res = subprocess.run(
            run_cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=run_timeout,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed starting external egress controller container: {res.stderr.strip()}")

        conn_res = subprocess.run(
            [docker_cmd, "network", "connect", up_net, ctrl_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        if conn_res.returncode != 0:
            raise RuntimeError(f"Failed connecting controller to uplink network {up_net}: {conn_res.stderr.strip()}")

        insp = subprocess.run(
            [docker_cmd, "inspect", ctrl_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if insp.returncode != 0:
            raise RuntimeError(f"Failed inspecting external egress controller {ctrl_name}")
        cinfo = json.loads(insp.stdout)[0]
        sandbox_ip = str(((cinfo.get("NetworkSettings") or {}).get("Networks") or {}).get(eg_net, {}).get("IPAddress") or "").strip()
        if not sandbox_ip:
            raise RuntimeError(f"Controller {ctrl_name} did not obtain an IP on {eg_net}")

        ready = False
        for _ in range(40):
            check_active_lifecycle(scan_job_id)
            report_lifecycle_waiting_resource(
                scan_job_id,
                resource_kind="external_egress_controller_ready",
            )
            try:
                chk = subprocess.run(
                    [docker_cmd, "exec", ctrl_name, "python3", "-c", f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:{DEFAULT_CONTROL_PORT}/health', timeout=1)"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15.0,
                )
            except subprocess.TimeoutExpired:
                chk = None
            if chk is not None and chk.returncode == 0:
                ready = True
                break
            import time
            time.sleep(0.25)
        if not ready:
            logs = subprocess.run(
                [docker_cmd, "logs", ctrl_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            raise RuntimeError(f"Controller {ctrl_name} failed health readiness: {(logs.stderr or logs.stdout)[-240:]}")
    except Exception:
        try:
            subprocess.run(
                [docker_cmd, "rm", "-f", ctrl_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15.0,
            )
        except Exception:
            pass
        raise

    spec = EgressControllerSpec(
        network_name=eg_net,
        proxy_endpoint=f"http://{ctrl_name}:{DEFAULT_CONTROL_PORT}/health",
        enforced_protocols=ENFORCED_EXTERNAL_PROTOCOLS,
        controller_id=ctrl_name,
        controller_mode="external_scoped_egress",
        http_proxy_endpoint=f"http://{ctrl_name}:{DEFAULT_HTTP_PROXY_PORT}",
        socks5_proxy_endpoint=f"socks5://{ctrl_name}:{DEFAULT_SOCKS5_PORT}",
        dns_resolver_endpoint=f"{sandbox_ip}:{DEFAULT_DNS_PORT}",
    )
    return ExternalEgressHandle(
        controller_id=ctrl_name,
        egress_network=eg_net,
        uplink_network=up_net,
        sandbox_ip=sandbox_ip,
        spec=spec,
    )


def stop_external_egress_controller(handle: Optional[ExternalEgressHandle]) -> None:
    if handle is None:
        return
    try:
        subprocess.run(
            [get_docker_cmd(), "rm", "-f", handle.controller_id],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10.0,
        )
    except Exception:
        pass


async def _serve_forever() -> None:
    controller_id = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_ID") or "ys-external-egress-controller").strip()
    network_name = (os.getenv("YEMENSCAN_EXT_EGRESS_NETWORK") or DEFAULT_EXT_EGRESS_NETWORK).strip()
    raw_scopes = (os.getenv("YEMENSCAN_EGRESS_AUTHORIZED_SCOPES") or "[]").strip()
    scopes = json.loads(raw_scopes) if raw_scopes else []
    control_port = int(os.getenv("YEMENSCAN_EGRESS_CONTROL_PORT") or DEFAULT_CONTROL_PORT)
    http_proxy_port = int(os.getenv("YEMENSCAN_EGRESS_HTTP_PROXY_PORT") or DEFAULT_HTTP_PROXY_PORT)
    socks5_port = int(os.getenv("YEMENSCAN_EGRESS_SOCKS5_PORT") or DEFAULT_SOCKS5_PORT)
    dns_port = int(os.getenv("YEMENSCAN_EGRESS_DNS_PORT") or DEFAULT_DNS_PORT)
    upstream_dns = (os.getenv("YEMENSCAN_EGRESS_UPSTREAM_DNS") or DEFAULT_UPSTREAM_DNS).strip()

    runtime = ExternalEgressControllerRuntime(
        controller_id=controller_id,
        network_name=network_name,
        authorized_scopes=scopes,
        control_port=control_port,
        http_proxy_port=http_proxy_port,
        socks5_port=socks5_port,
        dns_port=dns_port,
        upstream_dns=upstream_dns,
        test_upstream_map=_load_dev_test_upstream_map(),
    )

    loop = asyncio.get_running_loop()
    srv_ctrl = await asyncio.start_server(runtime.handle_control, "0.0.0.0", control_port)
    srv_http = await asyncio.start_server(runtime.handle_http_proxy, "0.0.0.0", http_proxy_port)
    srv_socks = await asyncio.start_server(runtime.handle_socks5, "0.0.0.0", socks5_port)
    srv_dns_tcp = await asyncio.start_server(runtime.handle_dns_tcp, "0.0.0.0", dns_port)
    dns_udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: _DnsUdpProtocol(runtime),
        local_addr=("0.0.0.0", dns_port),
    )

    stop_event = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    logger.info(
        "External egress controller %s listening (control=%s http=%s socks5=%s dns=%s scopes=%s)",
        controller_id, control_port, http_proxy_port, socks5_port, dns_port, runtime.authorized_scopes,
    )
    try:
        await stop_event.wait()
    finally:
        try:
            logger.info(
                "External egress controller %s shutdown DNS summary: %s",
                controller_id,
                json.dumps(runtime.get_dns_diagnostics(), ensure_ascii=False),
            )
        except Exception:
            pass
        dns_udp_transport.close()
        for srv in (srv_ctrl, srv_http, srv_socks, srv_dns_tcp):
            srv.close()
            await srv.wait_closed()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    asyncio.run(_serve_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
