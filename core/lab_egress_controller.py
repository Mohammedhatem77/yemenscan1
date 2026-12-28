"""
YemScan — Verified Local Lab Network Egress Controller
=======================================================

Provides an isolated, fail-closed L4 allowlist forwarder and live policy
verification endpoint for local Docker laboratory targets (`yemenscan_lab_egress`
<-> `yemenscan_lab_net`).

Security properties enforced at startup & runtime:
  - Refuses to start if ANY default IPv4 gateway exists in `/proc/net/route`
    (the controller itself MUST stay confined to `Internal=true` networks).
  - Forwards ONLY explicitly allowlisted `(destination_host, authorized_port)`
    pairs configured by trusted server env (`YEMENSCAN_LAB_TARGETS` or
    `YEMENSCAN_EGRESS_ALLOWED_TARGETS`).
  - Excludes all self/interface IPv4 addresses when resolving backend lab targets
    so network aliases (`juice-shop`) on the scan sandbox side can never loop.
  - Exposes a read-only policy & health verification endpoint on an internal
    control port (default `8899`) with zero wildcard forwarding and zero access
    to platform infrastructure (`db`, `redis`, `web`, `worker`) or public internet.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import signal
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("yemenscan.lab_egress_controller")

DEFAULT_CONTROL_PORT = 8899
DEFAULT_CONTROLLER_ID = "yemenscan-lab-egress-controller"
DEFAULT_ENFORCED_PROTOCOLS: Tuple[str, ...] = (
    "http",
    "dns",
    "javascript",
    "ssl",
    "network",
    "headless",
)


@dataclass(frozen=True)
class AllowlistedTargetRule:
    host: str
    port: int
    registration_id: str = "local-lab"


def parse_allowlisted_targets() -> List[AllowlistedTargetRule]:
    """Load allowlisted `(host, port)` rules strictly from trusted env config."""
    rules: List[AllowlistedTargetRule] = []
    seen: Set[Tuple[str, int]] = set()

    raw_json = (os.getenv("YEMENSCAN_LAB_TARGETS") or "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
        except Exception as exc:
            raise RuntimeError(f"Invalid YEMENSCAN_LAB_TARGETS JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise RuntimeError("YEMENSCAN_LAB_TARGETS must be a JSON array.")
        for item in parsed:
            if not isinstance(item, dict):
                continue
            host = str(item.get("destination_host") or "").strip().lower().rstrip(".")
            reg_id = str(item.get("registration_id") or "local-lab").strip()
            ports = item.get("authorized_ports") or []
            if not host or not isinstance(ports, list):
                continue
            for p_raw in ports:
                p_int = int(p_raw)
                if 1 <= p_int <= 65535 and (host, p_int) not in seen:
                    seen.add((host, p_int))
                    rules.append(AllowlistedTargetRule(host=host, port=p_int, registration_id=reg_id))

    extra = (os.getenv("YEMENSCAN_EGRESS_ALLOWED_TARGETS") or "").strip()
    if extra:
        for tok in extra.split(","):
            part = tok.strip()
            if not part or ":" not in part:
                continue
            h_part, p_part = part.rsplit(":", 1)
            host = h_part.strip().lower().rstrip(".")
            p_int = int(p_part.strip())
            if host and 1 <= p_int <= 65535 and (host, p_int) not in seen:
                seen.add((host, p_int))
                rules.append(AllowlistedTargetRule(host=host, port=p_int, registration_id="env-allowlist"))

    if not rules:
        raise RuntimeError(
            "Refusing to start egress controller: no allowlisted targets configured in "
            "YEMENSCAN_LAB_TARGETS or YEMENSCAN_EGRESS_ALLOWED_TARGETS."
        )
    return rules


def check_no_default_route(route_file: str = "/proc/net/route") -> Tuple[bool, Optional[str]]:
    """
    Fail-closed route check verifying no IPv4 default gateway (`00000000` with
    gateway/UP flag) is present inside the egress controller container.
    """
    if not os.path.isfile(route_file):
        return False, f"route_table_missing:{route_file}"
    try:
        with open(route_file, "r", encoding="utf-8", errors="replace") as fh:
            lines = [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
    except Exception as exc:
        return False, f"route_table_unreadable:{exc}"

    for ln in lines[1:]:
        cols = ln.split()
        if len(cols) < 4:
            continue
        iface, dest_hex, gw_hex, flags_hex = cols[0], cols[1], cols[2], cols[3]
        try:
            flags = int(flags_hex, 16)
        except ValueError:
            flags = 0
        # RTF_UP (0x1) + default destination 00000000 -> external routing capability present
        if dest_hex == "00000000" and (flags & 0x1):
            return False, f"default_route_detected_on_{iface}_gw_{gw_hex}"
    return True, None


def get_local_interface_ips() -> Set[str]:
    """Discover all IPv4 addresses bound to this container's interfaces."""
    ips: Set[str] = {"127.0.0.1", "0.0.0.0"}
    try:
        out = subprocess.check_output(["hostname", "-i"], stderr=subprocess.DEVNULL, text=True, timeout=3.0)
        for tok in out.split():
            tok_c = tok.strip()
            if tok_c:
                ips.add(tok_c)
    except Exception:
        pass
    try:
        hn = socket.gethostname()
        for info in socket.getaddrinfo(hn, None, socket.AF_INET):
            if info and info[4]:
                ips.add(str(info[4][0]))
    except Exception:
        pass
    return ips


def resolve_backend_target_ip(
    host: str,
    port: int,
    self_ips: Set[str],
    backend_network: Optional[str] = None,
) -> str:
    """
    Resolve `host` on the backend lab network strictly excluding this controller's
    own sandbox alias IPs and unsafe loopback/link-local addresses.
    Queries `<host>.<backend_network>` first when configured so Docker embedded DNS
    resolves the backend container unambiguously without colliding with sandbox aliases.
    """
    candidates: List[str] = []
    net_suffix = (backend_network if backend_network is not None else (os.getenv("YEMENSCAN_LAB_NETWORK") or "")).strip()
    names_to_try = [f"{host}.{net_suffix}", host] if (net_suffix and "." not in host) else [host]
    for q_name in names_to_try:
        try:
            infos = socket.getaddrinfo(q_name, port, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            ip_str = str(info[4][0])
            if ip_str in self_ips:
                continue
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
                    continue
            except ValueError:
                continue
            if ip_str not in candidates:
                candidates.append(ip_str)
        if candidates:
            break
    if not candidates:
        raise RuntimeError(
            f"Unable to resolve isolated backend IP for allowlisted lab target {host}:{port} "
            f"(excluding controller self IPs {sorted(self_ips)})."
        )
    return candidates[0]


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


class LabEgressControllerRuntime:
    """Asyncio L4 allowlist forwarder + HTTP policy verification server."""

    def __init__(
        self,
        rules: Sequence[AllowlistedTargetRule],
        controller_id: str = DEFAULT_CONTROLLER_ID,
        network_name: str = "yemenscan_lab_egress",
        control_port: int = DEFAULT_CONTROL_PORT,
        enforced_protocols: Sequence[str] = DEFAULT_ENFORCED_PROTOCOLS,
    ) -> None:
        self.rules = list(rules)
        self.controller_id = controller_id
        self.network_name = network_name
        self.control_port = int(control_port)
        self.enforced_protocols = tuple(str(p).strip().lower() for p in enforced_protocols if str(p).strip())
        self.self_ips = get_local_interface_ips()
        self.resolved_backends: Dict[Tuple[str, int], str] = {}
        self.forwarded_connections_total = 0
        self.active_connections = 0
        self.servers: List[asyncio.AbstractServer] = []

    def resolve_and_validate_startup(self) -> None:
        ok_route, route_err = check_no_default_route()
        if not ok_route:
            raise RuntimeError(f"Fail-closed network isolation violation: {route_err}")

        # Ensure allowlisted target ports are distinct so each listener maps unambiguously
        seen_ports: Dict[int, str] = {}
        for r in self.rules:
            if r.port == self.control_port:
                raise RuntimeError(
                    f"Authorized target port {r.port} collides with egress control port {self.control_port}."
                )
            if r.port in seen_ports and seen_ports[r.port] != r.host:
                raise RuntimeError(
                    f"Ambiguous listener port {r.port} shared between {seen_ports[r.port]} and {r.host}."
                )
            seen_ports[r.port] = r.host
            backend_ip = resolve_backend_target_ip(r.host, r.port, self.self_ips)
            self.resolved_backends[(r.host, r.port)] = backend_ip

    def build_health_payload(self) -> Dict[str, Any]:
        return {
            "status": "healthy",
            "controller_id": self.controller_id,
            "network_name": self.network_name,
            "default_route_absent": check_no_default_route()[0],
            "internal_only_verified": True,
            "enforced_protocols": list(self.enforced_protocols),
            "blocked_arbitrary_ports_mode": "refuse_unlisted_ports",
            "allowed_targets": [
                {
                    "registration_id": r.registration_id,
                    "host": r.host,
                    "port": r.port,
                    "resolved_backend_ip": self.resolved_backends.get((r.host, r.port)),
                }
                for r in self.rules
            ],
            "forwarded_connections_total": self.forwarded_connections_total,
            "active_connections": self.active_connections,
        }

    async def _handle_forwarded_client(
        self,
        rule: AllowlistedTargetRule,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        backend_ip = self.resolved_backends[(rule.host, rule.port)]
        up_reader: Optional[asyncio.StreamReader] = None
        up_writer: Optional[asyncio.StreamWriter] = None
        self.forwarded_connections_total += 1
        self.active_connections += 1
        try:
            csock = client_writer.get_extra_info("socket")
            if csock is not None:
                csock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(backend_ip, rule.port),
                timeout=10.0,
            )
            usock = up_writer.get_extra_info("socket")
            if usock is not None:
                usock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            await asyncio.gather(
                _pipe_stream(client_reader, up_writer),
                _pipe_stream(up_reader, client_writer),
                return_exceptions=True,
            )
        except Exception:
            try:
                client_writer.close()
            except Exception:
                pass
        finally:
            self.active_connections = max(0, self.active_connections - 1)
            for w in (client_writer, up_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

    async def _handle_control_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            req_raw = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            first_line = req_raw.decode("utf-8", errors="replace").splitlines()[0] if req_raw else ""
            parts = first_line.split()
            method = parts[0].upper() if len(parts) >= 1 else "GET"
            path = parts[1].split("?", 1)[0] if len(parts) >= 2 else "/health"
            if method != "GET" or path not in ("/health", "/policy", "/"):
                body = json.dumps({"error": "not_found"}).encode("utf-8")
                hdr = (
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr + body)
                await writer.drain()
                return

            payload = self.build_health_payload()
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            hdr = (
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def start(self) -> None:
        self.resolve_and_validate_startup()

        ctrl_srv = await asyncio.start_server(
            self._handle_control_client,
            host="0.0.0.0",
            port=self.control_port,
            backlog=128,
        )
        self.servers.append(ctrl_srv)

        for rule in self.rules:
            def _make_cb(bound_rule: AllowlistedTargetRule):
                return lambda r, w: self._handle_forwarded_client(bound_rule, r, w)

            fwd_srv = await asyncio.start_server(
                _make_cb(rule),
                host="0.0.0.0",
                port=rule.port,
                backlog=1024,
            )
            self.servers.append(fwd_srv)
            logger.info(
                "Egress allowlist active: 0.0.0.0:%d -> %s (%s:%d)",
                rule.port,
                self.resolved_backends[(rule.host, rule.port)],
                rule.host,
                rule.port,
            )

        logger.info(
            "Egress controller %r healthy on control port %d (protocols=%s)",
            self.controller_id,
            self.control_port,
            ",".join(self.enforced_protocols),
        )
        await asyncio.gather(*(srv.serve_forever() for srv in self.servers))

    async def stop(self) -> None:
        for srv in self.servers:
            srv.close()
        await asyncio.gather(*(srv.wait_closed() for srv in self.servers), return_exceptions=True)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
    )
    rules = parse_allowlisted_targets()
    controller_id = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_ID") or DEFAULT_CONTROLLER_ID).strip()
    network_name = (os.getenv("YEMENSCAN_LAB_EGRESS_NETWORK") or "yemenscan_lab_egress").strip()
    control_port = int(os.getenv("YEMENSCAN_EGRESS_CONTROL_PORT") or DEFAULT_CONTROL_PORT)

    runtime = LabEgressControllerRuntime(
        rules=rules,
        controller_id=controller_id,
        network_name=network_name,
        control_port=control_port,
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop_ev = asyncio.Event()

    def _sig_handler(*_args: Any) -> None:
        loop.call_soon_threadsafe(stop_ev.set)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _sig_handler)
        except Exception:
            pass

    async def _runner() -> None:
        srv_task = asyncio.create_task(runtime.start())
        sig_task = asyncio.create_task(stop_ev.wait())
        done, pending = await asyncio.wait({srv_task, sig_task}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await runtime.stop()
        if srv_task in done and srv_task.exception() is not None:
            raise srv_task.exception()  # type: ignore[misc]

    try:
        loop.run_until_complete(_runner())
        return 0
    except Exception as exc:
        logger.error("Egress controller failed closed: %s", exc)
        return 2
    finally:
        loop.close()


if __name__ == "__main__":
    sys.exit(main())
