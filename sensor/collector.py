"""Passive local network connection collector for Sentinel X."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from datetime import datetime, timezone

import psutil


@dataclass(frozen=True)
class Connection:
    key: tuple
    event: dict


def _address(value):
    if not value:
        return None, None
    if hasattr(value, "ip") and hasattr(value, "port"):
        return value.ip, value.port
    return value[0], value[1]


def collect_connections() -> list[Connection]:
    """Return externally-addressed TCP/UDP connections visible to this process.

    Passive observation only: this collector never probes or changes traffic.
    """
    observed = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        raise RuntimeError(
            "Cannot inspect system network connections. Try an elevated terminal."
        ) from exc

    for conn in connections:
        remote_ip, remote_port = _address(conn.raddr)
        local_ip, local_port = _address(conn.laddr)
        if not remote_ip or not remote_port or not local_ip:
            continue
        try:
            remote = ipaddress.ip_address(remote_ip)
            ipaddress.ip_address(local_ip)
        except ValueError:
            continue
        if remote.is_loopback or remote.is_unspecified or remote.is_multicast:
            continue

        process_name = None
        if conn.pid:
            try:
                process_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass

        protocol = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        state = (conn.status or "NONE").lower()
        key = (conn.pid, protocol, local_ip, local_port, str(remote), remote_port)
        event = {
            "event_type": "network_connection",
            "source_ip": local_ip,
            "destination_ip": str(remote),
            "severity": "low",
            "description": (
                f"Observed {protocol.upper()} connection from "
                f"{local_ip}:{local_port} to {remote}:{remote_port} (state: {state})."
            ),
            "event_metadata": {
                "sensor": "sentinel-x-host-sensor",
                "sensor_version": "0.1.1",
                "hostname": socket.gethostname(),
                "pid": conn.pid,
                "process_name": process_name,
                "protocol": protocol,
                "local_port": local_port,
                "destination_port": remote_port,
                "connection_state": state,
                "observed_at": datetime.now(timezone.utc).isoformat(),
            },
        }
        observed.append(Connection(key=key, event=event))
    return observed
