"""Ragnar-Inspired L1-L7 LAN Asset Discovery & Defensive Anomaly Auditor.

Purely defensive & troubleshooting-focused (no offensive/exploitation modules):
- Discovers local ARP/NDP neighbors, gateways, and common enterprise service ports.
- Tracks IP <-> MAC history to detect ARP Spoofing / IP-MAC Flapping & Gateway MAC changes.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import time
from typing import Any, Dict, List, Tuple

from netpulse.agent.wired_probe import get_iface_gateway, run_cmd


COMMON_PORTS: List[Tuple[int, str]] = [
    (22, "SSH"),
    (53, "DNS"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (3389, "RDP"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
]


class LanDiscoveryAuditor:
    """Stateful LAN neighbor & anomaly auditor."""

    def __init__(self) -> None:
        self._ip_mac_history: Dict[str, str] = {}
        self._gw_mac: Dict[str, str] = {}

    def _read_arp_table(self) -> List[Dict[str, Any]]:
        rc, out, _ = run_cmd(["ip", "-4", "neigh", "show"], timeout=4)
        hosts = []
        if rc != 0:
            return hosts
        for line in out.splitlines():
            # e.g. 172.16.2.254 dev eth1 lladdr 48:bd:3d:46:8c:87 REACHABLE
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", line.strip())
            if m:
                ip, iface, mac, state = m.groups()
                if state in ("FAILED", "INCOMPLETE"):
                    continue
                hosts.append({"ip": ip, "iface": iface, "mac": mac.lower(), "state": state})
        return hosts

    async def _scan_ports(self, ip: str, timeout: float = 0.25) -> Tuple[List[int], List[str]]:
        open_ports: List[int] = []
        services: List[str] = []

        async def _check(port: int, svc: str) -> None:
            try:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                open_ports.append(port)
                services.append(svc)
            except Exception:
                pass

        await asyncio.gather(*[_check(p, s) for p, s in COMMON_PORTS])
        open_ports.sort()
        return open_ports, services

    async def run_scan(self, wired_iface: str, wireless_iface: str) -> Dict[str, Any]:
        """Collect ARP neighbors, scan lightweight service ports, and detect L2 anomalies."""
        gateways = set()
        for iface in (wired_iface, wireless_iface):
            if iface:
                gw = get_iface_gateway(iface)
                if gw:
                    gateways.add(gw)

        neighbors = self._read_arp_table()
        anomalies: List[Dict[str, Any]] = []
        mac_to_ips: Dict[str, List[str]] = {}

        enriched: List[Dict[str, Any]] = []
        for n in neighbors[:48]:
            ip = n["ip"]
            mac = n["mac"]
            is_gw = ip in gateways
            mac_to_ips.setdefault(mac, []).append(ip)

            # Detect IP -> MAC flapping (ARP Spoofing / IP Conflict)
            prev_mac = self._ip_mac_history.get(ip)
            if prev_mac and prev_mac != mac:
                anomalies.append({
                    "category": "arp_spoof",
                    "severity": "critical" if is_gw else "warning",
                    "title": f"{'网关' if is_gw else '主机'} {ip} MAC 地址跳变（疑似 ARP 欺骗/IP 冲突）",
                    "detail": f"IP {ip} 的 MAC 从 {prev_mac} 变更为 {mac}（接口 {n['iface']}）",
                    "evidence": {"ip": ip, "old_mac": prev_mac, "new_mac": mac, "is_gateway": is_gw},
                })
            self._ip_mac_history[ip] = mac
            if is_gw:
                self._gw_mac[ip] = mac

            # Reverse DNS / hostname (non-blocking best-effort)
            hostname = ""
            try:
                hostname = socket.getfqdn(ip)
                if hostname == ip:
                    hostname = ""
            except Exception:
                pass

            ports, svcs = await self._scan_ports(ip)
            enriched.append({
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "iface": n["iface"],
                "open_ports": ports,
                "services": svcs,
                "is_gateway": is_gw,
            })

        return {"ts": time.time(), "hosts": enriched, "anomalies": anomalies}
