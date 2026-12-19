"""Auto-Triggered & On-Demand Bounded PCAP Capture + Automated Protocol Triage."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from typing import Any, Dict

from netpulse.agent.wired_probe import run_cmd


def capture_and_triage(
    iface: str,
    trigger_reason: str,
    duration_sec: int = 8,
    max_packets: int = 1200,
    bpf_filter: str = "",
) -> Dict[str, Any]:
    """Capture bounded PCAP via tcpdump and produce automated protocol triage via tshark."""
    if not iface:
        return {"ok": False, "error": "no_iface"}

    fd, tmp_path = tempfile.mkstemp(prefix="netpulse_", suffix=".pcap")
    os.close(fd)

    cmd = ["tcpdump", "-i", iface, "-c", str(max_packets), "-w", tmp_path, "-q"]
    if bpf_filter:
        cmd.extend(bpf_filter.split())

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            proc.wait(timeout=duration_sec)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    except Exception as exc:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        return {"ok": False, "error": str(exc)}

    if not os.path.exists(tmp_path) or os.path.getsize(tmp_path) == 0:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        return {"ok": False, "error": "empty_capture"}

    triage = _triage_pcap_tshark(tmp_path)
    return {
        "ok": True,
        "file_path": tmp_path,
        "iface": iface,
        "trigger_reason": trigger_reason,
        "size_bytes": os.path.getsize(tmp_path),
        "packet_count": triage.get("packet_count", 0),
        "triage": triage,
    }


def _triage_pcap_tshark(pcap_path: str) -> Dict[str, Any]:
    """Summarize DHCP, DNS, EAPOL, TCP RST/Retrans, and 802.11 Deauth from PCAP."""
    summary: Dict[str, Any] = {
        "packet_count": 0,
        "protocols": {},
        "dns_errors": 0,
        "tcp_resets": 0,
        "tcp_retrans": 0,
        "dhcp_frames": 0,
        "eapol_frames": 0,
        "deauth_frames": 0,
        "highlights": [],
    }
    rc, out, _ = run_cmd(
        [
            "tshark", "-r", pcap_path, "-T", "fields",
            "-e", "_ws.col.Protocol",
            "-e", "dns.flags.rcode",
            "-e", "tcp.flags.reset",
            "-e", "tcp.analysis.retransmission",
            "-e", "wlan.fc.type_subtype",
        ],
        timeout=12,
    )
    if rc != 0:
        return summary

    for line in out.splitlines():
        if not line.strip():
            continue
        summary["packet_count"] += 1
        parts = line.split("\t")
        proto = parts[0] if len(parts) > 0 else ""
        dns_rc = parts[1] if len(parts) > 1 else ""
        tcp_rst = parts[2] if len(parts) > 2 else ""
        tcp_ret = parts[3] if len(parts) > 3 else ""
        wlan_sub = parts[4] if len(parts) > 4 else ""

        if proto:
            summary["protocols"][proto] = summary["protocols"].get(proto, 0) + 1
        if proto in ("DHCP", "BOOTP"):
            summary["dhcp_frames"] += 1
        if proto == "EAPOL":
            summary["eapol_frames"] += 1
        if dns_rc and dns_rc != "0":
            summary["dns_errors"] += 1
        if tcp_rst == "1":
            summary["tcp_resets"] += 1
        if tcp_ret:
            summary["tcp_retrans"] += 1
        if wlan_sub in ("0x000c", "12", "0x000a", "10"):
            summary["deauth_frames"] += 1

    if summary["deauth_frames"] > 0:
        summary["highlights"].append(f"捕获 {summary['deauth_frames']} 帧 802.11 Deauth/Disassoc")
    if summary["tcp_retrans"] > 5:
        summary["highlights"].append(f"捕获 {summary['tcp_retrans']} 次 TCP 重传")
    if summary["tcp_resets"] > 3:
        summary["highlights"].append(f"捕获 {summary['tcp_resets']} 次 TCP RST 断连")
    if summary["dns_errors"] > 0:
        summary["highlights"].append(f"捕获 {summary['dns_errors']} 次 DNS 异常响应 (NXDOMAIN/SERVFAIL)")
    if summary["eapol_frames"] > 0:
        summary["highlights"].append(f"捕获 {summary['eapol_frames']} 帧 EAPOL 四次握手/802.1X 认证报文")
    if summary["dhcp_frames"] > 0:
        summary["highlights"].append(f"捕获 {summary['dhcp_frames']} 帧 DHCP 交互报文")
    if not summary["highlights"]:
        summary["highlights"].append(f"共捕获 {summary['packet_count']} 帧，未检出明显协议异常")

    return summary
