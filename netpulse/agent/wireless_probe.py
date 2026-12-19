"""Wireless RF Telemetry & Aruba UXI-Style Multi-SSID Full Onboarding State Machine."""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

from netpulse.agent.wired_probe import (
    get_iface_ipv4,
    probe_captive_portal,
    probe_dhcp_dora_non_disruptive,
    probe_dns_via_iface,
    probe_http_waterfall,
    run_cmd,
)
from netpulse.common.protocol_codecs import freq_to_channel


def collect_wifi_rf(iface: str) -> Dict[str, Any]:
    """Collect real-time nl80211/iw RF link & station counters (RSSI, MCS, retries, tx_failed)."""
    rf: Dict[str, Any] = {
        "iface": iface,
        "connected": False,
        "ssid": "",
        "bssid": "",
        "freq_mhz": 0,
        "channel": 0,
        "signal_dbm": None,
        "tx_bitrate": "",
        "tx_bitrate_mbps": None,
        "rx_bitrate": "",
        "rx_bitrate_mbps": None,
        "tx_packets": 0,
        "tx_retries": 0,
        "tx_failed": 0,
        "tx_retry_pct": 0.0,
        "beacon_loss": 0,
    }
    if not iface:
        return rf

    rc, out, _ = run_cmd(["iw", "dev", iface, "link"], timeout=4)
    if rc == 0 and "Connected to" in out:
        rf["connected"] = True
        m_bssid = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", out)
        if m_bssid:
            rf["bssid"] = m_bssid.group(1).lower()
        m_ssid = re.search(r"SSID:\s*(.+)", out)
        if m_ssid:
            rf["ssid"] = m_ssid.group(1).strip()
        m_freq = re.search(r"freq:\s*([\d.]+)", out)
        if m_freq:
            rf["freq_mhz"] = int(float(m_freq.group(1)))
            rf["channel"] = freq_to_channel(rf["freq_mhz"])
        m_sig = re.search(r"signal:\s*(-?\d+)\s*dBm", out)
        if m_sig:
            rf["signal_dbm"] = int(m_sig.group(1))
        m_tx = re.search(r"tx bitrate:\s*(.+)", out)
        if m_tx:
            rf["tx_bitrate"] = m_tx.group(1).strip()
            m_num = re.search(r"([\d.]+)\s*MBit/s", rf["tx_bitrate"])
            if m_num:
                rf["tx_bitrate_mbps"] = float(m_num.group(1))
        m_rx = re.search(r"rx bitrate:\s*(.+)", out)
        if m_rx:
            rf["rx_bitrate"] = m_rx.group(1).strip()
            m_num = re.search(r"([\d.]+)\s*MBit/s", rf["rx_bitrate"])
            if m_num:
                rf["rx_bitrate_mbps"] = float(m_num.group(1))

    # Station dump for TX retries, TX failed, beacon loss
    rc2, out2, _ = run_cmd(["iw", "dev", iface, "station", "dump"], timeout=4)
    if rc2 == 0 and out2:
        for field, key in (
            (r"tx packets:\s*(\d+)", "tx_packets"),
            (r"tx retries:\s*(\d+)", "tx_retries"),
            (r"tx failed:\s*(\d+)", "tx_failed"),
            (r"beacon loss:\s*(\d+)", "beacon_loss"),
        ):
            m = re.search(field, out2)
            if m:
                rf[key] = int(m.group(1))
        if rf["tx_packets"] > 0:
            rf["tx_retry_pct"] = round(rf["tx_retries"] * 100.0 / (rf["tx_packets"] + rf["tx_retries"]), 2)

    return rf


def discover_saved_wifi_profiles() -> List[str]:
    """List NetworkManager saved wireless connection profiles (e.g., leo_home)."""
    rc, out, _ = run_cmd(["nmcli", "-t", "-f", "NAME,TYPE", "con", "show"], timeout=4)
    profiles = []
    if rc == 0:
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and "wireless" in parts[1]:
                profiles.append(parts[0])
    return profiles


def run_onboarding_cycle(iface: str, ssid_profile: Dict[str, Any], cfg: Dict[str, Any], probe_id: str) -> Dict[str, Any]:
    """Execute Aruba UXI-style real client onboarding state machine on dedicated Wi-Fi interface.

    Stages timed:
      1. scan_ms       : Scan airspace for target SSID/BSSID
      2. l2_assoc_ms   : Disconnect & re-associate (802.11 Auth + Assoc + 4-Way / 802.1X)
      3. dhcp_ms       : IPv4 lease acquisition + DORA check
      4. portal_ms     : Captive Portal 204 verification
      5. dns_ms        : Raw DNS resolution on wlan interface
      6. http_ms       : HTTPS TTFB verification on wlan interface
    """
    t_total_start = time.perf_counter()
    phases: Dict[str, Optional[float]] = {
        "scan_ms": None,
        "l2_assoc_ms": None,
        "dhcp_ms": None,
        "portal_ms": None,
        "dns_ms": None,
        "http_ms": None,
    }

    target_ssid = (ssid_profile.get("ssid") or "").strip()
    saved_profiles = discover_saved_wifi_profiles()
    current_rf = collect_wifi_rf(iface)
    restore_profile = current_rf.get("ssid") or (saved_profiles[0] if saved_profiles else "")

    # Auto-inherit current profile if configured as auto
    if not target_ssid:
        target_ssid = restore_profile

    if not iface or not target_ssid:
        return {
            "ts": time.time(),
            "probe_id": probe_id,
            "ssid": target_ssid or "unconfigured",
            "bssid": "",
            "channel": 0,
            "success": False,
            "failed_stage": "config",
            "total_ms": 0.0,
            "phases": phases,
            "error_msg": "No Wi-Fi interface or SSID profile available",
        }

    # Stage 1: Scan
    t0 = time.perf_counter()
    run_cmd(["nmcli", "dev", "wifi", "rescan", "ifname", iface], timeout=8)
    phases["scan_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)

    # Stage 2: Real Disconnect & Re-Associate (802.11 Auth + Assoc + 4-Way / 802.1X)
    full_reassoc = ssid_profile.get("full_reassoc", True)
    t1 = time.perf_counter()
    if full_reassoc:
        bssid_lock = (ssid_profile.get("bssid_lock") or "").strip()
        password = (ssid_profile.get("password") or "").strip()

        if target_ssid in saved_profiles and not password and not bssid_lock:
            run_cmd(["nmcli", "con", "down", target_ssid], timeout=8)
            time.sleep(0.5)
            rc_conn, out_conn, err_conn = run_cmd(["nmcli", "--wait", "25", "con", "up", target_ssid, "ifname", iface], timeout=28)
        else:
            run_cmd(["nmcli", "dev", "disconnect", iface], timeout=6)
            time.sleep(0.5)
            cmd = ["nmcli", "--wait", "25", "dev", "wifi", "connect", target_ssid, "ifname", iface]
            if password:
                cmd += ["password", password]
            if bssid_lock:
                cmd += ["bssid", bssid_lock]
            rc_conn, out_conn, err_conn = run_cmd(cmd, timeout=28)

        phases["l2_assoc_ms"] = round((time.perf_counter() - t1) * 1000.0, 1)
        if rc_conn != 0:
            # Always restore saved profile so wireless never stays disconnected
            if restore_profile and restore_profile in saved_profiles:
                run_cmd(["nmcli", "--wait", "20", "con", "up", restore_profile, "ifname", iface], timeout=22)
            return {
                "ts": time.time(),
                "probe_id": probe_id,
                "ssid": target_ssid,
                "bssid": "",
                "channel": 0,
                "success": False,
                "failed_stage": "802.11_auth_assoc",
                "total_ms": round((time.perf_counter() - t_total_start) * 1000.0, 1),
                "phases": phases,
                "error_msg": (err_conn or out_conn).strip()[:200],
            }
    else:
        phases["l2_assoc_ms"] = 0.0

    # Stage 3: DHCP IPv4 Acquisition + Policy Route Restore + DORA timing
    t2 = time.perf_counter()
    ip = ""
    for _ in range(25):
        ip = get_iface_ipv4(iface)
        if ip:
            break
        time.sleep(0.2)
    # Restore Linux Policy-Based Routing table if host has uxi-wlan0-route.sh
    if ip and iface == "wlan0":
        run_cmd(["/usr/local/sbin/uxi-wlan0-route.sh"], timeout=5)
    dhcp_wait_ms = (time.perf_counter() - t2) * 1000.0
    dora = probe_dhcp_dora_non_disruptive(iface, timeout=1.2)
    phases["dhcp_ms"] = round(dora["offer_ms"] if dora.get("ok") and dora.get("offer_ms") else dhcp_wait_ms, 1)

    rf_after = collect_wifi_rf(iface)
    if not ip:
        return {
            "ts": time.time(),
            "probe_id": probe_id,
            "ssid": target_ssid,
            "bssid": rf_after.get("bssid", ""),
            "channel": rf_after.get("channel", 0),
            "success": False,
            "failed_stage": "dhcp",
            "total_ms": round((time.perf_counter() - t_total_start) * 1000.0, 1),
            "phases": phases,
            "error_msg": "Connected to L2 but failed to obtain IPv4 lease via DHCP",
        }

    # Stage 4: Captive Portal
    portal = probe_captive_portal(iface, cfg.get("captive_portal_url", "http://connect.rom.miui.com/generate_204"))
    phases["portal_ms"] = portal.get("ms")
    if portal.get("portal_detected"):
        return {
            "ts": time.time(),
            "probe_id": probe_id,
            "ssid": target_ssid,
            "bssid": rf_after.get("bssid", ""),
            "channel": rf_after.get("channel", 0),
            "success": False,
            "failed_stage": "captive_portal",
            "total_ms": round((time.perf_counter() - t_total_start) * 1000.0, 1),
            "phases": phases,
            "error_msg": f"Captive portal intercepted HTTP 204 (HTTP {portal.get('http_code')} -> {portal.get('redirect_url', '')})",
        }

    # Stage 5: DNS
    dns_srv = (cfg.get("dns_servers") or ["223.5.5.5"])[0]
    dns_dom = (cfg.get("dns_domains") or ["www.baidu.com"])[0]
    dns_res = probe_dns_via_iface(iface, dns_srv, dns_dom, timeout=2.5)
    phases["dns_ms"] = dns_res.get("ms")
    if not dns_res.get("ok"):
        return {
            "ts": time.time(),
            "probe_id": probe_id,
            "ssid": target_ssid,
            "bssid": rf_after.get("bssid", ""),
            "channel": rf_after.get("channel", 0),
            "success": False,
            "failed_stage": "dns",
            "total_ms": round((time.perf_counter() - t_total_start) * 1000.0, 1),
            "phases": phases,
            "error_msg": f"DNS failed on {dns_srv} ({dns_res.get('rcode')})",
        }

    # Stage 6: HTTP(S) Application
    http_url = (cfg.get("http_targets") or [{"url": "https://www.baidu.com"}])[0]["url"]
    http_res = probe_http_waterfall(iface, http_url, timeout=5.0)
    phases["http_ms"] = http_res.get("total_ms")
    success = bool(http_res.get("ok"))

    return {
        "ts": time.time(),
        "probe_id": probe_id,
        "ssid": rf_after.get("ssid") or target_ssid,
        "bssid": rf_after.get("bssid", ""),
        "channel": rf_after.get("channel", 0),
        "success": success,
        "failed_stage": "" if success else "http",
        "total_ms": round((time.perf_counter() - t_total_start) * 1000.0, 1),
        "phases": phases,
        "error_msg": "" if success else f"HTTP probe failed: {http_res.get('error', http_res.get('code'))}",
    }
