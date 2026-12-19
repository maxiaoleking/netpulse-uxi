"""Passive 802.11 Air-Side Monitor (WLAN-Pi / AirWatch style).

Reads raw Radiotap + 802.11 frames from a monitor interface (e.g. mon0) via AF_PACKET
for a bounded sampling window (e.g. 3s) so CPU stays <1% and it coexists peacefully
with any existing channel-hopping monitor daemon (like wsa-airmon).
"""

from __future__ import annotations

import select
import socket
import time
from typing import Any, Dict, List, Optional

from netpulse.common.protocol_codecs import decode_radiotap_80211


ETH_P_ALL = 0x0003


def capture_air_snapshot(
    iface: str,
    probe_id: str,
    duration_sec: float = 5.0,
    max_frames: int = 4000,
    known_ssids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Sample raw 802.11 frames from monitor interface and decode RF & IE intelligence."""
    if not iface:
        return {"ts": time.time(), "probe_id": probe_id, "iface": "", "total_frames": 0, "retry_pct": 0.0, "deauth_count": 0, "disassoc_count": 0, "channel_util_pct": 0.0, "bssids": [], "channels": [], "anomalies": []}

    bssids: Dict[str, Dict[str, Any]] = {}
    channels: Dict[int, Dict[str, Any]] = {}
    total_frames = 0
    data_frames = 0
    data_retries = 0
    deauth_count = 0
    disassoc_count = 0
    deauth_reasons: Dict[str, int] = {}

    sock = None
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.bind((iface, 0))
        sock.setblocking(False)
        deadline = time.perf_counter() + duration_sec
        while total_frames < max_frames:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            r, _, _ = select.select([sock], [], [], min(0.15, rem))
            if not r:
                continue
            try:
                raw = sock.recv(4096)
            except OSError:
                break
            dec = decode_radiotap_80211(raw)
            if not dec:
                continue
            total_frames += 1

            ch = dec.get("channel") or 0
            if ch > 0:
                c = channels.setdefault(ch, {"channel": ch, "frames": 0, "retries": 0, "bssids": set(), "qbss_utils": []})
                c["frames"] += 1
                if dec.get("retry"):
                    c["retries"] += 1

            kind = dec.get("kind")
            if kind == "data":
                data_frames += 1
                if dec.get("retry"):
                    data_retries += 1
            elif kind in ("deauth", "disassoc"):
                if kind == "deauth":
                    deauth_count += 1
                else:
                    disassoc_count += 1
                rt = dec.get("reason_text", "Unknown")
                deauth_reasons[rt] = deauth_reasons.get(rt, 0) + 1
            elif kind in ("beacon", "probe_resp") and dec.get("bssid"):
                bssid = dec["bssid"]
                b = bssids.get(bssid, {
                    "bssid": bssid,
                    "ssid": dec.get("ssid", ""),
                    "channel": ch,
                    "width_mhz": dec.get("channel_width_mhz", 20),
                    "wifi_gen": dec.get("wifi_gen", ""),
                    "security": dec.get("security", "Open"),
                    "dot11k": bool(dec.get("dot11k")),
                    "dot11v": bool(dec.get("dot11v")),
                    "dot11r": bool(dec.get("dot11r")),
                    "dot11w_pmf": bool(dec.get("dot11w_pmf")),
                    "rssi_dbm": dec.get("rssi_dbm"),
                    "qbss_util_pct": dec.get("qbss_util_pct"),
                    "qbss_stations": dec.get("qbss_stations"),
                    "beacons": 0,
                })
                if dec.get("ssid"):
                    b["ssid"] = dec["ssid"]
                if dec.get("rssi_dbm") is not None:
                    b["rssi_dbm"] = dec["rssi_dbm"]
                if dec.get("qbss_util_pct") is not None:
                    b["qbss_util_pct"] = dec["qbss_util_pct"]
                    b["qbss_stations"] = dec.get("qbss_stations")
                    if ch in channels:
                        channels[ch]["qbss_utils"].append(dec["qbss_util_pct"])
                b["beacons"] += 1
                bssids[bssid] = b
                if ch in channels:
                    channels[ch]["bssids"].add(bssid)
    except Exception:
        pass
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

    retry_pct = round(data_retries * 100.0 / data_frames, 2) if data_frames > 0 else 0.0
    ch_list = []
    util_samples = []
    for ch_num, c in sorted(channels.items()):
        avg_u = round(sum(c["qbss_utils"]) / len(c["qbss_utils"]), 1) if c["qbss_utils"] else 0.0
        if avg_u > 0:
            util_samples.append(avg_u)
        ch_list.append({
            "channel": ch_num,
            "frames": c["frames"],
            "retry_pct": round(c["retries"] * 100.0 / max(1, c["frames"]), 1),
            "bssid_count": len(c["bssids"]),
            "util_pct": avg_u,
        })

    overall_util = round(max(util_samples), 1) if util_samples else 0.0
    bssid_list = sorted(bssids.values(), key=lambda x: (x.get("rssi_dbm") if x.get("rssi_dbm") is not None else -120), reverse=True)[:60]

    anomalies = []
    if deauth_count >= 10:
        anomalies.append({
            "category": "deauth_storm",
            "severity": "critical",
            "title": f"空口捕获 Deauth 风暴 ({deauth_count} 帧/{duration_sec:.0f}s)",
            "detail": f"监听口 {iface} 检测到高频 Deauth 帧，原因分布: {deauth_reasons}",
            "evidence": {"deauth_count": deauth_count, "disassoc_count": disassoc_count, "reasons": deauth_reasons},
        })

    # Evil Twin / Open Downgrade check against known corporate SSIDs
    if known_ssids:
        known_set = {s for s in known_ssids if s}
        for b in bssid_list:
            if b["ssid"] in known_set and b["security"] == "Open":
                anomalies.append({
                    "category": "rogue_ap",
                    "severity": "critical",
                    "title": f"疑似 Evil Twin / Rogue AP: '{b['ssid']}' ({b['bssid']})",
                    "detail": f"已知 SSID '{b['ssid']}' 被未知开放热点 (Open) 广播，信道 {b['channel']}，RSSI {b['rssi_dbm']} dBm",
                    "evidence": b,
                })

    return {
        "ts": time.time(),
        "probe_id": probe_id,
        "iface": iface,
        "total_frames": total_frames,
        "retry_pct": retry_pct,
        "deauth_count": deauth_count,
        "disassoc_count": disassoc_count,
        "deauth_reasons": deauth_reasons,
        "channel_util_pct": overall_util,
        "bssids": bssid_list,
        "channels": ch_list,
        "anomalies": anomalies,
    }
