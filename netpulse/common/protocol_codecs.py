"""Pure-Python precision network protocol codecs.

Covers:
1. Raw DHCPv4 DISCOVER builder & OFFER/ACK parser (RFC 2131/2132) for non-disruptive
   DORA timing and Rogue DHCP detection.
2. Raw DNS wire-format query builder & response parser (RFC 1035/6891 EDNS0) with
   RCODE, TTL, answer extraction, and latency precision.
3. Radiotap + IEEE 802.11 frame & Information Element (IE) decoder for mon0 passive
   air-side analysis: 802.11k/v/r/w, HT/VHT/HE(Wi-Fi 6)/EHT(Wi-Fi 7), BSS Load
   (QBSS channel utilization & station count), Deauth/Disassoc reason codes.
4. ITU-T G.107 E-Model VoIP MOS calculator.
"""

from __future__ import annotations

import math
import os
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. ITU-T G.107 E-Model VoIP MOS
# ---------------------------------------------------------------------------

def compute_itu_g107_mos(avg_rtt_ms: float, jitter_ms: float, loss_pct: float) -> float:
    """Compute ITU-T G.107 R-factor and MOS (1.0 - 4.5)."""
    one_way = max(0.0, avg_rtt_ms / 2.0) + max(0.0, jitter_ms * 2.0) + 10.0
    if one_way < 160.0:
        id_impair = one_way / 40.0
    else:
        id_impair = (one_way - 120.0) / 10.0
    ie_impair = 2.5 * max(0.0, loss_pct)
    r_factor = max(0.0, min(100.0, 93.2 - id_impair - ie_impair))
    if r_factor <= 0.0:
        return 1.0
    mos = 1.0 + 0.035 * r_factor + 7e-6 * r_factor * (r_factor - 60.0) * (100.0 - r_factor)
    return round(max(1.0, min(4.5, mos)), 2)


# ---------------------------------------------------------------------------
# 2. Raw DHCPv4 (RFC 2131 / 2132)
# ---------------------------------------------------------------------------

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"

DHCP_MSG_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}


def build_dhcp_discover(mac_bytes: bytes, xid: Optional[int] = None, hostname: str = "netpulse-probe") -> Tuple[int, bytes]:
    """Build a standard BOOTP/DHCPv4 DISCOVER packet (broadcast flag set)."""
    if len(mac_bytes) != 6:
        raise ValueError("mac_bytes must be 6 bytes")
    if xid is None:
        xid = struct.unpack("!I", os.urandom(4))[0]

    # op=1 (BOOTREQUEST), htype=1 (Ethernet), hlen=6, hops=0
    # secs=0, flags=0x8000 (Broadcast)
    header = struct.pack(
        "!BBBBIHHIIII",
        1, 1, 6, 0,
        xid,
        0, 0x8000,
        0, 0, 0, 0,
    )
    chaddr = mac_bytes + b"\x00" * 10
    sname_file = b"\x00" * (64 + 128)
    host_b = hostname.encode("ascii", errors="ignore")[:32]
    options = (
        DHCP_MAGIC_COOKIE
        + b"\x35\x01\x01"  # Option 53: DHCP Discover
        + b"\x3d\x07\x01" + mac_bytes  # Option 61: Client ID
        + bytes([12, len(host_b)]) + host_b  # Option 12: Hostname
        + b"\x37\x04\x01\x03\x06\x0f"  # Option 55: Parameter Request List (Mask, Router, DNS, Domain)
        + b"\xff"  # End
    )
    pkt = header + chaddr + sname_file + options
    if len(pkt) < 300:
        pkt += b"\x00" * (300 - len(pkt))
    return xid, pkt


def parse_dhcp_packet(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse a DHCPv4 UDP payload (OFFER/ACK/NAK/etc.)."""
    if len(data) < 240:
        return None
    op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr = struct.unpack(
        "!BBBBIHHIIII", data[:28]
    )
    if data[236:240] != DHCP_MAGIC_COOKIE:
        return None
    chaddr = ":".join(f"{b:02x}" for b in data[28:28 + min(hlen, 6)])

    opts: Dict[int, bytes] = {}
    idx = 240
    while idx < len(data):
        code = data[idx]
        idx += 1
        if code == 0:
            continue
        if code == 255:
            break
        if idx >= len(data):
            break
        olen = data[idx]
        idx += 1
        val = data[idx:idx + olen]
        idx += olen
        opts[code] = val

    msg_type_num = opts[53][0] if 53 in opts and len(opts[53]) >= 1 else 0
    server_id = socket.inet_ntoa(opts[54][:4]) if 54 in opts and len(opts[54]) >= 4 else socket.inet_ntoa(struct.pack("!I", siaddr))
    subnet_mask = socket.inet_ntoa(opts[1][:4]) if 1 in opts and len(opts[1]) >= 4 else None
    routers = [socket.inet_ntoa(opts[3][i:i + 4]) for i in range(0, len(opts.get(3, b"")) - 3, 4)]
    dns_servers = [socket.inet_ntoa(opts[6][i:i + 4]) for i in range(0, len(opts.get(6, b"")) - 3, 4)]
    lease_time = struct.unpack("!I", opts[51][:4])[0] if 51 in opts and len(opts[51]) >= 4 else None

    return {
        "op": op,
        "xid": xid,
        "client_mac": chaddr,
        "msg_type": DHCP_MSG_TYPES.get(msg_type_num, f"UNKNOWN({msg_type_num})"),
        "yiaddr": socket.inet_ntoa(struct.pack("!I", yiaddr)),
        "siaddr": socket.inet_ntoa(struct.pack("!I", siaddr)),
        "server_id": server_id,
        "subnet_mask": subnet_mask,
        "routers": routers,
        "dns_servers": dns_servers,
        "lease_time": lease_time,
    }


# ---------------------------------------------------------------------------
# 3. Raw DNS Wire Codec (RFC 1035 / EDNS0)
# ---------------------------------------------------------------------------

DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DNS_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "HTTPS": 65}


def build_dns_query(domain: str, qtype: str = "A", txid: Optional[int] = None, edns: bool = True) -> Tuple[int, bytes]:
    """Build a raw DNS UDP query packet with optional EDNS0 OPT record."""
    if txid is None:
        txid = struct.unpack("!H", os.urandom(2))[0]
    qtype_num = DNS_QTYPES.get(qtype.upper(), 1)
    arcount = 1 if edns else 0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, arcount)
    labels = b"".join(
        bytes([len(part)]) + part.encode("idna")
        for part in domain.strip(".").split(".")
        if part
    ) + b"\x00"
    question = labels + struct.pack("!HH", qtype_num, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return txid, header + question + opt


def _skip_dns_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def parse_dns_response(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse a raw DNS response into rcode, flags, answers, and min TTL."""
    if len(data) < 12:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    rcode_num = flags & 0x0F
    tc = bool(flags & 0x0200)
    ra = bool(flags & 0x0080)
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(data, offset)
        offset += 4

    answers: List[str] = []
    min_ttl: Optional[int] = None
    for _ in range(ancount):
        if offset >= len(data):
            break
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        if min_ttl is None or ttl < min_ttl:
            min_ttl = ttl
        if rtype == 1 and len(rdata) == 4:
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and len(rdata) == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))

    return {
        "txid": txid,
        "rcode": DNS_RCODES.get(rcode_num, f"RCODE_{rcode_num}"),
        "rcode_num": rcode_num,
        "truncated": tc,
        "recursion_available": ra,
        "answer_count": ancount,
        "answers": answers,
        "min_ttl": min_ttl,
    }


# ---------------------------------------------------------------------------
# 4. Radiotap + IEEE 802.11 Frame & IE Decoder (WLAN-Pi / AirWatch style)
# ---------------------------------------------------------------------------

DEAUTH_REASONS = {
    1: "Unspecified",
    2: "Previous auth no longer valid",
    3: "Deauthenticated (leaving)",
    4: "Disassociated (inactivity)",
    5: "AP unable to handle all STAs",
    6: "Class 2 frame from nonauth STA",
    7: "Class 3 frame from nonassoc STA",
    8: "Disassociated (leaving BSS)",
    14: "MIC failure",
    15: "4-Way Handshake timeout",
    16: "Group Key Handshake timeout",
    23: "802.1X auth failed",
    34: "Disassociated (poor ACK / low RSSI)",
}


def _fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def parse_radiotap(frame: bytes) -> Tuple[int, Dict[str, Any]]:
    """Parse Radiotap header, returning (radiotap_len, metadata)."""
    if len(frame) < 8 or frame[0] != 0:
        return 0, {}
    rt_len = struct.unpack_from("<H", frame, 2)[0]
    if rt_len < 8 or rt_len > len(frame):
        return 0, {}

    # Walk extended present bitmasks
    present_words = [struct.unpack_from("<I", frame, 4)[0]]
    pos = 8
    while present_words[-1] & (1 << 31):
        if pos + 4 > rt_len:
            break
        present_words.append(struct.unpack_from("<I", frame, pos)[0])
        pos += 4

    present = present_words[0]
    meta: Dict[str, Any] = {}

    def align(p: int, a: int) -> int:
        return (p + a - 1) & ~(a - 1)

    # Bit 0: TSFT (8B, align 8)
    if present & (1 << 0):
        pos = align(pos, 8) + 8
    # Bit 1: Flags (1B)
    if present & (1 << 1):
        if pos < rt_len:
            meta["flags"] = frame[pos]
        pos += 1
    # Bit 2: Rate (1B, 500kbps units)
    if present & (1 << 2):
        if pos < rt_len:
            meta["rate_mbps"] = frame[pos] * 0.5
        pos += 1
    # Bit 3: Channel (4B: freq u16 + flags u16, align 2)
    if present & (1 << 3):
        pos = align(pos, 2)
        if pos + 4 <= rt_len:
            freq, ch_flags = struct.unpack_from("<HH", frame, pos)
            meta["freq_mhz"] = freq
            meta["channel"] = freq_to_channel(freq)
        pos += 4
    # Bit 4: FHSS (2B, align 2)
    if present & (1 << 4):
        pos = align(pos, 2) + 2
    # Bit 5: Antenna signal dBm (1B signed)
    if present & (1 << 5):
        if pos < rt_len:
            meta["rssi_dbm"] = struct.unpack_from("<b", frame, pos)[0]
        pos += 1
    # Bit 6: Antenna noise dBm (1B signed)
    if present & (1 << 6):
        if pos < rt_len:
            meta["noise_dbm"] = struct.unpack_from("<b", frame, pos)[0]
        pos += 1

    return rt_len, meta


def freq_to_channel(freq_mhz: int) -> int:
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5180 <= freq_mhz <= 5885:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 0


def parse_80211_ies(buf: bytes) -> Dict[str, Any]:
    """Decode IEEE 802.11 Information Elements from Beacon / Probe Response."""
    info: Dict[str, Any] = {
        "ssid": "",
        "channel": 0,
        "channel_width_mhz": 20,
        "wifi_gen": "Wi-Fi 4/Legacy",
        "security": set(),
        "dot11k": False,
        "dot11v": False,
        "dot11r": False,
        "dot11w_pmf": False,
        "qbss_stations": None,
        "qbss_util_pct": None,
    }
    has_ht = False
    has_vht = False
    has_he = False
    has_eht = False

    idx = 0
    n = len(buf)
    while idx + 2 <= n:
        eid = buf[idx]
        elen = buf[idx + 1]
        idx += 2
        if idx + elen > n:
            break
        val = buf[idx:idx + elen]
        idx += elen

        if eid == 0:  # SSID
            info["ssid"] = val.decode("utf-8", errors="replace").strip("\x00")
        elif eid == 3 and elen >= 1:  # DS Parameter Set
            info["channel"] = val[0]
        elif eid == 11 and elen >= 3:  # BSS Load (QBSS)
            sta_cnt = struct.unpack_from("<H", val, 0)[0]
            ch_util = val[2]
            info["qbss_stations"] = sta_cnt
            info["qbss_util_pct"] = round(ch_util * 100.0 / 255.0, 1)
        elif eid == 45 and elen >= 2:  # HT Capabilities (802.11n)
            has_ht = True
            ht_cap = struct.unpack_from("<H", val, 0)[0]
            if ht_cap & 0x0002:
                info["channel_width_mhz"] = max(info["channel_width_mhz"], 40)
        elif eid == 48 and elen >= 2:  # RSN (WPA2/WPA3 + 802.11r + PMF)
            info["security"].add("WPA2/RSN")
            # Scan AKM suites and RSN capabilities
            if b"\x00\x0f\xac\x08" in val or b"\x00\x0f\xac\x09" in val:
                info["security"].add("WPA3-SAE")
            if b"\x00\x0f\xac\x01" in val or b"\x00\x0f\xac\x05" in val:
                info["security"].add("802.1X")
            if b"\x00\x0f\xac\x03" in val or b"\x00\x0f\xac\x04" in val:
                info["dot11r"] = True
            # RSN capabilities: check PMF bits (MFPC bit 7, MFPR bit 6) near end
            if elen >= 8:
                # Parse properly to locate RSN capabilities
                try:
                    p = 2 + 4  # version + group cipher
                    pair_cnt = struct.unpack_from("<H", val, p)[0]
                    p += 2 + 4 * pair_cnt
                    akm_cnt = struct.unpack_from("<H", val, p)[0]
                    p += 2 + 4 * akm_cnt
                    if p + 2 <= elen:
                        rsn_cap = struct.unpack_from("<H", val, p)[0]
                        if rsn_cap & 0x00C0:
                            info["dot11w_pmf"] = True
                except struct.error:
                    pass
        elif eid == 54:  # Mobility Domain (802.11r Fast BSS Transition)
            info["dot11r"] = True
        elif eid == 70:  # RM Enabled Capabilities (802.11k Radio Measurement)
            info["dot11k"] = True
        elif eid == 127 and elen >= 3:  # Extended Capabilities (802.11v BSS Transition = bit 19)
            if val[2] & 0x08:
                info["dot11v"] = True
        elif eid == 191:  # VHT Capabilities (802.11ac)
            has_vht = True
        elif eid == 192 and elen >= 1:  # VHT Operation
            has_vht = True
            width_code = val[0]
            if width_code == 1:
                info["channel_width_mhz"] = max(info["channel_width_mhz"], 80)
            elif width_code in (2, 3):
                info["channel_width_mhz"] = max(info["channel_width_mhz"], 160)
        elif eid == 221 and elen >= 4:  # Vendor Specific (WPA1)
            if val[:4] == b"\x00\x50\xf2\x01":
                info["security"].add("WPA")
        elif eid == 255 and elen >= 1:  # Extension Element (HE / EHT)
            ext_id = val[0]
            if ext_id in (35, 36):  # HE Capabilities / Operation (Wi-Fi 6)
                has_he = True
            elif ext_id in (106, 108):  # EHT Operation / Capabilities (Wi-Fi 7)
                has_eht = True

    if has_eht:
        info["wifi_gen"] = "Wi-Fi 7 (802.11be)"
    elif has_he:
        info["wifi_gen"] = "Wi-Fi 6 (802.11ax)"
    elif has_vht:
        info["wifi_gen"] = "Wi-Fi 5 (802.11ac)"
    elif has_ht:
        info["wifi_gen"] = "Wi-Fi 4 (802.11n)"
    else:
        info["wifi_gen"] = "Legacy (a/b/g)"

    sec = sorted(info["security"])
    info["security"] = "/".join(sec) if sec else "Open"
    return info


def decode_radiotap_80211(raw_frame: bytes) -> Optional[Dict[str, Any]]:
    """Decode a raw Radiotap + 802.11 frame captured from a monitor interface."""
    rt_len, rt_meta = parse_radiotap(raw_frame)
    if rt_len == 0 or rt_len + 10 > len(raw_frame):
        return None
    dot11 = raw_frame[rt_len:]
    fc = struct.unpack_from("<H", dot11, 0)[0]
    ftype = (fc >> 2) & 0x3  # 0=Mgmt, 1=Ctrl, 2=Data
    subtype = (fc >> 4) & 0xF
    retry = bool(fc & 0x0800)

    out: Dict[str, Any] = {
        "frame_type": ftype,
        "subtype": subtype,
        "retry": retry,
        "length": len(dot11),
        **rt_meta,
    }

    if len(dot11) >= 24:
        addr1 = _fmt_mac(dot11[4:10])
        addr2 = _fmt_mac(dot11[10:16])
        addr3 = _fmt_mac(dot11[16:22])
        out["addr1"] = addr1
        out["addr2"] = addr2
        out["addr3"] = addr3

        if ftype == 0 and subtype in (8, 5):  # Beacon (8) or Probe Response (5)
            out["kind"] = "beacon" if subtype == 8 else "probe_resp"
            out["bssid"] = addr3
            if len(dot11) > 36:
                ies = parse_80211_ies(dot11[36:])
                if not ies.get("channel") and out.get("channel"):
                    ies["channel"] = out["channel"]
                out.update(ies)
        elif ftype == 0 and subtype in (10, 12):  # Disassoc (10) or Deauth (12)
            out["kind"] = "deauth" if subtype == 12 else "disassoc"
            out["bssid"] = addr3
            if len(dot11) >= 26:
                reason = struct.unpack_from("<H", dot11, 24)[0]
                out["reason_code"] = reason
                out["reason_text"] = DEAUTH_REASONS.get(reason, f"Reason {reason}")
        elif ftype == 2:
            out["kind"] = "data"
        else:
            out["kind"] = "other"
    else:
        out["kind"] = "ctrl"

    return out
