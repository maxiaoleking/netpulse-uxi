"""Wired & Common Full-Stack Protocol Probes (L1-L7, zero external Python deps).

All probes strictly bind to the target interface (SO_BINDTODEVICE / curl --interface / ping -I)
so wired (eth1) and wireless (wlan0) paths are measured independently and simultaneously.
"""

from __future__ import annotations

import json
import os
import re
import select
import socket
import statistics
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from netpulse.common.protocol_codecs import (
    build_dhcp_discover,
    build_dns_query,
    compute_itu_g107_mos,
    parse_dhcp_packet,
    parse_dns_response,
)

SO_BINDTODEVICE = 25


def run_cmd(args: List[str], timeout: float = 8.0) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:
        return -1, "", str(exc)


def discover_interfaces() -> Dict[str, Any]:
    """Discover active wired, wireless, and monitor interfaces."""
    rc, out, _ = run_cmd(["ip", "-j", "addr"], timeout=4)
    wired, wireless, monitor = [], [], []
    if rc == 0 and out.strip():
        try:
            items = json.loads(out)
        except Exception:
            items = []
        for it in items:
            name = it.get("ifname", "")
            if name == "lo" or name.startswith(("docker", "veth", "br-", "virbr")):
                continue
            state = it.get("operstate", "UNKNOWN")
            ipv4 = ""
            for a in it.get("addr_info", []):
                if a.get("family") == "inet":
                    ipv4 = a.get("local", "")
                    break
            mac = it.get("address", "")
            entry = {"iface": name, "state": state, "ipv4": ipv4, "mac": mac}
            if name.startswith("mon"):
                monitor.append(entry)
            elif name.startswith(("wl", "wlan")):
                wireless.append(entry)
            elif name.startswith(("eth", "en", "eno", "enp", "ens")):
                wired.append(entry)

    # Pick preferred UP interfaces with IPv4
    best_wired = next((x["iface"] for x in wired if x["state"] == "UP" and x["ipv4"]), wired[0]["iface"] if wired else "")
    best_wireless = next((x["iface"] for x in wireless if x["state"] == "UP" and x["ipv4"]), wireless[0]["iface"] if wireless else "")
    best_mon = monitor[0]["iface"] if monitor else ""
    return {
        "wired": wired,
        "wireless": wireless,
        "monitor": monitor,
        "selected": {"wired": best_wired, "wireless": best_wireless, "monitor": best_mon},
    }


def get_iface_ipv4(iface: str) -> str:
    rc, out, _ = run_cmd(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=3)
    if rc == 0:
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    return ""


def get_iface_gateway(iface: str) -> str:
    # Check all routing tables (supports Linux Policy-Based Routing like `table 102`)
    rc, out, _ = run_cmd(["ip", "-4", "route", "show", "table", "all", "dev", iface], timeout=3)
    if rc == 0:
        for line in out.splitlines():
            m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                return m.group(1)
    # Fallback: global default route
    rc2, out2, _ = run_cmd(["ip", "-4", "route", "show", "default"], timeout=3)
    if rc2 == 0:
        m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", out2)
        if m:
            return m.group(1)
    # Fallback: infer .254 or .1 from interface IP
    ip = get_iface_ipv4(iface)
    if ip:
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.254"
    return ""


def probe_l1_ethtool(iface: str) -> Dict[str, Any]:
    """Inspect L1/L2 Ethernet speed, duplex, link status, and hardware counters."""
    info: Dict[str, Any] = {"iface": iface, "link_up": False, "speed": "unknown", "duplex": "unknown", "rx_errors": 0, "tx_errors": 0}
    rc, out, _ = run_cmd(["ethtool", iface], timeout=4)
    if rc == 0:
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("Speed:"):
                info["speed"] = s.split(":", 1)[1].strip()
            elif s.startswith("Duplex:"):
                info["duplex"] = s.split(":", 1)[1].strip()
            elif s.startswith("Link detected:"):
                info["link_up"] = s.split(":", 1)[1].strip().lower() == "yes"
    # Read kernel interface error counters
    for stat in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped", "collisions"):
        p = f"/sys/class/net/{iface}/statistics/{stat}"
        if os.path.exists(p):
            try:
                with open(p, "r") as f:
                    info[stat] = int(f.read().strip())
            except Exception:
                pass
    return info


def probe_lldp(iface: str) -> Dict[str, Any]:
    """Parse LLDP/CDP switch neighbor info for the wired interface."""
    rc, out, _ = run_cmd(["lldpctl", "-f", "json", iface], timeout=4)
    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            lldp = data.get("lldp", {})
            ifaces = lldp.get("interface", [])
            if isinstance(ifaces, dict):
                ifaces = [ifaces]
            for entry in ifaces:
                if iface in entry:
                    node = entry[iface]
                    chassis = node.get("chassis", {})
                    port = node.get("port", {})
                    sys_name = next(iter(chassis.keys()), "") if isinstance(chassis, dict) else ""
                    ch_detail = chassis.get(sys_name, {}) if sys_name else {}
                    mgmt = ch_detail.get("mgmt-ip", "")
                    if isinstance(mgmt, list):
                        mgmt = mgmt[0] if mgmt else ""
                    port_id = port.get("id", {}).get("value", "") if isinstance(port.get("id"), dict) else ""
                    return {
                        "sys_name": sys_name,
                        "sys_descr": ch_detail.get("descr", ""),
                        "mgmt_ip": mgmt,
                        "port_id": port_id,
                        "port_descr": port.get("descr", ""),
                    }
        except Exception:
            pass
    # Text fallback
    rc2, out2, _ = run_cmd(["lldpctl", iface], timeout=4)
    res: Dict[str, Any] = {}
    if rc2 == 0:
        for line in out2.splitlines():
            s = line.strip()
            if s.startswith("SysName:"):
                res["sys_name"] = s.split(":", 1)[1].strip()
            elif s.startswith("MgmtIP:"):
                res["mgmt_ip"] = s.split(":", 1)[1].strip()
            elif s.startswith("PortID:"):
                res["port_id"] = s.split(":", 1)[1].strip().replace("ifname ", "")
    return res


def probe_dhcp_dora_non_disruptive(iface: str, timeout: float = 1.6) -> Dict[str, Any]:
    """Send a raw UDP DHCPDISCOVER with an ephemeral locally-administered MAC.

    Measures real DHCP server OFFER latency and detects Rogue DHCP (multiple servers
    responding to a single DISCOVER). Never sends DHCPREQUEST so host IP/leases are untouched.
    """
    if not iface:
        return {"tested": False, "ok": False, "error": "no_iface"}
    # Ephemeral locally-administered unicast MAC: 02:6e:70:xx:xx:xx ("np")
    mac = b"\x02\x6e\x70" + os.urandom(3)
    xid, pkt = build_dhcp_discover(mac, hostname="netpulse-dora")
    offers: List[Dict[str, Any]] = []
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, (iface + "\0").encode("ascii"))
        except OSError:
            pass
        sock.bind(("0.0.0.0", 68))
        t0 = time.perf_counter()
        sock.sendto(pkt, ("255.255.255.255", 67))
        deadline = t0 + timeout
        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            r, _, _ = select.select([sock], [], [], min(0.2, rem))
            if not r:
                continue
            data, addr = sock.recvfrom(2048)
            parsed = parse_dhcp_packet(data)
            if parsed and parsed["xid"] == xid and parsed["msg_type"] == "OFFER":
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                parsed["offer_ms"] = elapsed_ms
                parsed["src_ip"] = addr[0]
                offers.append(parsed)
    except PermissionError:
        return {"tested": False, "ok": False, "error": "permission_denied"}
    except OSError as exc:
        # Port 68 busy (e.g. dhclient running) — degrade gracefully
        return {"tested": False, "ok": False, "error": f"socket_busy:{exc.errno}"}
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

    servers = sorted({o["server_id"] for o in offers if o.get("server_id")})
    if not offers:
        return {"tested": True, "ok": False, "offer_ms": None, "servers": [], "rogue_detected": False, "error": "timeout"}
    return {
        "tested": True,
        "ok": True,
        "offer_ms": min(o["offer_ms"] for o in offers),
        "servers": servers,
        "rogue_detected": len(servers) > 1,
        "yiaddr": offers[0].get("yiaddr"),
        "routers": offers[0].get("routers", []),
        "dns_servers": offers[0].get("dns_servers", []),
        "lease_time": offers[0].get("lease_time"),
    }


def probe_ping_via_iface(iface: str, target: str, count: int = 4, timeout: int = 2, src_ip: str = "") -> Dict[str, Any]:
    if not target:
        return {"ok": False, "rtt_ms": None, "jitter_ms": None, "loss_pct": 100.0}
    bind_arg = src_ip or get_iface_ipv4(iface) or iface
    rc, out, err = run_cmd(["ping", "-I", bind_arg, "-c", str(count), "-W", str(timeout), "-i", "0.2", target], timeout=count * timeout + 3)
    loss = 100.0
    m_loss = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", out)
    if m_loss:
        loss = float(m_loss.group(1))
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)\s*ms", out)]
    if not rtts:
        return {"ok": False, "rtt_ms": None, "jitter_ms": None, "loss_pct": loss, "error": err.strip()}
    avg_rtt = round(statistics.mean(rtts), 2)
    jitter = round(statistics.stdev(rtts), 2) if len(rtts) > 1 else 0.0
    return {"ok": loss < 100.0, "rtt_ms": avg_rtt, "min_ms": min(rtts), "max_ms": max(rtts), "jitter_ms": jitter, "loss_pct": loss}


def probe_dns_via_iface(iface: str, server: str, domain: str, timeout: float = 2.0, src_ip: str = "") -> Dict[str, Any]:
    txid, pkt = build_dns_query(domain, "A", edns=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        bind_ip = src_ip or get_iface_ipv4(iface)
        if bind_ip:
            sock.bind((bind_ip, 0))
        else:
            try:
                sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, (iface + "\0").encode("ascii"))
            except OSError:
                pass
        t0 = time.perf_counter()
        sock.sendto(pkt, (server, 53))
        data, _ = sock.recvfrom(2048)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        parsed = parse_dns_response(data)
        if not parsed or parsed["txid"] != txid:
            return {"server": server, "domain": domain, "ok": False, "ms": elapsed_ms, "rcode": "BAD_RESP"}
        return {
            "server": server,
            "domain": domain,
            "ok": parsed["rcode"] == "NOERROR" and parsed["answer_count"] > 0,
            "ms": elapsed_ms,
            "rcode": parsed["rcode"],
            "answers": parsed["answers"][:3],
            "ttl": parsed["min_ttl"],
        }
    except Exception as exc:
        return {"server": server, "domain": domain, "ok": False, "ms": None, "rcode": str(type(exc).__name__)}
    finally:
        sock.close()


def probe_http_waterfall(iface: str, url: str, timeout: float = 5.0, src_ip: str = "") -> Dict[str, Any]:
    """Measure phased HTTP(S) waterfall: DNS -> TCP -> TLS -> TTFB -> Total via curl."""
    bind_arg = src_ip or get_iface_ipv4(iface) or iface
    fmt = "%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}|%{size_download}"
    rc, out, err = run_cmd(
        ["curl", "-sS", "-o", "/dev/null", "--interface", bind_arg, "--max-time", str(timeout), "-L", "-w", fmt, url],
        timeout=timeout + 2,
    )
    if rc != 0 or "|" not in out:
        return {"url": url, "ok": False, "code": 0, "total_ms": None, "error": err.strip()[:120]}
    parts = out.strip().split("|")
    try:
        code = int(parts[0])
        t_dns = float(parts[1]) * 1000.0
        t_tcp = max(0.0, float(parts[2]) * 1000.0 - t_dns)
        t_tls = max(0.0, float(parts[3]) * 1000.0 - float(parts[2]) * 1000.0) if float(parts[3]) > 0 else 0.0
        t_ttfb = max(0.0, float(parts[4]) * 1000.0 - max(float(parts[3]), float(parts[2])) * 1000.0)
        t_total = float(parts[5]) * 1000.0
        size_b = int(float(parts[6]))
        return {
            "url": url,
            "ok": 200 <= code < 400,
            "code": code,
            "dns_ms": round(t_dns, 1),
            "tcp_ms": round(t_tcp, 1),
            "tls_ms": round(t_tls, 1),
            "ttfb_ms": round(t_ttfb, 1),
            "total_ms": round(t_total, 1),
            "size_bytes": size_b,
        }
    except Exception as exc:
        return {"url": url, "ok": False, "code": 0, "error": str(exc)}


def probe_voip_mos(iface: str, host: str = "223.5.5.5", port: int = 53, count: int = 10, src_ip: str = "") -> Dict[str, Any]:
    """Run a DSCP EF (46) TCP handshake train to measure real jitter, loss & ITU-T G.107 MOS."""
    rtts: List[float] = []
    lost = 0
    bind_ip = src_ip or get_iface_ipv4(iface)
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        try:
            if bind_ip:
                s.bind((bind_ip, 0))
            else:
                try:
                    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, (iface + "\0").encode("ascii"))
                except OSError:
                    pass
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0xB8)  # DSCP EF
            except OSError:
                pass
            t0 = time.perf_counter()
            s.connect((host, port))
            rtts.append((time.perf_counter() - t0) * 1000.0)
        except Exception:
            lost += 1
        finally:
            s.close()
        time.sleep(0.05)

    loss_pct = round(lost * 100.0 / max(1, count), 1)
    if not rtts:
        return {"ok": False, "mos": 1.0, "rtt_ms": None, "jitter_ms": None, "loss_pct": loss_pct}
    avg_rtt = round(statistics.mean(rtts), 2)
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    jitter = round(statistics.mean(diffs), 2) if diffs else 0.0
    mos = compute_itu_g107_mos(avg_rtt, jitter, loss_pct)
    return {"ok": True, "mos": mos, "rtt_ms": avg_rtt, "jitter_ms": jitter, "loss_pct": loss_pct}


def probe_bufferbloat(iface: str, target_ip: str, load_url: str, src_ip: str = "") -> Dict[str, Any]:
    """Measure idle RTT vs loaded RTT during simultaneous HTTP fetch (wifi-optimizer signature)."""
    bind_arg = src_ip or get_iface_ipv4(iface) or iface
    idle = probe_ping_via_iface(iface, target_ip, count=3, timeout=1, src_ip=bind_arg)
    if not idle.get("ok") or idle.get("rtt_ms") is None:
        return {"ok": False, "idle_ms": None, "loaded_ms": None, "delta_ms": 0.0}

    stop = threading.Event()

    def _loader() -> None:
        while not stop.is_set():
            run_cmd(["curl", "-s", "-o", "/dev/null", "--interface", bind_arg, "--max-time", "2", load_url], timeout=3)

    t = threading.Thread(target=_loader, daemon=True)
    t.start()
    time.sleep(0.15)
    loaded = probe_ping_via_iface(iface, target_ip, count=4, timeout=1, src_ip=bind_arg)
    stop.set()
    t.join(timeout=2.5)

    idle_ms = float(idle["rtt_ms"])
    loaded_ms = float(loaded["rtt_ms"]) if loaded.get("rtt_ms") is not None else idle_ms
    delta = round(max(0.0, loaded_ms - idle_ms), 2)
    return {"ok": True, "idle_ms": idle_ms, "loaded_ms": loaded_ms, "delta_ms": delta}


def probe_captive_portal(iface: str, check_url: str = "http://connect.rom.miui.com/generate_204", src_ip: str = "") -> Dict[str, Any]:
    bind_arg = src_ip or get_iface_ipv4(iface) or iface
    rc, out, _ = run_cmd(
        ["curl", "-sS", "-o", "/dev/null", "--interface", bind_arg, "--max-time", "3", "-w", "%{http_code}|%{redirect_url}|%{time_total}", check_url],
        timeout=5,
    )
    if rc != 0 or "|" not in out:
        return {"ok": False, "portal_detected": False, "http_code": 0, "ms": None}
    code_s, redir, t_s = out.strip().split("|", 2)
    code = int(code_s) if code_s.isdigit() else 0
    portal = code in (301, 302, 303, 307, 308) or (code == 200 and "generate_204" in check_url)
    return {"ok": code == 204, "portal_detected": portal, "http_code": code, "redirect_url": redir, "ms": round(float(t_s) * 1000.0, 1)}


def probe_full_path(iface: str, role: str, cfg: Dict[str, Any], include_dora: bool = True) -> Dict[str, Any]:
    """Run complete L1-L7 probe suite bound to a single interface."""
    ip = get_iface_ipv4(iface)
    if not iface or not ip:
        return {"iface": iface, "role": role, "available": False, "ipv4": ip}

    gw = get_iface_gateway(iface)
    ext_target = (cfg.get("dns_servers") or ["223.5.5.5"])[0]

    l1 = probe_l1_ethtool(iface) if role == "wired" else {}
    lldp = probe_lldp(iface) if role == "wired" else {}
    dhcp = probe_dhcp_dora_non_disruptive(iface) if include_dora else {"tested": False}
    gw_ping = probe_ping_via_iface(iface, gw, count=3, timeout=1)
    ext_ping = probe_ping_via_iface(iface, ext_target, count=4, timeout=2)

    dns_servers = cfg.get("dns_servers") or ["223.5.5.5", "119.29.29.29"]
    dns_domains = (cfg.get("dns_domains") or ["www.baidu.com", "www.qq.com"])[:2]
    dns_results = []
    for srv in dns_servers[:2]:
        for dom in dns_domains[:2]:
            dns_results.append(probe_dns_via_iface(iface, srv, dom))
    ok_dns = [d["ms"] for d in dns_results if d.get("ok") and d.get("ms") is not None]
    dns_avg = round(statistics.mean(ok_dns), 2) if ok_dns else None

    http_targets = (cfg.get("http_targets") or [{"name": "Baidu", "url": "https://www.baidu.com"}])[:3]
    http_results = []
    for ht in http_targets:
        r = probe_http_waterfall(iface, ht["url"])
        r["name"] = ht.get("name", ht["url"])
        http_results.append(r)
    ok_http = [h["total_ms"] for h in http_results if h.get("ok") and h.get("total_ms") is not None]
    http_avg = round(statistics.mean(ok_http), 2) if ok_http else None

    voip_cfg = cfg.get("voip_target") or {"host": "223.5.5.5", "port": 53}
    voip = probe_voip_mos(iface, voip_cfg.get("host", "223.5.5.5"), int(voip_cfg.get("port", 53)), count=8)
    bloat = probe_bufferbloat(iface, ext_target, cfg.get("bufferbloat_url", "https://www.baidu.com"))
    portal = probe_captive_portal(iface, cfg.get("captive_portal_url", "http://connect.rom.miui.com/generate_204"))

    return {
        "iface": iface,
        "role": role,
        "available": True,
        "ipv4": ip,
        "gateway": gw,
        "l1": l1,
        "lldp": lldp,
        "dhcp": dhcp,
        "dhcp_offer_ms": dhcp.get("offer_ms"),
        "gw_rtt_ms": gw_ping.get("rtt_ms"),
        "gw_loss_pct": gw_ping.get("loss_pct", 0.0),
        "ext_rtt_ms": ext_ping.get("rtt_ms"),
        "ext_loss_pct": ext_ping.get("loss_pct", 0.0),
        "dns_avg_ms": dns_avg,
        "dns_matrix": dns_results,
        "http_avg_ms": http_avg,
        "http_results": http_results,
        "voip_mos": voip.get("mos"),
        "voip_jitter_ms": voip.get("jitter_ms"),
        "voip": voip,
        "bufferbloat_delta_ms": bloat.get("delta_ms", 0.0),
        "bufferbloat": bloat,
        "portal": portal,
    }
