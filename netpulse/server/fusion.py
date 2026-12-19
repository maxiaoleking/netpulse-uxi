"""OLAV-Inspired 5-Layer Diagnostic Funnel & Code-Side Findings Engine (E1..E8).

Design principle borrowed from /opt/olav-poc (ai_findings.py + diag_fusion.py):
- Detection & severity belong strictly to deterministic code rules; LLM only explains.
- Produces:
  1. findings[] : numbered E1..En with {id, dimension, label, status: ok|hit|missing, severity, value, detail, source}
  2. layers[5]  : 5-layer diagnostic funnel (应用体验 -> 无线空口 -> 有线交换 -> 网关地址 -> 出口公网)
  3. cross_checks[] : Wired vs Wireless + Multi-Probe (Host vs Raspberry Pi) cross-validation
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional


def _age_str(ts: Optional[float]) -> str:
    if not ts:
        return "无数据"
    d = max(0, int(time.time() - ts))
    if d < 90:
        return f"{d}秒前"
    if d < 3600:
        return f"{d // 60}分钟前"
    return f"{d / 3600:.1f}小时前"


def _chk(name: str, value: Any, unit: str = "", source: str = "", verdict: str = "ok", note: str = "", ts: Optional[float] = None) -> Dict[str, Any]:
    return {
        "name": name,
        "value": value,
        "unit": unit,
        "source": source,
        "freshness": _age_str(ts),
        "verdict": verdict,  # ok | warn | abnormal | untested
        "note": note,
    }


def _build_layer(lid: str, name: str, icon: str, checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    active = [c for c in checks if c["verdict"] != "untested"]
    abn = [c for c in checks if c["verdict"] == "abnormal"]
    warn = [c for c in checks if c["verdict"] == "warn"]
    if abn:
        status = "abnormal"
        summary = f"异常: {abn[0]['name']} = {abn[0]['value']}{abn[0]['unit']}" + (f" ({abn[0]['note']})" if abn[0]["note"] else "")
    elif warn:
        status = "warn"
        summary = f"预警: {warn[0]['name']} = {warn[0]['value']}{warn[0]['unit']}" + (f" ({warn[0]['note']})" if warn[0]["note"] else "")
    elif not active:
        status = "untested"
        summary = "暂无可用探测数据"
    else:
        status = "ok"
        summary = "本层全协议指标正常"
    return {"id": lid, "name": name, "icon": icon, "status": status, "summary": summary, "checks": checks}


def build_fusion_diagnosis(
    probe_id: str,
    snapshot: Optional[Dict[str, Any]],
    air: Optional[Dict[str, Any]],
    onboarding: Optional[Dict[str, Any]],
    anomalies: List[Dict[str, Any]],
    peer_snapshots: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Generate E1..E8 code findings, 5-layer funnel, and multi-probe cross-checks."""
    now = time.time()
    snap = snapshot or {}
    snap_ts = snap.get("ts")
    wired = snap.get("wired") or {}
    wifi = snap.get("wireless") or {}
    rf = wifi.get("rf") or {}
    l1 = wired.get("l1") or {}
    lldp = wired.get("lldp") or {}
    dhcp = wired.get("dhcp") or {}

    findings_raw: List[Dict[str, Any]] = []

    def add_f(dim: str, label: str, status: str, severity: Optional[str], value: str, detail: str, source: str) -> None:
        findings_raw.append({
            "dimension": dim,
            "label": label,
            "status": status,
            "severity": severity,
            "value": value,
            "detail": detail,
            "source": source,
        })

    # --- E1: Wired L1/L2 & LLDP ---
    if wired.get("available"):
        dup = str(l1.get("duplex", "unknown"))
        spd = str(l1.get("speed", "unknown"))
        sw = f"{lldp.get('sys_name', '-')} {lldp.get('port_id', '')}".strip()
        if dup.lower() == "half":
            add_f("wired_l1", "有线物理层/双工", "hit", "high", f"{spd} Half", f"对端交换机 {sw} 协商半双工，存在严重冲突与降速风险", f"ethtool+lldp ({wired.get('iface')})")
        elif (l1.get("rx_errors", 0) + l1.get("tx_errors", 0)) > 0:
            add_f("wired_l1", "有线物理层/错包", "hit", "medium", f"err={l1.get('rx_errors',0)}/{l1.get('tx_errors',0)}", f"接口存在物理错包，对端 {sw}", f"sysfs ({wired.get('iface')})")
        else:
            add_f("wired_l1", "有线物理层/双工", "ok", "info", f"{spd} {dup}", f"对端交换机 {sw} 链路正常", f"ethtool+lldp ({wired.get('iface')})")
    else:
        add_f("wired_l1", "有线物理层/双工", "missing", None, "无有线数据", "未检测到活跃有线接口", "wired_probe")

    # --- E2: Wireless RF & Link Quality ---
    if wifi.get("available") and rf.get("connected"):
        rssi = rf.get("signal_dbm")
        retry = float(rf.get("tx_retry_pct") or 0.0)
        rate = rf.get("tx_bitrate_mbps") or 0
        if (isinstance(rssi, (int, float)) and rssi < -75) or retry > 15:
            add_f("wifi_rf", "无线射频与重传", "hit", "high", f"{rssi}dBm / 重传{retry}%", f"SSID {rf.get('ssid')} Ch{rf.get('channel')} 速率 {rate}Mbps", f"nl80211 ({wifi.get('iface')})")
        elif (isinstance(rssi, (int, float)) and rssi < -68) or retry > 8:
            add_f("wifi_rf", "无线射频与重传", "hit", "medium", f"{rssi}dBm / 重传{retry}%", f"SSID {rf.get('ssid')} 边缘信号或轻微重传", f"nl80211 ({wifi.get('iface')})")
        else:
            add_f("wifi_rf", "无线射频与重传", "ok", "info", f"{rssi}dBm / {rate}Mbps", f"SSID {rf.get('ssid')} Ch{rf.get('channel')} 重传 {retry}%", f"nl80211 ({wifi.get('iface')})")
    else:
        add_f("wifi_rf", "无线射频与重传", "missing", None, "未关联", "无线接口未关联或不可用", "wireless_probe")

    # --- E3: Airspace (mon0) ---
    if air and air.get("total_frames", 0) > 0:
        util = float(air.get("channel_util_pct") or 0.0)
        deauth = int(air.get("deauth_count") or 0)
        if deauth >= 10 or util >= 70:
            add_f("airspace", "空口繁忙度与异常帧", "hit", "high", f"占用{util}% / Deauth {deauth}", f"监听 {air.get('total_frames')} 帧，发现 {len(air.get('bssids', []))} 个 BSSID", f"mon0 ({air.get('iface')})")
        elif util >= 50:
            add_f("airspace", "空口繁忙度与异常帧", "hit", "medium", f"占用{util}%", f"周边共 {len(air.get('bssids', []))} 个 BSSID 竞争空口", f"mon0 ({air.get('iface')})")
        else:
            add_f("airspace", "空口繁忙度与异常帧", "ok", "info", f"占用{util}% / 重传{air.get('retry_pct',0)}%", f"采集 {air.get('total_frames')} 帧，{len(air.get('bssids', []))} BSSID", f"mon0 ({air.get('iface')})")
    else:
        add_f("airspace", "空口繁忙度与异常帧", "missing", None, "无监听口", "当前探针未开启 mon0 空口监听", "air_monitor")

    # --- E4: Real Client Onboarding ---
    if onboarding:
        if not onboarding.get("success"):
            add_f("onboarding", "真实客户端入网模拟", "hit", "high", f"失败@{onboarding.get('failed_stage')}", f"SSID {onboarding.get('ssid')}: {onboarding.get('error_msg', '')}", "uxi_onboarding")
        elif float(onboarding.get("total_ms") or 0) > 5000:
            add_f("onboarding", "真实客户端入网模拟", "hit", "medium", f"{onboarding.get('total_ms')} ms", f"SSID {onboarding.get('ssid')} 入网偏慢 (>5s)", "uxi_onboarding")
        else:
            add_f("onboarding", "真实客户端入网模拟", "ok", "info", f"{onboarding.get('total_ms')} ms", f"SSID {onboarding.get('ssid')} 全阶段入网通过", "uxi_onboarding")
    else:
        add_f("onboarding", "真实客户端入网模拟", "missing", None, "待执行", "尚未完成首次入网状态机测试", "uxi_onboarding")

    # --- E5: DHCP DORA & Rogue DHCP ---
    if dhcp.get("tested"):
        if dhcp.get("rogue_detected"):
            add_f("dhcp", "DHCP DORA 与私接审计", "hit", "high", f"多源: {','.join(dhcp.get('servers', []))}", "单次 DISCOVER 收到多个服务器 OFFER，疑似私接 Rogue DHCP", "raw_dhcp_dora")
        elif not dhcp.get("ok"):
            add_f("dhcp", "DHCP DORA 与私接审计", "hit", "high", "超时无响应", f"错误: {dhcp.get('error', 'timeout')}", "raw_dhcp_dora")
        else:
            add_f("dhcp", "DHCP DORA 与私接审计", "ok", "info", f"OFFER {dhcp.get('offer_ms')} ms", f"唯一合法服务器 {','.join(dhcp.get('servers', []))}，租期 {dhcp.get('lease_time')}s", "raw_dhcp_dora")
    else:
        add_f("dhcp", "DHCP DORA 与私接审计", "missing", None, "未测", "DHCP 端口忙或未启用 DORA 探测", "raw_dhcp_dora")

    # --- E6: DNS Resolution ---
    w_dns = wired.get("dns_avg_ms")
    wf_dns = wifi.get("dns_avg_ms")
    if wf_dns is None and wifi.get("available"):
        add_f("dns", "DNS 解析矩阵", "hit", "high", "无线 DNS 失败", f"有线 DNS={w_dns}ms，但无线侧 DNS 解析超时", "raw_dns")
    elif (w_dns or 0) > 150 or (wf_dns or 0) > 150:
        add_f("dns", "DNS 解析矩阵", "hit", "medium", f"有线{w_dns}ms / 无线{wf_dns}ms", "递归 DNS 解析耗时超过 150ms 警戒线", "raw_dns")
    elif w_dns is not None or wf_dns is not None:
        add_f("dns", "DNS 解析矩阵", "ok", "info", f"有线{w_dns or '-'}ms / 无线{wf_dns or '-'}ms", "多服务器多域名解析正常", "raw_dns")
    else:
        add_f("dns", "DNS 解析矩阵", "missing", None, "无数据", "尚未采集 DNS 数据", "raw_dns")

    # --- E7: WAN Loss / VoIP MOS / Bufferbloat ---
    w_loss = float(wired.get("ext_loss_pct") or 0)
    wf_loss = float(wifi.get("ext_loss_pct") or 0)
    bloat = max(float(wired.get("bufferbloat_delta_ms") or 0), float(wifi.get("bufferbloat_delta_ms") or 0))
    if w_loss >= 10 or wf_loss >= 10:
        add_f("wan_qos", "外网丢包与队列膨胀", "hit", "high", f"丢包 有线{w_loss}% / 无线{wf_loss}%", f"VoIP MOS 有线{wired.get('voip_mos','-')} / 无线{wifi.get('voip_mos','-')}，Bufferbloat +{bloat}ms", "icmp+voip+bloat")
    elif bloat > 80:
        add_f("wan_qos", "外网丢包与队列膨胀", "hit", "medium", f"Bufferbloat +{bloat}ms", "负载下延迟膨胀显著，建议开启 SQM/FQ-CoDel", "bufferbloat")
    else:
        add_f("wan_qos", "外网丢包与队列膨胀", "ok", "info", f"丢包 {w_loss}%/{wf_loss}% · +{bloat}ms", f"VoIP MOS {wired.get('voip_mos','-')}/{wifi.get('voip_mos','-')}", "icmp+voip+bloat")

    # --- E8: LAN Security & Anomaly Audit (Ragnar) ---
    crit_anoms = [a for a in anomalies if not a.get("acknowledged") and a.get("severity") == "critical"]
    if crit_anoms:
        add_f("security", "局域网安全与异常审计", "hit", "high", f"{len(crit_anoms)} 条严重告警", f"最新: {crit_anoms[0].get('title', '')}", "lan_auditor")
    else:
        add_f("security", "局域网安全与异常审计", "ok", "info", "0 条未确认严重告警", "未发现未处理的 ARP 欺骗/Rogue AP 告警", "lan_auditor")

    findings = []
    for i, f in enumerate(findings_raw, 1):
        findings.append({"id": f"E{i}", **f})

    # --- 5-Layer Diagnostic Funnel (OLAV diag_fusion.py style) ---
    layers = [
        _build_layer("L5_app", "应用体验", "globe", [
            _chk("有线 HTTP", wired.get("http_avg_ms") if wired.get("http_avg_ms") is not None else "失败", "ms", "curl", "ok" if (wired.get("http_avg_ms") or 9999) < 800 else "warn", ts=snap_ts) if wired.get("available") else _chk("有线 HTTP", "-", "", "curl", "untested"),
            _chk("无线 HTTP", wifi.get("http_avg_ms") if wifi.get("http_avg_ms") is not None else "失败", "ms", "curl", "abnormal" if wifi.get("http_avg_ms") is None else ("ok" if wifi.get("http_avg_ms") < 800 else "warn"), ts=snap_ts) if wifi.get("available") else _chk("无线 HTTP", "-", "", "curl", "untested"),
            _chk("VoIP MOS", wifi.get("voip_mos", "-"), "", "g107", "ok" if (wifi.get("voip_mos") or 0) >= 3.8 else ("abnormal" if wifi.get("available") else "untested"), ts=snap_ts),
        ]),
        _build_layer("L2_wifi", "无线空口", "wifi", [
            _chk("信号 RSSI", rf.get("signal_dbm", "-"), "dBm", "iw", "ok" if (rf.get("signal_dbm") or -100) >= -68 else ("warn" if (rf.get("signal_dbm") or -100) >= -75 else "abnormal"), ts=snap_ts) if rf.get("connected") else _chk("无线关联", "未连接", "", "iw", "untested"),
            _chk("TX 重传", rf.get("tx_retry_pct", 0), "%", "iw", "ok" if (rf.get("tx_retry_pct") or 0) <= 8 else "warn", ts=snap_ts) if rf.get("connected") else _chk("TX 重传", "-", "", "iw", "untested"),
            _chk("空口占用", air.get("channel_util_pct", 0) if air else "-", "%", "mon0", "ok" if (air.get("channel_util_pct") or 0) < 50 else ("warn" if (air.get("channel_util_pct") or 0) < 70 else "abnormal"), ts=air.get("ts") if air else None) if air else _chk("空口监听", "未启用", "", "mon0", "untested"),
        ]),
        _build_layer("L2_wired", "有线交换", "cable", [
            _chk("双工速率", f"{l1.get('speed','-')} {l1.get('duplex','-')}", "", "ethtool", "abnormal" if str(l1.get("duplex","")).lower() == "half" else "ok", note=f"对端 {lldp.get('sys_name','-')} {lldp.get('port_id','')}", ts=snap_ts) if wired.get("available") else _chk("有线链路", "离线", "", "ethtool", "untested"),
            _chk("硬件错包", (l1.get("rx_errors", 0) or 0) + (l1.get("tx_errors", 0) or 0), "pkts", "sysfs", "ok" if ((l1.get("rx_errors", 0) or 0) + (l1.get("tx_errors", 0) or 0)) == 0 else "warn", ts=snap_ts) if wired.get("available") else _chk("错包", "-", "", "sysfs", "untested"),
        ]),
        _build_layer("L3_core", "网关地址", "server", [
            _chk("网关 RTT", wired.get("gw_rtt_ms", "-"), "ms", "icmp", "ok" if (wired.get("gw_rtt_ms") or 999) < 20 else "warn", ts=snap_ts) if wired.get("available") else _chk("网关 RTT", "-", "", "icmp", "untested"),
            _chk("DHCP", dhcp.get("offer_ms", "-"), "ms", "dora", "abnormal" if dhcp.get("rogue_detected") or (dhcp.get("tested") and not dhcp.get("ok")) else ("ok" if dhcp.get("ok") else "untested"), note=f"Server {','.join(dhcp.get('servers', []))}" if dhcp.get("servers") else "", ts=snap_ts),
            _chk("DNS 耗时", w_dns if w_dns is not None else "-", "ms", "dns", "ok" if (w_dns or 999) < 100 else "warn", ts=snap_ts) if w_dns is not None else _chk("DNS", "-", "", "dns", "untested"),
        ]),
        _build_layer("L3_wan", "出口公网", "cloud", [
            _chk("有线丢包", wired.get("ext_loss_pct", 0), "%", "icmp", "ok" if w_loss < 5 else "abnormal", ts=snap_ts) if wired.get("available") else _chk("有线丢包", "-", "", "icmp", "untested"),
            _chk("无线丢包", wifi.get("ext_loss_pct", 0), "%", "icmp", "ok" if wf_loss < 5 else "abnormal", ts=snap_ts) if wifi.get("available") else _chk("无线丢包", "-", "", "icmp", "untested"),
            _chk("队列膨胀", f"+{bloat}", "ms", "bloat", "ok" if bloat < 60 else ("warn" if bloat < 100 else "abnormal"), ts=snap_ts),
        ]),
    ]

    # --- Cross-Source Verification (Wired vs Wireless + Multi-Probe Peer Comparison) ---
    cross_checks: List[Dict[str, Any]] = []
    if wired.get("available") and wifi.get("available"):
        if w_loss < 5 and wf_loss >= 15:
            cross_checks.append({"pair": "同机有线 vs 无线", "status": "conflict", "detail": f"有线正常(丢包{w_loss}%)但无线严重异常(丢包{wf_loss}%) → 故障定界在无线接入/路由侧"})
        elif w_loss >= 15 and wf_loss >= 15:
            cross_checks.append({"pair": "同机有线 vs 无线", "status": "consistent", "detail": f"有线({w_loss}%)与无线({wf_loss}%)同时丢包 → 故障位于网关或公网出口"})
        else:
            cross_checks.append({"pair": "同机有线 vs 无线", "status": "consistent", "detail": f"有线(GW {wired.get('gw_rtt_ms','-')}ms)与无线(GW {wifi.get('gw_rtt_ms','-')}ms)通道表现一致"})

    if peer_snapshots:
        for ps in peer_snapshots:
            if ps.get("probe_id") == probe_id:
                continue
            p_score = ps.get("health_score", 0)
            my_score = snap.get("health_score", 0)
            diff = abs(float(my_score or 0) - float(p_score or 0))
            if diff >= 20:
                cross_checks.append({
                    "pair": f"多探针交叉 ({probe_id} vs {ps['probe_id']})",
                    "status": "conflict",
                    "detail": f"体验分差异显著 ({my_score} vs {p_score}) → 偏向局部接入点/单机链路问题而非全网故障",
                })
            else:
                cross_checks.append({
                    "pair": f"多探针交叉 ({probe_id} vs {ps['probe_id']})",
                    "status": "consistent",
                    "detail": f"两探针整体体验接近 ({my_score} vs {p_score})，趋势一致",
                })

    return {
        "ts": now,
        "probe_id": probe_id,
        "findings": findings,
        "layers": layers,
        "cross_checks": cross_checks,
    }
