"""Evidence-First Root Cause Analysis (RCA) & Before/After A/B Verification Engine.

Inspired by zemul/wifi-optimizer:
1. Never guess blindly: isolate the exact fault domain by comparing simultaneous
   Wired (eth) vs Wireless (wlan) + Air-side (mon0) + Onboarding + Discovery evidence.
2. Produce minimal, concrete, protocol-grounded recommendations.
3. Support Before/After A/B snapshot comparison to prove whether a change improved
   or regressed real user experience.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional


def compute_health_score(wired: Dict[str, Any], wireless: Dict[str, Any], air: Optional[Dict[str, Any]] = None) -> float:
    """Compute 0-100 UXI experience score grounded in real protocol metrics."""
    score = 100.0

    # Wired L1/L2 penalties
    l1 = wired.get("l1", {})
    if l1.get("duplex", "").lower() == "half":
        score -= 18.0
    if not l1.get("link_up", True):
        score -= 25.0

    # Loss & Latency across active paths
    for path in (wired, wireless):
        if not path or not path.get("available"):
            continue
        loss = float(path.get("ext_loss_pct", 0.0) or 0.0)
        gw_rtt = float(path.get("gw_rtt_ms", 0.0) or 0.0)
        dns_ms = float(path.get("dns_avg_ms", 0.0) or 0.0)
        bloat = float(path.get("bufferbloat_delta_ms", 0.0) or 0.0)
        mos = float(path.get("voip_mos", 4.4) or 4.4)

        score -= min(25.0, loss * 2.0)
        if gw_rtt > 20:
            score -= min(15.0, (gw_rtt - 20) * 0.2)
        if dns_ms > 80:
            score -= min(10.0, (dns_ms - 80) * 0.05)
        if bloat > 60:
            score -= min(12.0, (bloat - 60) * 0.08)
        if mos < 3.8:
            score -= min(12.0, (3.8 - mos) * 10.0)

    # Wireless RF penalties
    rf = wireless.get("rf", {}) if wireless else {}
    rssi = rf.get("signal_dbm")
    if isinstance(rssi, (int, float)) and rssi < -70:
        score -= min(15.0, (-70 - rssi) * 0.8)
    retry_pct = float(rf.get("tx_retry_pct", 0.0) or 0.0)
    if retry_pct > 15:
        score -= min(15.0, (retry_pct - 15) * 0.5)

    # Air-side penalties
    if air:
        if float(air.get("channel_util_pct", 0.0) or 0.0) > 65:
            score -= 10.0
        if int(air.get("deauth_count", 0) or 0) > 10:
            score -= 12.0

    return round(max(0.0, min(100.0, score)), 1)


def analyze_rca(
    probe_id: str,
    wired: Dict[str, Any],
    wireless: Dict[str, Any],
    air: Optional[Dict[str, Any]] = None,
    latest_onboarding: Optional[Dict[str, Any]] = None,
    anomalies: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run deterministic Fault Isolation Matrix over simultaneous multi-layer telemetry."""
    evidence: List[str] = []
    recommendations: List[str] = []
    findings: List[Dict[str, Any]] = []

    w_l1 = wired.get("l1", {}) if wired else {}
    w_lldp = wired.get("lldp", {}) if wired else {}
    rf = wireless.get("rf", {}) if wireless else {}

    # 1. Wired L1/L2 Duplex / Link Errors
    if w_l1.get("duplex", "").lower() == "half":
        sw = f"{w_lldp.get('sys_name', '未知交换机')} {w_lldp.get('port_id', '')}".strip()
        findings.append({
            "domain": "L1/L2 有线链路（双工不匹配）",
            "severity": "critical",
            "confidence": 0.98,
            "summary": f"有线网卡 {w_l1.get('iface', 'eth1')} 协商为 {w_l1.get('speed', '?')} Half Duplex（对端: {sw}）",
            "evidence": [
                f"ethtool 实测 Duplex=Half, Speed={w_l1.get('speed', 'unknown')}",
                f"LLDP 对端交换机: {sw} (MgmtIP: {w_lldp.get('mgmt_ip', '-')})",
            ],
            "recommendations": [
                f"检查交换机端口 {w_lldp.get('port_id', '')} 与网卡自协商配置，强制/恢复为 Full Duplex",
                "排查网线/USB 网卡驱动是否存在物理层降级，修复后使用 Before/After 验证丢包与错误计数归零",
            ],
        })

    # 2. Rogue DHCP / DHCP Slowness
    for role_name, path in (("有线", wired), ("无线", wireless)):
        if not path:
            continue
        dhcp = path.get("dhcp", {})
        if dhcp.get("rogue_detected"):
            servers = ", ".join(dhcp.get("servers", []))
            findings.append({
                "domain": "L2/L3 DHCP 异常（疑似私接 Rogue DHCP）",
                "severity": "critical",
                "confidence": 0.96,
                "summary": f"{role_name}网段检测到多个 DHCP Server 响应 OFFER: {servers}",
                "evidence": [f"单次 DHCPDISCOVER 收到多台服务器响应: {servers}"],
                "recommendations": [
                    "在接入交换机开启 DHCP Snooping，仅将合法上联口设为 Trusted",
                    "定位非授权 DHCP 服务器所在接入端口并隔离",
                ],
            })
        elif dhcp.get("ok") is False and dhcp.get("tested"):
            findings.append({
                "domain": "L2/L3 DHCP 获取失败",
                "severity": "critical",
                "confidence": 0.90,
                "summary": f"{role_name} DHCP DORA 探测超时（无 OFFER 响应）",
                "evidence": [f"{role_name} 发送原始 DHCPDISCOVER 超时，error={dhcp.get('error', 'timeout')}"],
                "recommendations": ["检查 VLAN 中继（ip helper-address）与 DHCP 地址池剩余容量"],
            })

    # 3. Wireless Onboarding Failure
    if latest_onboarding and not latest_onboarding.get("success"):
        stage = latest_onboarding.get("failed_stage", "unknown")
        findings.append({
            "domain": f"无线入网失败（阶段: {stage}）",
            "severity": "critical",
            "confidence": 0.95,
            "summary": f"SSID '{latest_onboarding.get('ssid')}' 入网在 {stage} 阶段失败: {latest_onboarding.get('error_msg', '')}",
            "evidence": [
                f"最近一次真实客户端入网总耗时 {latest_onboarding.get('total_ms', 0)} ms，失败阶段: {stage}",
                f"各阶段耗时: {latest_onboarding.get('phases', {})}",
            ],
            "recommendations": [
                "下载对应自动触发的 PCAP 抓包摘要核对 802.11 Auth/EAPOL 4-Way 或 DHCP 丢包点",
                "若卡在 4-Way/802.1X，核查 RADIUS/PSK 密钥及 PMF(802.11w) 兼容性",
            ],
        })

    # 4. Wired vs Wireless Fault Isolation Matrix
    wired_ok = bool(wired.get("available")) and float(wired.get("ext_loss_pct", 0) or 0) < 5.0 and float(wired.get("gw_rtt_ms", 0) or 0) < 25.0
    wifi_avail = bool(wireless.get("available"))
    wifi_gw_rtt = float(wireless.get("gw_rtt_ms", 0) or 0)
    wifi_loss = float(wireless.get("ext_loss_pct", 0) or 0)
    wired_loss = float(wired.get("ext_loss_pct", 0) or 0)
    wired_gw_rtt = float(wired.get("gw_rtt_ms", 0) or 0)

    if wifi_avail and wired_ok and (wifi_loss >= 5.0 or wifi_gw_rtt > 35.0):
        rssi = rf.get("signal_dbm", "N/A")
        retry = rf.get("tx_retry_pct", 0)
        util = air.get("channel_util_pct", 0) if air else 0
        findings.append({
            "domain": "无线射频/空口瓶颈（有线正常，仅无线劣化）",
            "severity": "warning" if wifi_loss < 15 else "critical",
            "confidence": 0.92,
            "summary": f"有线稳定（GW {wired_gw_rtt:.1f}ms / 丢包 {wired_loss:.1f}%），但无线劣化（GW {wifi_gw_rtt:.1f}ms / 丢包 {wifi_loss:.1f}%）",
            "evidence": [
                f"同口径对比: 有线丢包 {wired_loss:.1f}% vs 无线丢包 {wifi_loss:.1f}%",
                f"无线 RF: RSSI={rssi} dBm, 重传率={retry}%, 空口信道占用={util}%",
            ],
            "recommendations": [
                "若空口信道占用 >50% 或同频 AP 过多，将信道从拥挤频宽（如 80MHz）收窄至 40MHz 并切换至干净信道",
                "若 RSSI < -72 dBm，排查 AP 功率/位置及终端 802.11k/v/r 漫游粘滞",
            ],
        })
    elif wifi_avail and not wired_ok and wired_loss >= 5.0 and wifi_loss >= 5.0:
        findings.append({
            "domain": "上联网关 / WAN 出口共性故障",
            "severity": "critical",
            "confidence": 0.93,
            "summary": f"有线（丢包 {wired_loss:.1f}%）与无线（丢包 {wifi_loss:.1f}%）同时异常，问题位于网关或外网出口而非空口",
            "evidence": [
                f"有线外网丢包 {wired_loss:.1f}%, GW RTT {wired_gw_rtt:.1f}ms",
                f"无线外网丢包 {wifi_loss:.1f}%, GW RTT {wifi_gw_rtt:.1f}ms",
            ],
            "recommendations": [
                "执行逐跳 MTR 路径分析定位丢包起始跳（内网汇聚 vs 运营商出口）",
                "检查出口带宽打满或防火墙会话表瓶颈",
            ],
        })

    # 5. Bufferbloat detection (wifi-optimizer signature check)
    for role_name, path in (("无线", wireless), ("有线", wired)):
        bloat = float(path.get("bufferbloat_delta_ms", 0) or 0) if path else 0
        if bloat > 80.0:
            findings.append({
                "domain": f"队列膨胀 Bufferbloat（{role_name}）",
                "severity": "warning",
                "confidence": 0.88,
                "summary": f"{role_name}在负载下时延激增 +{bloat:.1f} ms（空闲 vs 负载膨胀严重）",
                "evidence": [f"Bufferbloat 负载增量 +{bloat:.1f} ms（阈值 80ms）"],
                "recommendations": [
                    "在出口路由器启用 SQM / FQ-CoDel / CAKE 主动队列管理",
                    "限制单终端突发带宽并开启 WMM/DSCP EF 语音优先队列",
                ],
            })

    # 6. Air-side Deauth Storm / High Retry
    if air:
        deauth = int(air.get("deauth_count", 0) or 0)
        air_retry = float(air.get("retry_pct", 0) or 0)
        if deauth >= 10:
            findings.append({
                "domain": "空口 Deauth/Disassoc 异常风暴",
                "severity": "critical",
                "confidence": 0.91,
                "summary": f"mon0 监听窗口捕获 {deauth} 帧 Deauth 管理帧，疑似干扰踢下线或漫游震荡",
                "evidence": [f"Deauth={deauth}, Disassoc={air.get('disassoc_count', 0)}, 空口重传={air_retry}%"],
                "recommendations": [
                    "检查 AP 侧 802.11w (PMF) 是否开启以防伪造 Deauth 攻击",
                    "查看抓取的空口管理帧 Reason Code 区分弱信号剔除（Code 34）还是认证失败（Code 15/23）",
                ],
            })

    # 7. DNS Resolver Degradation
    for role_name, path in (("无线", wireless), ("有线", wired)):
        if path and float(path.get("dns_avg_ms", 0) or 0) > 150.0:
            findings.append({
                "domain": f"DNS 解析缓慢（{role_name}）",
                "severity": "warning",
                "confidence": 0.85,
                "summary": f"{role_name} DNS 平均解析耗时 {path.get('dns_avg_ms')} ms，将拖慢所有网页首屏",
                "evidence": [f"DNS 平均耗时 {path.get('dns_avg_ms')} ms, 详情={path.get('dns_matrix', [])[:3]}"],
                "recommendations": ["比对内网递归 DNS 与 223.5.5.5/119.29.29.29 响应速度，优化上游转发或开启本地缓存"],
            })

    # Pick primary finding or healthy verdict
    sev_rank = {"critical": 3, "warning": 2, "info": 1}
    if not findings:
        return {
            "ts": time.time(),
            "probe_id": probe_id,
            "fault_domain": "网络健康（全栈正常）",
            "severity": "info",
            "confidence": 0.95,
            "summary": "有线与无线全协议栈探测均在健康基线内，未发现明显瓶颈或异常。",
            "evidence": [
                f"有线 GW RTT={wired_gw_rtt:.1f}ms, 丢包={wired_loss:.1f}%",
                f"无线 GW RTT={wifi_gw_rtt:.1f}ms, 丢包={wifi_loss:.1f}%, RSSI={rf.get('signal_dbm', 'N/A')} dBm",
            ],
            "recommendations": ["可建立当前状态为 Before 基线快照，用于后续网络调优的 A/B 对比验证。"],
            "all_findings": [],
        }

    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 0), x["confidence"]), reverse=True)
    top = findings[0]
    for f in findings:
        evidence.extend(f["evidence"])
        recommendations.extend(f["recommendations"])

    return {
        "ts": time.time(),
        "probe_id": probe_id,
        "fault_domain": top["domain"],
        "severity": top["severity"],
        "confidence": top["confidence"],
        "summary": top["summary"],
        "evidence": evidence[:10],
        "recommendations": list(dict.fromkeys(recommendations))[:8],
        "all_findings": findings,
    }


def compare_ab_snapshots(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    """wifi-optimizer style Before/After like-for-like verification diff."""
    bm = before.get("metrics", {})
    am = after.get("metrics", {})

    # (key, label, unit, lower_is_better)
    specs = [
        ("health_score", "综合体验评分", "分", False),
        ("wifi_gw_rtt_ms", "无线网关时延", "ms", True),
        ("wired_gw_rtt_ms", "有线网关时延", "ms", True),
        ("wifi_ext_loss_pct", "无线外网丢包", "%", True),
        ("wifi_dns_ms", "无线 DNS 耗时", "ms", True),
        ("wifi_http_ms", "无线 HTTP 首包", "ms", True),
        ("wifi_voip_mos", "无线 VoIP MOS", "", False),
        ("wifi_bufferbloat_ms", "无线 Bufferbloat", "ms", True),
        ("wifi_rssi_dbm", "无线信号 RSSI", "dBm", False),
        ("wifi_retry_pct", "无线重传率", "%", True),
        ("air_util_pct", "空口信道占用", "%", True),
        ("onboarding_ms", "无线入网总耗时", "ms", True),
    ]

    diffs = []
    improved = 0
    regressed = 0

    for key, label, unit, lower_better in specs:
        bv = bm.get(key)
        av = am.get(key)
        if bv is None or av is None:
            continue
        delta = round(float(av) - float(bv), 2)
        if abs(delta) < 0.05:
            status = "neutral"
        elif (delta < 0 and lower_better) or (delta > 0 and not lower_better):
            status = "improved"
            improved += 1
        else:
            status = "regressed"
            regressed += 1
        diffs.append({
            "key": key,
            "label": label,
            "unit": unit,
            "before": round(float(bv), 2),
            "after": round(float(av), 2),
            "delta": delta,
            "status": status,
        })

    if improved > regressed:
        verdict = "IMPROVED"
        verdict_text = f"优化生效：{improved} 项关键指标改善，{regressed} 项回退。"
    elif regressed > improved:
        verdict = "REGRESSED"
        verdict_text = f"体验回退：{regressed} 项指标变差，仅 {improved} 项改善，建议回滚变更。"
    else:
        verdict = "NEUTRAL"
        verdict_text = "变更前后核心体验指标无显著统计差异。"

    return {
        "before_id": before["id"],
        "after_id": after["id"],
        "before_label": before["label"],
        "after_label": after["label"],
        "verdict": verdict,
        "verdict_text": verdict_text,
        "improved_count": improved,
        "regressed_count": regressed,
        "diffs": diffs,
    }
