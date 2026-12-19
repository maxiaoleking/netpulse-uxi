/* NetPulse UXI × OLAV AI Ops — Modular SPA Controller (v2.1 Audited & Linked) */
const state = {
  probeId: null,
  activeTab: "overview",
  rangeSec: 3600,
  charts: {},
  sse: null,
  chatHistory: [],
  aiReports: [],
  pendingCmds: new Map(),
};

const TAB_TITLES = {
  overview: "体验总览",
  history: "历史回溯",
  wireless: "无线与空口",
  wired: "有线与发现",
  pcap: "PCAP 协议抓包",
  optimize: "A/B 调优验证",
  aiops: "AI 运维工作台",
  settings: "配置与探针",
};

const LAYER_TARGET_TAB = {
  L5_app: "history",
  L2_wifi: "wireless",
  L2_wired: "wired",
  L3_core: "wired",
  L3_wan: "history",
};

const DIM_TARGET_TAB = {
  wired_l1: "wired",
  wifi_rf: "wireless",
  airspace: "wireless",
  onboarding: "wireless",
  dhcp: "wired",
  dns: "history",
  wan_qos: "history",
  security: "wired",
};

const $ = (id) => document.getElementById(id);

function toast(msg, isError = false) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.style.background = isError ? "var(--crit)" : "var(--text)";
  el.style.color = isError ? "#fff" : "var(--surface)";
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 3000);
}

function fmtTime(ts) {
  return ts ? new Date(ts * 1000).toLocaleTimeString("zh-CN", { hour12: false }) : "-";
}

function fmtDateTime(ts) {
  return ts ? new Date(ts * 1000).toLocaleString("zh-CN", { hour12: false }) : "-";
}

function escHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function renderMd(md) {
  const safe = escHtml(md || "");
  return safe
    .replace(/^###\s+(.+)$/gm, "<h3>$1</h3>")
    .replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/^- (.+)$/gm, "• $1")
    .replace(/\n/g, "<br>");
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errObj = await res.json();
      if (errObj?.detail) detail = errObj.detail;
    } catch {}
    throw new Error(detail);
  }
  return res.json();
}

function badge(sev, text) {
  const s = String(sev || "neutral").toLowerCase();
  const cls = s === "critical" || s === "high" || s === "abnormal" ? "badge-crit"
    : s === "warning" || s === "medium" || s === "warn" ? "badge-warn"
    : s === "ok" || s === "info" ? "badge-ok"
    : s === "blue" ? "badge-blue" : "badge-neutral";
  return `<span class="badge ${cls}">${escHtml(text || sev)}</span>`;
}

function navigateTo(tab, updateHash = true) {
  if (!TAB_TITLES[tab]) tab = "overview";
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  state.activeTab = tab;
  $("pageTitle").textContent = TAB_TITLES[tab];
  if (updateHash) {
    const h = tab === "overview" ? "#/uxi" : `#/${tab}`;
    if (location.hash !== h) history.replaceState(null, "", h);
  }
  refreshActiveTab();
}

function switchProbe(pid) {
  if (!pid) return;
  state.probeId = pid;
  if ($("probeSelect")) $("probeSelect").value = pid;
  toast(`已切换至探针 ${pid}`);
  refreshActiveTab();
}

// --- Overview ---
async function loadOverview() {
  try {
    const q = state.probeId ? `?probe_id=${encodeURIComponent(state.probeId)}` : "";
    const data = await api(`/api/v1/overview${q}`);

    const probes = data.probes || [];
    if (probes.length && (!state.probeId || !probes.some((p) => p.probe_id === state.probeId))) {
      state.probeId = data.selected_probe || probes[0].probe_id;
    }

    $("probeSelect").innerHTML = probes.length
      ? probes.map((p) => `<option value="${escHtml(p.probe_id)}" ${p.probe_id === state.probeId ? "selected" : ""}>${escHtml(p.probe_id)} (${escHtml(p.ip_addr || p.status)})</option>`).join("")
      : `<option value="">等待探针上线</option>`;

    // Sidebar probe cards
    const peers = data.peer_summaries || [];
    $("sbProbes").innerHTML = probes.map((p) => {
      const ps = peers.find((x) => x.probe_id === p.probe_id);
      const sc = ps?.health_score != null ? `${ps.health_score}` : "--";
      const cls = p.probe_id === state.probeId ? "active" : "";
      return `<div class="sb-probe-card ${cls}" data-probe="${escHtml(p.probe_id)}">
        <div><div style="font-weight:600">${escHtml(p.probe_id)}</div><div style="font-size:11px;color:var(--muted)">${escHtml(p.ip_addr || "-")}</div></div>
        ${badge(p.status === "online" ? (ps?.health_score >= 80 ? "ok" : "warn") : "critical", p.status === "online" ? sc : "离线")}
      </div>`;
    }).join("") || `<div class="card-desc">暂无节点</div>`;

    $("sbProbes").querySelectorAll(".sb-probe-card").forEach((el) => {
      el.addEventListener("click", () => switchProbe(el.dataset.probe));
    });

    if (data.db) $("dbBadge").textContent = `DB ${data.db.db_mb} MB`;

    // Circular Gauge
    const snap = data.snapshot;
    if (snap) {
      const score = Number(snap.health_score ?? 0);
      const circ = 351.86;
      const arc = $("gaugeArc");
      arc.style.strokeDashoffset = (circ * (1 - score / 100)).toFixed(1);
      arc.style.stroke = score >= 85 ? "var(--ok)" : score >= 65 ? "var(--warn)" : "var(--crit)";
      $("ovScore").textContent = score.toFixed(1);
      $("ovGrade").textContent = score >= 85 ? "体验优秀" : score >= 65 ? "轻度劣化" : "体验异常";
      $("ovProbeTag").textContent = snap.probe_id;
      $("ovUpdated").textContent = `最后采样: ${fmtDateTime(snap.ts)}`;

      // Wired & Wireless Cards
      const w = snap.wired || {};
      const dupBad = String(w.l1?.duplex || "").toLowerCase() === "half";
      $("wiredPill").className = "badge " + (w.available ? (dupBad ? "badge-crit" : "badge-ok") : "badge-neutral");
      $("wiredPill").textContent = w.available ? `${w.iface} · ${w.ipv4}` : "未连接";
      $("wiredKv").innerHTML = [
        ["速率 / 双工", `${w.l1?.speed || "-"} / ${w.l1?.duplex || "-"}`, dupBad ? "tile-crit" : ""],
        ["LLDP 交换机", `${w.lldp?.sys_name || "-"} ${w.lldp?.port_id || ""}`, ""],
        ["网关 RTT / 丢包", `${w.gw_rtt_ms ?? "-"} ms / ${w.gw_loss_pct ?? 0}%`, ""],
        ["DHCP OFFER", w.dhcp?.rogue_detected ? "⚠ Rogue" : `${w.dhcp_offer_ms ?? "-"} ms`, w.dhcp?.rogue_detected ? "tile-crit" : ""],
        ["DNS / HTTP", `${w.dns_avg_ms ?? "-"} / ${w.http_avg_ms ?? "-"} ms`, ""],
        ["VoIP MOS / 膨胀", `${w.voip_mos ?? "-"} / +${w.bufferbloat_delta_ms ?? 0}ms`, ""],
      ].map(([k, v, c]) => `<div class="m-tile ${c}"><div class="m-k">${k}</div><div class="m-v">${escHtml(v)}</div></div>`).join("");

      const wf = snap.wireless || {};
      const rf = wf.rf || {};
      const wfBad = wf.available && (Number(wf.ext_loss_pct || 0) >= 15 || wf.gw_rtt_ms == null);
      $("wifiPill").className = "badge " + (wf.available ? (wfBad ? "badge-warn" : "badge-ok") : "badge-neutral");
      $("wifiPill").textContent = wf.available ? `${wf.iface} · ${rf.ssid || "-"}` : "未关联";
      $("wifiKv").innerHTML = [
        ["SSID / 信道", `${rf.ssid || "-"} · Ch ${rf.channel || "-"}`, ""],
        ["RSSI / 协商速率", `${rf.signal_dbm ?? "-"} dBm / ${rf.tx_bitrate_mbps ?? "-"}M`, ""],
        ["网关 RTT / 外网丢包", `${wf.gw_rtt_ms ?? "-"} ms / ${wf.ext_loss_pct ?? 0}%`, wfBad ? "tile-warn" : ""],
        ["TX 重传率", `${rf.tx_retry_pct ?? 0}% (${rf.tx_retries ?? 0})`, ""],
        ["DNS / HTTP", `${wf.dns_avg_ms ?? "-"} / ${wf.http_avg_ms ?? "-"} ms`, ""],
        ["VoIP MOS / 膨胀", `${wf.voip_mos ?? "-"} / +${wf.bufferbloat_delta_ms ?? 0}ms`, ""],
      ].map(([k, v, c]) => `<div class="m-tile ${c}"><div class="m-k">${k}</div><div class="m-v">${escHtml(v)}</div></div>`).join("");
    }

    // OLAV 5-Layer Funnel & Cross-Checks
    const rca = data.rca;
    if (rca) {
      const sev = String(rca.severity || "info");
      $("rcaHeadline").textContent = `${rca.fault_domain} — ${rca.summary}`;
      const rcaBadgeEl = $("rcaSevBadge");
      if (rcaBadgeEl) {
        rcaBadgeEl.className = `badge ${sev === "critical" ? "badge-crit" : sev === "warning" ? "badge-warn" : "badge-ok"}`;
        rcaBadgeEl.textContent = sev.toUpperCase();
      }
      $("rcaRecList").innerHTML = (rca.recommendations || []).map((r) => `<li>${escHtml(r)}</li>`).join("") || "<li>网络运行平稳，无需改动</li>";
    }

    const fusion = data.fusion;
    if (fusion) {
      $("funnelGrid").innerHTML = (fusion.layers || []).map((l) => `
        <div class="funnel-step st-${l.status} clickable" data-target="${LAYER_TARGET_TAB[l.id] || "overview"}" title="点击下钻查看详情">
          <div class="f-name"><span>${escHtml(l.name)}</span>${badge(l.status, l.status === "ok" ? "正常" : l.status === "abnormal" ? "异常" : l.status === "warn" ? "预警" : "未测")}</div>
          <div class="f-sum">${escHtml(l.summary)}</div>
          <div class="f-checks">
            ${(l.checks || []).map((c) => `<div class="f-chk-row"><span style="color:var(--muted)">${escHtml(c.name)}</span><b>${escHtml(c.value)}${escHtml(c.unit)}</b></div>`).join("")}
          </div>
        </div>`).join("");

      $("funnelGrid").querySelectorAll(".funnel-step").forEach((el) => {
        el.addEventListener("click", () => navigateTo(el.dataset.target));
      });

      $("crossChecksBar").innerHTML = (fusion.cross_checks || []).map((c) => `
        <div class="cross-pill ${c.status === "conflict" ? "conflict" : ""}"><b>${escHtml(c.pair)}：</b>${escHtml(c.detail)}</div>`).join("")
        || `<span class="card-desc">接入更多探针后自动启用多点交叉验证</span>`;

      $("findingsList").innerHTML = (fusion.findings || []).map((f) => {
        const cls = f.status === "hit" ? (f.severity === "high" ? "hit-high" : "hit-medium") : "hit-ok";
        const targetTab = DIM_TARGET_TAB[f.dimension] || "overview";
        return `<div class="finding-row ${cls}">
          <div style="min-width:0;flex:1">
            <div><span class="eid">${f.id}</span><b>${escHtml(f.label)}</b> · <code>${escHtml(f.value)}</code></div>
            <div class="card-desc">${escHtml(f.detail)} <span style="opacity:.7">(${escHtml(f.source)})</span></div>
          </div>
          <div class="btn-row" style="flex-shrink:0">
            ${badge(f.status === "hit" ? f.severity : f.status === "ok" ? "ok" : "neutral", f.status === "hit" ? (f.severity || "hit") : f.status === "ok" ? "正常" : "无数据")}
            <button class="btn btn-soft btn-sm" data-goto="${targetTab}">查看</button>
            <button class="btn btn-soft btn-sm" data-ask="请详细分析证据 [${f.id}] ${f.label} (${f.value}) 的成因与最小改动修复步骤">问 AI</button>
          </div>
        </div>`;
      }).join("");

      $("findingsList").querySelectorAll("[data-goto]").forEach((b) => {
        b.addEventListener("click", () => navigateTo(b.dataset.goto));
      });
      $("findingsList").querySelectorAll("[data-ask]").forEach((b) => {
        b.addEventListener("click", () => openAiWithPrompt(b.dataset.ask));
      });
    }

    // Multi-Probe Matrix
    $("peerMatrixBody").innerHTML = peers.map((p) => `
      <tr class="clickable" data-probe="${escHtml(p.probe_id)}">
        <td><b>${escHtml(p.probe_id)}</b> <span style="color:var(--muted)">${escHtml(p.ip_addr)}</span></td>
        <td>${badge(p.status === "online" ? "ok" : "critical", p.status)}</td>
        <td><b>${p.health_score ?? "-"}</b></td>
        <td>${p.wired_gw_ms ?? "-"} ms</td>
        <td>${String(p.wired_duplex).toLowerCase() === "half" ? badge("critical", "Half") : badge("ok", p.wired_duplex)}</td>
        <td>${escHtml(p.wifi_ssid)} (${p.wifi_rssi ?? "-"} dBm)</td>
        <td>${p.wifi_gw_ms ?? "-"} ms</td>
        <td>${p.wifi_loss ?? "-"}%</td>
        <td>${p.voip_mos ?? "-"}</td>
      </tr>`).join("") || `<tr><td colspan="9">等待探针上报...</td></tr>`;

    $("peerMatrixBody").querySelectorAll("tr[data-probe]").forEach((tr) => {
      tr.addEventListener("click", () => switchProbe(tr.dataset.probe));
    });

    // Onboarding Waterfall
    const onb = (data.onboarding || [])[0];
    if (onb) {
      $("onbPill").className = "badge " + (onb.success ? "badge-ok" : "badge-crit");
      $("onbPill").textContent = `${onb.ssid} · ${onb.success ? "PASS" : "FAIL@" + onb.failed_stage} · ${onb.total_ms}ms`;
      const ph = onb.phases || {};
      const rows = [["Scan 扫描", ph.scan_ms], ["802.11 关联认证", ph.l2_assoc_ms], ["DHCP 获取 IP", ph.dhcp_ms], ["Captive Portal", ph.portal_ms], ["DNS 解析", ph.dns_ms], ["HTTPS 首包", ph.http_ms]];
      const maxV = Math.max(100, ...rows.map((r) => Number(r[1] || 0)));
      $("onbWaterfall").innerHTML = rows.map(([n, v]) => `
        <div class="wf-row"><span>${n}</span><div class="wf-track"><div class="wf-fill" style="width:${Math.min(100, Math.round((Number(v || 0) / maxV) * 100))}%"></div></div><span style="text-align:right;font-weight:600">${v != null ? v + " ms" : "-"}</span></div>`).join("");
    } else {
      $("onbWaterfall").innerHTML = `<div class="card-desc">尚未记录入网测试，点击左侧「入网测试」即可执行。</div>`;
    }
  } catch (e) {
    toast("加载总览失败: " + e.message, true);
  }
}

// --- History ---
function getChart(id) {
  if (!window.echarts) return null;
  const el = $(id);
  if (!el) return null;
  if (!state.charts[id]) state.charts[id] = echarts.init(el);
  return state.charts[id];
}

function resizeCharts() {
  Object.values(state.charts).forEach((c) => { try { c.resize(); } catch {} });
}

async function loadHistory() {
  if (!state.probeId) return;
  try {
    const r = state.rangeSec;
    const [wRtt, wfRtt, sc, rssi, ret, ut, dns, bl] = await Promise.all([
      api(`/api/v1/history?probe_id=${state.probeId}&metric=gw_rtt_ms&iface_role=wired&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=gw_rtt_ms&iface_role=wireless&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=health_score&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=rssi_dbm&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=air_retry_pct&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=air_util_pct&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=dns_avg_ms&iface_role=wired&range_sec=${r}`),
      api(`/api/v1/history?probe_id=${state.probeId}&metric=bufferbloat_delta_ms&iface_role=wired&range_sec=${r}`),
    ]);
    $("histResPill").textContent = `精度: ${wRtt.resolution}`;
    const pair = (pts) => (pts || []).map((p) => [p.ts * 1000, p.avg]);
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const axisClr = isDark ? "#8fa1bc" : "#64748b";
    const opt = (series) => {
      const hasData = series.some((s) => (s.data || []).length > 0);
      return {
        tooltip: { trigger: "axis" },
        legend: { top: 0, textStyle: { color: axisClr } },
        grid: { left: 48, right: 18, top: 34, bottom: 26 },
        xAxis: { type: "time", axisLabel: { color: axisClr } },
        yAxis: { type: "value", axisLabel: { color: axisClr }, splitLine: { lineStyle: { color: "rgba(100,116,139,0.16)" } } },
        graphic: hasData ? [] : [{ type: "text", left: "center", top: "middle", style: { text: "该时段暂无采样数据", fill: axisClr, fontSize: 13 } }],
        series,
      };
    };
    requestAnimationFrame(() => {
      getChart("chartRtt")?.setOption(opt([
        { name: "有线 GW RTT", type: "line", smooth: true, showSymbol: false, data: pair(wRtt.points) },
        { name: "无线 GW RTT", type: "line", smooth: true, showSymbol: false, data: pair(wfRtt.points) },
      ]), true);
      getChart("chartScore")?.setOption(opt([{ name: "体验分", type: "line", smooth: true, showSymbol: false, areaStyle: { opacity: 0.14 }, data: pair(sc.points) }]), true);
      getChart("chartRf")?.setOption(opt([
        { name: "空口占用 %", type: "line", showSymbol: false, data: pair(ut.points) },
        { name: "空口重传 %", type: "line", showSymbol: false, data: pair(ret.points) },
        { name: "RSSI dBm", type: "line", showSymbol: false, data: pair(rssi.points) },
      ]), true);
      getChart("chartApp")?.setOption(opt([
        { name: "DNS ms", type: "line", showSymbol: false, data: pair(dns.points) },
        { name: "Bufferbloat +ms", type: "line", showSymbol: false, data: pair(bl.points) },
      ]), true);
      resizeCharts();
    });
  } catch (e) {
    toast("加载历史数据失败: " + e.message, true);
  }
}

// --- Wireless ---
async function loadWireless() {
  if (!state.probeId) return;
  try {
    const [onb, airData] = await Promise.all([
      api(`/api/v1/onboarding?probe_id=${state.probeId}&limit=20`),
      api(`/api/v1/air?probe_id=${state.probeId}`),
    ]);
    $("onbTableBody").innerHTML = (onb.runs || []).map((r) => {
      const p = r.phases || {};
      return `<tr>
        <td>${fmtDateTime(r.ts)}</td><td><b>${escHtml(r.ssid)}</b></td><td>${escHtml(r.bssid || "-")} / Ch ${r.channel || "-"}</td>
        <td>${r.success ? badge("ok", "PASS") : badge("critical", r.failed_stage)}</td>
        <td>${p.scan_ms ?? "-"}</td><td>${p.l2_assoc_ms ?? "-"}</td><td>${p.dhcp_ms ?? "-"}</td>
        <td>${p.portal_ms ?? "-"}</td><td>${p.dns_ms ?? "-"}</td><td>${p.http_ms ?? "-"}</td><td><b>${r.total_ms} ms</b></td>
      </tr>`;
    }).join("") || `<tr><td colspan="11">暂无入网记录</td></tr>`;

    const air = airData.air;
    if (air) {
      $("airChips").innerHTML = [
        badge("blue", `采样 ${air.total_frames} 帧`),
        badge(air.channel_util_pct > 55 ? "warn" : "ok", `信道占用 ${air.channel_util_pct}%`),
        badge(air.retry_pct > 15 ? "warn" : "ok", `重传 ${air.retry_pct}%`),
        badge(air.deauth_count >= 10 ? "critical" : "ok", `Deauth ${air.deauth_count}`),
      ].join("");
      $("airTableBody").innerHTML = (air.bssids || []).map((b) => {
        const caps = [b.dot11k ? "11k" : "", b.dot11v ? "11v" : "", b.dot11r ? "11r" : "", b.dot11w_pmf ? "PMF" : ""].filter(Boolean).join(" · ") || "-";
        return `<tr>
          <td><b>${escHtml(b.ssid || "<Hidden>")}</b></td><td><code>${escHtml(b.bssid)}</code></td>
          <td>Ch ${b.channel} / ${b.width_mhz}MHz</td><td>${b.rssi_dbm ?? "-"} dBm</td>
          <td>${escHtml(b.wifi_gen)}</td><td>${escHtml(b.security)}</td><td>${caps}</td>
          <td>${b.qbss_util_pct != null ? `${b.qbss_util_pct}% / ${b.qbss_stations} STA` : "-"}</td>
        </tr>`;
      }).join("") || `<tr><td colspan="8">当前探针无 mon0 信标数据（可切换至主机 edge-172-16-2-26 查看 mon0 空口）</td></tr>`;
    } else {
      $("airChips").innerHTML = badge("neutral", "未启用 mon0 监听");
      $("airTableBody").innerHTML = `<tr><td colspan="8">当前探针无 mon0 空口监听网卡</td></tr>`;
    }
  } catch (e) {
    toast("加载无线空口数据失败: " + e.message, true);
  }
}

// --- Wired & Discovery ---
async function loadWired() {
  if (!state.probeId) return;
  try {
    const [ov, disc] = await Promise.all([
      api(`/api/v1/overview?probe_id=${state.probeId}`),
      api(`/api/v1/discovery?probe_id=${state.probeId}`),
    ]);
    const w = ov.snapshot?.wired || {};
    const dupBad = String(w.l1?.duplex || "").toLowerCase() === "half";
    $("wiredDetailKv").innerHTML = [
      ["接口 / IP", `${w.iface || "-"} / ${w.ipv4 || "-"}`, ""],
      ["速率 / 双工", `${w.l1?.speed || "-"} / ${w.l1?.duplex || "-"}`, dupBad ? "tile-crit" : ""],
      ["RX / TX 错包", `${w.l1?.rx_errors ?? 0} / ${w.l1?.tx_errors ?? 0}`, ""],
      ["LLDP 交换机", w.lldp?.sys_name || "-", ""],
      ["LLDP 端口", w.lldp?.port_id || "-", ""],
      ["交换机管理 IP", w.lldp?.mgmt_ip || "-", ""],
    ].map(([k, v, c]) => `<div class="m-tile ${c}"><div class="m-k">${k}</div><div class="m-v">${escHtml(v)}</div></div>`).join("");

    $("hostsTableBody").innerHTML = (disc.hosts || []).map((h) => `
      <tr>
        <td><b>${escHtml(h.ip)}</b> ${h.is_gateway ? badge("ok", "GW") : ""}</td>
        <td><code>${escHtml(h.mac)}</code></td><td>${escHtml(h.hostname || "-")}</td><td>${escHtml(h.iface)}</td>
        <td>${(h.open_ports || []).map((p, i) => `${p}(${(h.services || [])[i] || ""})`).join(", ") || "-"}</td>
        <td>${fmtTime(h.last_seen)}</td>
      </tr>`).join("") || `<tr><td colspan="6">暂无邻居记录</td></tr>`;

    $("anomFullList").innerHTML = (disc.anomalies || []).map((a) => `
      <div class="finding-row ${a.severity === "critical" ? "hit-high" : "hit-medium"}">
        <div style="flex:1"><div>${badge(a.severity, String(a.severity || "info").toUpperCase())} <b>${escHtml(a.title)}</b></div><div class="card-desc">${escHtml(a.detail)}</div></div>
        <div class="btn-row">
          <button class="btn btn-soft btn-sm" data-ask-anom="${escHtml(a.title + ": " + a.detail)}">问 AI</button>
          ${a.acknowledged ? badge("neutral", "已确认") : `<button class="btn btn-soft btn-sm" data-ack="${a.id}">确认</button>`}
        </div>
      </div>`).join("") || `<div class="card-desc">暂无异常告警</div>`;

    $("anomFullList").querySelectorAll("[data-ack]").forEach((b) => {
      b.addEventListener("click", () => ackAnom(Number(b.dataset.ack)));
    });
    $("anomFullList").querySelectorAll("[data-ask-anom]").forEach((b) => {
      b.addEventListener("click", () => openAiWithPrompt("请分析这条异常告警并给出处理方案：" + b.dataset.askAnom));
    });
  } catch (e) {
    toast("加载有线与发现数据失败: " + e.message, true);
  }
}

async function ackAnom(id) {
  try {
    await api(`/api/v1/anomalies/${id}/ack`, { method: "POST" });
    toast("已确认该告警");
    loadWired();
  } catch (e) {
    toast("确认失败: " + e.message, true);
  }
}

// --- PCAP ---
async function loadPcap() {
  if (!state.probeId) return;
  try {
    const pcaps = await api(`/api/v1/pcaps?probe_id=${state.probeId}`);
    $("pcapTableBody").innerHTML = (pcaps.pcaps || []).map((p) => `
      <tr>
        <td>${fmtDateTime(p.ts)}</td><td><code>${escHtml(p.iface)}</code></td><td>${escHtml(p.trigger_reason)}</td>
        <td>${p.packet_count} 帧 / ${(p.size_bytes / 1024).toFixed(1)} KB</td>
        <td>${escHtml((p.triage?.highlights || []).join("；") || "-")}</td>
        <td><a class="btn btn-soft btn-sm" href="/api/v1/pcaps/${p.id}/download">下载 PCAP</a></td>
      </tr>`).join("") || `<tr><td colspan="6">暂无抓包记录，点击右上角按钮可立即按需抓包</td></tr>`;
  } catch (e) {
    toast("加载 PCAP 列表失败: " + e.message, true);
  }
}

// --- A/B Optimize ---
async function loadOptimize() {
  if (!state.probeId) return;
  try {
    const abs = await api(`/api/v1/ab/snapshots?probe_id=${state.probeId}`);
    const list = abs.snapshots || [];
    const opts = list.map((s) => `<option value="${escHtml(s.id)}">[${s.kind.toUpperCase()}] ${escHtml(s.label)} (${fmtTime(s.ts)})</option>`).join("");
    $("abBeforeSel").innerHTML = opts || `<option value="">请先保存 Before 基线</option>`;
    $("abAfterSel").innerHTML = opts || `<option value="">请先保存 After 快照</option>`;
    if (list.length >= 2) {
      $("abBeforeSel").selectedIndex = 1;
      $("abAfterSel").selectedIndex = 0;
    }
  } catch (e) {
    toast("加载 A/B 快照失败: " + e.message, true);
  }
}

async function saveAbSnapshot(kind) {
  if (!state.probeId) return toast("暂无在线探针", true);
  try {
    const label = $("abLabelInput").value.trim() || `${kind.toUpperCase()} 快照`;
    await api("/api/v1/ab/snapshot", { method: "POST", body: JSON.stringify({ probe_id: state.probeId, kind, label }) });
    $("abLabelInput").value = "";
    toast(`✅ 已保存 ${kind.toUpperCase()} 快照：${label}`);
    await loadOptimize();
  } catch (e) {
    toast("保存快照失败: " + e.message, true);
  }
}

async function runAbCompare() {
  const before_id = $("abBeforeSel").value;
  const after_id = $("abAfterSel").value;
  if (!before_id || !after_id) return toast("请先保存并选择 Before 与 After 两组快照", true);
  try {
    const res = await api("/api/v1/ab/compare", { method: "POST", body: JSON.stringify({ before_id, after_id }) });
    $("abResultBox").innerHTML = `
      <div style="margin-bottom:10px">${badge(res.verdict === "IMPROVED" ? "ok" : res.verdict === "REGRESSED" ? "critical" : "neutral", res.verdict)} <b>${escHtml(res.verdict_text)}</b></div>
      <table class="tbl"><thead><tr><th>指标</th><th>Before</th><th>After</th><th>变化</th></tr></thead><tbody>
        ${res.diffs.map((d) => `<tr><td>${escHtml(d.label)}</td><td>${d.before} ${d.unit}</td><td>${d.after} ${d.unit}</td>
          <td>${badge(d.status === "improved" ? "ok" : d.status === "regressed" ? "critical" : "neutral", `${d.delta > 0 ? "+" : ""}${d.delta} ${d.unit}`)}</td></tr>`).join("")}
      </tbody></table>`;
    toast("A/B 对比报告已生成");
  } catch (e) {
    toast("对比失败: " + e.message, true);
  }
}

// --- AI Workbench & Streaming Copilot Drawer ---
function selectAiReport(idx) {
  const rep = state.aiReports[idx];
  if (!rep) return;
  $("aiReportOut").innerHTML = renderMd(rep.report_md);
  toast(`已加载 ${fmtDateTime(rep.ts)} 研判档案`);
}

async function loadAiOps() {
  if (!state.probeId) return;
  try {
    const reps = await api(`/api/v1/ai/reports?probe_id=${state.probeId}`);
    state.aiReports = reps.reports || [];
    if (state.aiReports[0]) $("aiReportOut").innerHTML = renderMd(state.aiReports[0].report_md);
    $("aiHistoryList").innerHTML = state.aiReports.map((r, idx) => `
      <div class="finding-row hit-ok clickable" data-rep-idx="${idx}">
        <div><b>${escHtml(r.model || r.mode)}</b><div class="card-desc">${fmtDateTime(r.ts)}</div></div>
        ${badge("blue", r.mode)}
      </div>`).join("") || `<div class="card-desc">暂无历史研判记录，点击左侧「生成深度报告」立即生成</div>`;
    $("aiHistoryList").querySelectorAll("[data-rep-idx]").forEach((el) => {
      el.addEventListener("click", () => selectAiReport(Number(el.dataset.repIdx)));
    });
  } catch (e) {
    toast("加载 AI 档案失败: " + e.message, true);
  }
}

async function runAiDiagnose() {
  if (!state.probeId) return toast("暂无在线探针", true);
  const btn = $("btnGenReport");
  btn.disabled = true;
  btn.textContent = "研判中...";
  $("aiReportOut").innerHTML = "正在融合 E1–E8 实测证据、多探针数据与抓包摘要生成深度报告...";
  try {
    const res = await api("/api/v1/ai/diagnose", { method: "POST", body: JSON.stringify({ probe_id: state.probeId }) });
    $("aiReportOut").innerHTML = renderMd(res.report_md);
    toast(`✅ AI 报告生成完成 (${res.model})`);
    loadAiOps();
  } catch (e) {
    $("aiReportOut").innerHTML = `生成失败: ${escHtml(e.message)}`;
    toast("AI 研判失败: " + e.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "✨ 生成深度报告";
  }
}

function toggleAiDrawer(open) {
  $("aiDrawer").classList.toggle("open", open);
  $("aiDrawerBackdrop").classList.toggle("open", open);
  if (open) setTimeout(() => $("chatInput")?.focus(), 200);
}

function openAiWithPrompt(prompt) {
  toggleAiDrawer(true);
  sendAiPrompt(prompt);
}

async function sendAiPrompt(text) {
  const q = (text ?? $("chatInput").value).trim();
  if (!q) return toast("请输入排障问题");
  if (!state.probeId) return toast("请等待探针上线后再提问", true);
  $("chatInput").value = "";
  $("chatSendBtn").disabled = true;
  state.chatHistory.push({ role: "user", content: q });
  const box = $("chatMessages");
  box.insertAdjacentHTML("beforeend", `<div class="msg msg-user">${escHtml(q)}</div>`);
  const aiEl = document.createElement("div");
  aiEl.className = "msg msg-ai";
  aiEl.innerHTML = `<span style="color:var(--muted)">正在调用大模型分析 E1–E8 证据链...</span>`;
  box.appendChild(aiEl);
  box.scrollTop = box.scrollHeight;

  let acc = "";
  try {
    const resp = await fetch("/api/v1/ai/chat/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ probe_id: state.probeId, messages: state.chatHistory }),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const ln of lines) {
        if (!ln.startsWith("data:")) continue;
        const raw = ln.slice(5).trim();
        if (raw === "[DONE]") break;
        try {
          const obj = JSON.parse(raw);
          if (obj.delta) {
            acc += obj.delta;
            aiEl.innerHTML = renderMd(acc);
            box.scrollTop = box.scrollHeight;
          }
        } catch {}
      }
    }
    if (!acc) aiEl.innerHTML = "未收到模型输出，请检查 LLM 配置。";
    state.chatHistory.push({ role: "assistant", content: acc });
  } catch (e) {
    aiEl.innerHTML = `请求失败: ${escHtml(e.message)}`;
    toast("AI 对话请求失败: " + e.message, true);
  } finally {
    $("chatSendBtn").disabled = false;
  }
}

// --- Settings ---
async function loadSettings() {
  try {
    const [pr, cfg] = await Promise.all([api("/api/v1/probes"), api("/api/v1/config")]);
    $("settingsProbes").innerHTML = (pr.probes || []).map((p) => `
      <div class="finding-row hit-ok clickable" data-probe="${escHtml(p.probe_id)}">
        <div><b>${escHtml(p.probe_id)}</b> (${escHtml(p.ip_addr)})<div class="card-desc">${escHtml(p.os_info)} · 有线:${p.interfaces?.wired || "-"} 无线:${p.interfaces?.wireless || "-"} 空口:${p.interfaces?.monitor || "-"}</div></div>
        ${badge(p.status === "online" ? "ok" : "critical", p.status)}
      </div>`).join("");
    $("settingsProbes").querySelectorAll("[data-probe]").forEach((el) => {
      el.addEventListener("click", () => { switchProbe(el.dataset.probe); navigateTo("overview"); });
    });

    $("enrollCmd").textContent = `PYTHONPATH=/opt/netpulse python3 -m netpulse.agent.runner --server ${location.origin} --probe-id rpi-$(hostname)`;
    $("cfgProbeInt").value = cfg.probe_interval_sec ?? 30;
    $("cfgOnbInt").value = cfg.onboarding_interval_sec ?? 300;
    $("cfgSsids").value = JSON.stringify(cfg.ssids || [], null, 2);
    $("cfgFeishu").value = cfg.alerts?.feishu_webhook || "";
    $("cfgWebhook").value = cfg.alerts?.generic_webhook || "";
    $("cfgAlertEnabled").checked = Boolean(cfg.alerts?.enabled);
    $("cfgLlmUrl").value = cfg.llm?.base_url || "";
    $("cfgLlmModel").value = cfg.llm?.model || "";
    $("cfgLlmKey").value = cfg.llm?.api_key || "";
    $("cfgLlmEnabled").checked = Boolean(cfg.llm?.enabled);
  } catch (e) {
    toast("加载配置失败: " + e.message, true);
  }
}

async function saveConfig() {
  try {
    await api("/api/v1/config", {
      method: "PUT",
      body: JSON.stringify({
        probe_interval_sec: Number($("cfgProbeInt").value || 30),
        onboarding_interval_sec: Number($("cfgOnbInt").value || 300),
        ssids: JSON.parse($("cfgSsids").value || "[]"),
        alerts: { enabled: $("cfgAlertEnabled").checked, feishu_webhook: $("cfgFeishu").value.trim(), generic_webhook: $("cfgWebhook").value.trim() },
        llm: { enabled: $("cfgLlmEnabled").checked, base_url: $("cfgLlmUrl").value.trim(), model: $("cfgLlmModel").value.trim(), api_key: $("cfgLlmKey").value.trim() },
      }),
    });
    toast("✅ 配置已保存并下发至所有探针");
  } catch (e) { toast("保存失败: " + e.message, true); }
}

async function testAlert() {
  try {
    const res = await api("/api/v1/alerts/test", { method: "POST" });
    toast(res.sent ? "✅ 测试告警已推送成功" : "未推送，请先填入飞书或通用 Webhook 地址并保存", !res.sent);
  } catch (e) {
    toast("测试告警失败: " + e.message, true);
  }
}

const ACTION_LABELS = {
  probe_now: "全栈探测",
  onboarding_now: "无线入网模拟",
  air_now: "空口 mon0 采样",
  discovery_now: "局域网邻居扫描",
  pcap_now: "PCAP 抓包与摘要",
};

async function triggerCmd(action, params = {}) {
  if (!state.probeId) return toast("暂无在线探针", true);
  const label = ACTION_LABELS[action] || action;
  try {
    const cmd = await api("/api/v1/commands", {
      method: "POST",
      body: JSON.stringify({ probe_id: state.probeId, action, params }),
    });
    state.pendingCmds.set(cmd.id, label);
    toast(`⏳ 已向 ${state.probeId} 下发「${label}」，正在执行...`);
    // Fallback poll in case SSE missed completion
    let tries = 0;
    const timer = setInterval(async () => {
      tries += 1;
      if (!state.pendingCmds.has(cmd.id) || tries > 15) {
        clearInterval(timer);
        return;
      }
      try {
        const st = await api(`/api/v1/commands/${cmd.id}`);
        if (st.status === "done" || st.status === "failed") {
          clearInterval(timer);
          state.pendingCmds.delete(cmd.id);
          toast(st.status === "done" ? `✅ 「${label}」执行完成，数据已更新` : `❌ 「${label}」执行失败`, st.status !== "done");
          refreshActiveTab();
        }
      } catch {}
    }, 2500);
  } catch (e) {
    toast(`下发「${label}」失败: ${e.message}`, true);
  }
}

function refreshActiveTab() {
  const t = state.activeTab;
  if (t === "overview") loadOverview();
  else if (t === "history") loadHistory();
  else if (t === "wireless") loadWireless();
  else if (t === "wired") loadWired();
  else if (t === "pcap") loadPcap();
  else if (t === "optimize") loadOptimize();
  else if (t === "aiops") loadAiOps();
  else if (t === "settings") loadSettings();
}

function connectSSE() {
  if (state.sse) state.sse.close();
  const es = new EventSource("/api/v1/stream");
  state.sse = es;
  es.onopen = () => { $("sseStatus").className = "status-chip chip-ok"; $("sseStatus").innerHTML = `<i class="dot"></i>实时同步`; };
  es.onerror = () => { $("sseStatus").className = "status-chip chip-warn"; $("sseStatus").innerHTML = `<i class="dot"></i>重连中`; };
  ["telemetry", "onboarding", "air", "discovery", "pcap", "probe"].forEach((ev) => {
    es.addEventListener(ev, () => refreshActiveTab());
  });
  es.addEventListener("command", (e) => {
    try {
      const obj = JSON.parse(e.data);
      const label = state.pendingCmds.get(obj.id);
      if (label) {
        state.pendingCmds.delete(obj.id);
        toast(obj.status === "done" ? `✅ 「${label}」执行完成` : `❌ 「${label}」执行失败`, obj.status !== "done");
      }
      refreshActiveTab();
    } catch {}
  });
}

function syncFromHash() {
  const h = (location.hash || "#/uxi").replace(/^#\/?/, "");
  const tab = (h === "" || h === "uxi") ? "overview" : h;
  navigateTo(TAB_TITLES[tab] ? tab : "overview", false);
}

window.addEventListener("resize", resizeCharts);
window.addEventListener("hashchange", syncFromHash);

window.addEventListener("DOMContentLoaded", () => {
  if (window.self !== window.top) document.body.classList.add("embed");

  $("navMenu").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (btn) navigateTo(btn.dataset.tab);
  });

  $("probeSelect").addEventListener("change", (e) => switchProbe(e.target.value));
  $("rangeGroup").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-range]");
    if (!btn) return;
    $("rangeGroup").querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.rangeSec = Number(btn.dataset.range);
    loadHistory();
  });

  $("themeBtn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    $("themeBtn").textContent = next === "light" ? "☾" : "☀";
    if (state.activeTab === "history") loadHistory();
  });

  $("openAiBtn").addEventListener("click", () => toggleAiDrawer(true));
  $("closeAiBtn").addEventListener("click", () => toggleAiDrawer(false));
  $("aiDrawerBackdrop").addEventListener("click", () => toggleAiDrawer(false));
  $("chatSendBtn").addEventListener("click", () => sendAiPrompt());
  $("chatInput").addEventListener("keydown", (e) => { if (e.key === "Enter") sendAiPrompt(); });

  connectSSE();
  syncFromHash();
});
