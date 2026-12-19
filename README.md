<div align="center">

# NetPulse UXI

**Distributed Wired & Wireless Digital Experience Insight & Protocol-Accurate Troubleshooting Platform**

[![CI](https://github.com/maxiaoleking/netpulse-uxi/actions/workflows/ci.yml/badge.svg)](https://github.com/maxiaoleking/netpulse-uxi/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

*小而美的分布式有线/无线体验洞察与精准排障系统 — 融合 Aruba UXI 硬件传感器理念、WLAN-Pi 空口 802.11 解码、wifi-optimizer 证据链 A/B 验证、Ragnar L1–L7 局域网审计与 OLAV 5 层漏斗 AI 运维。*

</div>

---

## Live Dashboard Preview

![NetPulse UXI Dashboard](docs/screenshot.png)

---

## Why NetPulse UXI?

Commercial digital experience monitoring platforms (like Aruba UXI / NetBeez) require expensive proprietary sensors, while DIY scripts often bloat into unmaintainable monoliths with runaway CPU and gigabyte-sized uncompacted databases.

**NetPulse UXI** is engineered to be **protocol-accurate, distributed, ultra-lightweight, and self-contained**:

| Capability | Aruba UXI | SmokePing / Blackbox | **NetPulse UXI** |
| :--- | :---: | :---: | :---: |
| Real Multi-SSID Onboarding State Machine (`Scan → 802.11 → DHCP → Portal → DNS → HTTP`) | ✅ | ❌ | ✅ |
| Simultaneous Wired vs Wireless Fault Isolation (`SO_BINDTODEVICE` + PBR Source-IP) | ✅ | ❌ | ✅ |
| Passive `mon0` 802.11 IE Decoder (`802.11k/v/r/w`, Wi-Fi 4/5/6/7, QBSS, Deauth Storm) | Partial | ❌ | ✅ |
| Non-Disruptive Raw UDP DHCP DORA & Rogue DHCP Detection | ✅ | ❌ | ✅ |
| L1/L2 `ethtool` Duplex/Errors + LLDP Switch Port Topology | ✅ | ❌ | ✅ |
| `wifi-optimizer` Before/After A/B Statistical Verification Lab | ❌ | ❌ | ✅ |
| Ragnar-Style Defensive L1–L7 LAN Discovery & ARP Spoofing Audit | ❌ | ❌ | ✅ |
| Auto-Triggered PCAP Capture + `tshark` Protocol Triage | ✅ | ❌ | ✅ |
| 5-Layer Diagnostic Funnel + `E1–E8` Code Findings + Streaming AI Ops Copilot | ❌ | ❌ | ✅ |
| Zero-Dependency Pure-Python Agent (runs on Raspberry Pi in `<30 MB` RAM) | ❌ | ❌ | ✅ |
| Auto-Downsampled SQLite WAL (`raw → 1m → 1h` + TTL, bounded `<200 MB`) | Cloud | RRD | ✅ |

---

## Architecture

```mermaid
flowchart LR
    subgraph Edge1["Edge Probe (Linux / Mini-PC)"]
        A1["netpulse-agent<br/>(Pure Python Stdlib)"]
        W1["Wired: ethtool / LLDP / Raw DHCP DORA / DNS / HTTP / MOS / Bloat"]
        WL1["Wireless: Multi-SSID Onboarding + nl80211 RF"]
        M1["Air Monitor (mon0): Radiotap + 802.11 IE Decoder"]
        D1["LAN Auditor + Auto PCAP (tcpdump + tshark)"]
        A1 --- W1 & WL1 & M1 & D1
    end

    subgraph Edge2["Edge Probe (Raspberry Pi)"]
        A2["netpulse-agent<br/>(<30 MB RAM, Zero pip deps)"]
    end

    subgraph Central["Central Server (FastAPI + asyncio)"]
        API["REST API + SSE Live Bus"]
        DB["SQLite WAL<br/>raw(24h) → 1m(7d) → 1h(30d)"]
        FUS["5-Layer Funnel + E1–E8 Findings<br/>+ Multi-Probe Cross-Check"]
        AB["Before/After A/B Lab"]
        AI["Streaming AI Ops Copilot<br/>(OpenAI-Compatible LLM + Expert Fallback)"]
        ALT["Feishu / Webhook Alerts"]
        UI["New Central / UXI SPA<br/>(Light/Dark + ECharts)"]
    end

    A1 -- "HTTPS/HTTP Telemetry & PCAP" --> API
    A2 -- "HTTPS/HTTP Telemetry & PCAP" --> API
    API --> DB
    API --> FUS & AB & AI & ALT
    API -- "SSE Real-Time Stream" --> UI
```

---

## Key Features

- **Real Client Simulation (Wired + Wireless)**:
  - **Wireless Multi-SSID Onboarding Cycle**: Periodically disconnects and re-associates configured SSIDs (`nmcli`/`wpa_supplicant`), timing `Scan → 802.11 Auth/Assoc/4-Way → DHCP → Captive Portal (204) → DNS → HTTPS` end-to-end.
  - **Wired Full-Stack Probe**: `ethtool` speed/duplex/errors, `lldpctl` switch name/port/management IP, non-disruptive raw UDP `DHCPDISCOVER → OFFER` timing & Rogue DHCP detection, raw UDP DNS wire matrix, phased `curl` HTTP(S) waterfall, DSCP EF VoIP ITU-T G.107 MOS, and Bufferbloat (idle vs loaded RTT).
  - **Linux Policy-Based Routing (PBR) Aware**: Binds probes by interface source IP and queries `table all` routes so multi-homed wired + wireless hosts isolate paths accurately.
- **Air-Side 802.11 Protocol Intelligence (`mon0`)**:
  - Passive `AF_PACKET` Radiotap + 802.11 decoder parsing `802.11k/v/r/w (PMF)`, HT/VHT/HE (Wi-Fi 6)/EHT (Wi-Fi 7), QBSS channel utilization & station count, retry %, Deauth/Disassoc reason codes, and Evil Twin detection.
- **OLAV-Style 5-Layer Funnel & Streaming AI Ops Copilot**:
  - **Rules convict, AI explains**: Deterministic code rules emit numbered evidence (`E1–E8`), a 5-layer funnel (`应用体验 → 无线空口 → 有线交换 → 网关地址 → 出口公网`), and multi-probe cross-checks comparing edge nodes to distinguish local AP/port faults from site-wide outages.
  - Built-in slide-over **Streaming AI Copilot** supporting any OpenAI-compatible LLM (Qwen, DeepSeek, Doubao, OpenAI, Ollama) with automatic deterministic expert-rule fallback.
- **`wifi-optimizer` Before/After A/B Lab & Auto PCAP**:
  - Snapshot baselines before a network change, re-test after the change, and get an objective `IMPROVED / REGRESSED / NEUTRAL` statistical diff.
  - Auto-triggered & on-demand bounded `tcpdump` captures with automated `tshark` protocol triage (EAPOL, DHCP, DNS errors, TCP RST/Retrans, 802.11 Deauth).

---

## Quick Start

### 1. Central Server (Linux / macOS)

```bash
git clone https://github.com/maxiaoleking/netpulse-uxi.git
cd netpulse-uxi

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Start over HTTP (development)
NETPULSE_DATA_DIR=./data PYTHONPATH=. uvicorn netpulse.server.app:app --host 0.0.0.0 --port 8447

# Or start over HTTPS (production)
NETPULSE_DATA_DIR=./data PYTHONPATH=. uvicorn netpulse.server.app:app \
  --host 0.0.0.0 --port 8447 \
  --ssl-certfile /path/to/server.crt --ssl-keyfile /path/to/server.key
```

> **Offline ECharts**: Place `echarts.min.js` in `netpulse/web/echarts.min.js` for 100% air-gapped LAN environments.

### 2. Edge Probe Agent (Raspberry Pi / Linux — Zero pip dependencies!)

The agent uses **only Python 3.9+ standard library** (`netpulse/common/` + `netpulse/agent/`):

```bash
# On any Raspberry Pi or Linux host (needs iw, nmcli, ethtool, lldpctl, tcpdump, tshark, curl)
sudo PYTHONPATH=/opt/netpulse python3 -m netpulse.agent.runner \
  --server https://<SERVER_IP>:8447 \
  --probe-id rpi-edge-01
```

Systemd unit templates are provided in [`deploy/`](deploy/).

---

## Project Structure

```text
netpulse-uxi/
├── netpulse/
│   ├── common/
│   │   └── protocol_codecs.py   # Pure-Python DHCPv4, DNS wire, Radiotap+802.11 IE & G.107 MOS codecs
│   ├── server/
│   │   ├── app.py               # FastAPI REST API, SSE live bus & static SPA server
│   │   ├── storage.py           # SQLite WAL engine + raw/1m/1h tiered downsampling & TTL compaction
│   │   ├── rca.py               # Evidence-first RCA & Before/After A/B statistical diff engine
│   │   ├── fusion.py            # 5-layer diagnostic funnel, E1–E8 findings & multi-probe cross-checks
│   │   ├── ai_diag.py           # OpenAI-compatible streaming AI Copilot + deterministic rule fallback
│   │   └── alerts.py            # Cooldown/dedup alert dispatcher (Feishu & generic Webhook)
│   ├── agent/
│   │   ├── runner.py            # Lightweight asyncio daemon (offline ring buffer + command execution)
│   │   ├── wired_probe.py       # ethtool, LLDP, raw DHCP DORA, DNS, curl waterfall, VoIP MOS, Bufferbloat
│   │   ├── wireless_probe.py    # nl80211/iw RF + multi-SSID onboarding state machine
│   │   ├── air_monitor.py       # Passive AF_PACKET mon0 802.11 airspace monitor
│   │   ├── discovery.py         # L1–L7 LAN neighbor/port discovery & ARP spoofing auditor
│   │   └── pcap_capture.py      # Auto-triggered & on-demand tcpdump + tshark protocol triage
│   └── web/                     # Zero-build New Central / UXI SPA (HTML/CSS/JS)
├── deploy/                      # systemd service templates
├── tests/                       # Protocol codec, storage rollup & RCA unit tests
└── .github/workflows/ci.yml     # GitHub Actions CI
```

---

## Running Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
node --check netpulse/web/app.js
```

---

## Acknowledgments

Inspired by the best ideas from:
- **Aruba UXI / New Central** — synthetic multi-SSID onboarding sensors and clean enterprise UX
- **[zemul/wifi-optimizer](https://github.com/zemul/wifi-optimizer)** — read-only evidence-first diagnostics, minimal fixes, and Before/After verification
- **[PierreGode/Ragnar](https://github.com/PierreGode/Ragnar)** — compact edge-device L1–L7 network discovery
- **[WLAN-Pi](https://github.com/WLAN-Pi)** — 802.11 capability & RF airspace profiling
- **OLAV AI Ops** — deterministic `E1..En` code findings + 5-layer diagnostic funnel

## License

[MIT](LICENSE)
