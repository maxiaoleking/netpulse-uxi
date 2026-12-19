"""NetPulse UXI Lightweight Edge Probe Agent Daemon (Pure Python stdlib).

Runs on 172.16.2.26 or any remote Raspberry Pi / Linux node with zero pip dependencies.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import socket
import ssl
import time
import urllib.request
import uuid
from collections import deque
from typing import Any, Dict, Optional

_SSL_CTX = ssl._create_unverified_context()

from netpulse import __version__
from netpulse.agent.air_monitor import capture_air_snapshot
from netpulse.agent.discovery import LanDiscoveryAuditor
from netpulse.agent.pcap_capture import capture_and_triage
from netpulse.agent.wired_probe import discover_interfaces, get_iface_ipv4, probe_full_path
from netpulse.agent.wireless_probe import collect_wifi_rf, run_onboarding_cycle


def _http_post_json(url: str, payload: Dict[str, Any], timeout: float = 10.0) -> Optional[Dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _http_get_json(url: str, timeout: float = 8.0) -> Optional[Dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout, context=_SSL_CTX) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _upload_pcap(server_url: str, probe_id: str, cap: Dict[str, Any]) -> bool:
    boundary = f"----NetPulse{uuid.uuid4().hex}"
    fields = {
        "probe_id": probe_id,
        "iface": cap["iface"],
        "trigger_reason": cap["trigger_reason"],
        "packet_count": str(cap.get("packet_count", 0)),
        "triage_json": json.dumps(cap.get("triage", {}), ensure_ascii=False),
    }
    body = bytearray()
    for k, v in fields.items():
        body.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8"))
    with open(cap["file_path"], "rb") as f:
        pcap_bytes = f.read()
    body.extend(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"capture.pcap\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode("utf-8")
    )
    body.extend(pcap_bytes)
    body.extend(f"\r\n--{boundary}--\r\n".encode("utf-8"))

    req = urllib.request.Request(
        f"{server_url.rstrip('/')}/api/v1/ingest/pcap",
        data=bytes(body),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0, context=_SSL_CTX) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


class NetPulseAgent:
    def __init__(self, server_url: str, probe_id: str, wired_iface: str = "", wireless_iface: str = "", monitor_iface: str = "") -> None:
        self.server_url = server_url.rstrip("/")
        self.probe_id = probe_id
        self.wired_override = wired_iface
        self.wireless_override = wireless_iface
        self.monitor_override = monitor_iface
        self.cfg: Dict[str, Any] = {}
        self.ifaces: Dict[str, Any] = {}
        self.auditor = LanDiscoveryAuditor()
        self.offline_queue: deque = deque(maxlen=120)
        self._last_auto_pcap_ts = 0.0
        self._ssid_cursor = 0
        self._wifi_lock = asyncio.Lock()

    def _resolve_ifaces(self) -> Dict[str, str]:
        self.ifaces = discover_interfaces()
        sel = self.ifaces.get("selected", {})
        return {
            "wired": self.wired_override or sel.get("wired", ""),
            "wireless": self.wireless_override or sel.get("wireless", ""),
            "monitor": self.monitor_override or sel.get("monitor", ""),
        }

    def _probe_meta(self, sel: Dict[str, str]) -> Dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "hostname": socket.gethostname(),
            "ip_addr": get_iface_ipv4(sel["wired"]) or get_iface_ipv4(sel["wireless"]),
            "os_info": f"{platform.system()} {platform.release()}",
            "version": __version__,
            "interfaces": sel,
            "capabilities": {
                "wired": bool(sel["wired"]),
                "wireless": bool(sel["wireless"]),
                "monitor": bool(sel["monitor"]),
            },
        }

    def _post_or_queue(self, endpoint: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        res = _http_post_json(f"{self.server_url}{endpoint}", payload)
        if res is None:
            self.offline_queue.append((endpoint, payload))
            return None
        # Drain offline queue opportunistically
        while self.offline_queue:
            ep, pl = self.offline_queue[0]
            if _http_post_json(f"{self.server_url}{ep}", pl) is not None:
                self.offline_queue.popleft()
            else:
                break
        return res

    async def register(self) -> None:
        sel = self._resolve_ifaces()
        res = await asyncio.to_thread(_http_post_json, f"{self.server_url}/api/v1/agent/register", self._probe_meta(sel))
        if res and res.get("config"):
            self.cfg = res["config"]

    async def run_telemetry_once(self) -> Dict[str, Any]:
        async with self._wifi_lock:
            sel = self._resolve_ifaces()
            wired_task = asyncio.to_thread(probe_full_path, sel["wired"], "wired", self.cfg, True)
            wifi_task = asyncio.to_thread(probe_full_path, sel["wireless"], "wireless", self.cfg, False)
            rf_task = asyncio.to_thread(collect_wifi_rf, sel["wireless"])
            wired, wireless, rf = await asyncio.gather(wired_task, wifi_task, rf_task)
            wireless["rf"] = rf

        payload = {
            "ts": time.time(),
            "probe_id": self.probe_id,
            "probe_meta": self._probe_meta(sel),
            "wired": wired,
            "wireless": wireless,
        }
        res = await asyncio.to_thread(self._post_or_queue, "/api/v1/ingest/telemetry", payload)

        # Auto-triggered PCAP on high loss or DHCP failure (with 5-min cooldown)
        if self.cfg.get("auto_pcap_on_issue", True) and (time.time() - self._last_auto_pcap_ts) > 300:
            loss_w = float(wireless.get("ext_loss_pct", 0) or 0)
            loss_e = float(wired.get("ext_loss_pct", 0) or 0)
            if loss_w >= 20.0 and sel["wireless"]:
                await self._trigger_pcap(sel["wireless"], f"无线高丢包自动触发 ({loss_w}%)")
            elif loss_e >= 20.0 and sel["wired"]:
                await self._trigger_pcap(sel["wired"], f"有线高丢包自动触发 ({loss_e}%)")
        return res or {}

    async def run_onboarding_once(self, explicit_profile: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        async with self._wifi_lock:
            sel = self._resolve_ifaces()
            if not sel["wireless"]:
                return {"ok": False, "error": "no_wireless_iface"}
            ssids = [s for s in (self.cfg.get("ssids") or []) if s.get("enabled", True)]
            if explicit_profile:
                profile = explicit_profile
            elif ssids:
                profile = ssids[self._ssid_cursor % len(ssids)]
                self._ssid_cursor += 1
            else:
                profile = {"ssid": "", "security": "auto", "full_reassoc": True}

            run = await asyncio.to_thread(run_onboarding_cycle, sel["wireless"], profile, self.cfg, self.probe_id)
        await asyncio.to_thread(self._post_or_queue, "/api/v1/ingest/onboarding", run)

        if not run.get("success") and self.cfg.get("auto_pcap_on_issue", True):
            cap_iface = sel["monitor"] or sel["wireless"]
            await self._trigger_pcap(cap_iface, f"入网失败自动抓包 ({run.get('ssid')}:{run.get('failed_stage')})")
        return run

    async def run_air_once(self) -> Dict[str, Any]:
        sel = self._resolve_ifaces()
        if not sel["monitor"]:
            return {}
        known = [s.get("ssid", "") for s in (self.cfg.get("ssids") or []) if s.get("ssid")]
        snap = await asyncio.to_thread(capture_air_snapshot, sel["monitor"], self.probe_id, 5.0, 4000, known)
        await asyncio.to_thread(self._post_or_queue, "/api/v1/ingest/air", snap)
        if snap.get("deauth_count", 0) >= 10 and (time.time() - self._last_auto_pcap_ts) > 300:
            await self._trigger_pcap(sel["monitor"], f"空口 Deauth 风暴 ({snap['deauth_count']} 帧)")
        return snap

    async def run_discovery_once(self) -> Dict[str, Any]:
        sel = self._resolve_ifaces()
        res = await self.auditor.run_scan(sel["wired"], sel["wireless"])
        res["probe_id"] = self.probe_id
        await asyncio.to_thread(self._post_or_queue, "/api/v1/ingest/discovery", res)
        return res

    async def _trigger_pcap(self, iface: str, reason: str, duration_sec: int = 6) -> Dict[str, Any]:
        self._last_auto_pcap_ts = time.time()
        cap = await asyncio.to_thread(capture_and_triage, iface, reason, duration_sec, 1000)
        if cap.get("ok"):
            try:
                await asyncio.to_thread(_upload_pcap, self.server_url, self.probe_id, cap)
            finally:
                if os.path.exists(cap["file_path"]):
                    os.remove(cap["file_path"])
        return cap

    async def _handle_command(self, cmd: Dict[str, Any]) -> None:
        action = cmd["action"]
        params = cmd.get("params", {})
        try:
            if action == "probe_now":
                res = await self.run_telemetry_once()
            elif action == "onboarding_now":
                res = await self.run_onboarding_once(params.get("profile"))
            elif action == "air_now":
                res = await self.run_air_once()
            elif action == "discovery_now":
                res = await self.run_discovery_once()
            elif action == "pcap_now":
                sel = self._resolve_ifaces()
                role = params.get("role", "wireless")
                iface = params.get("iface") or sel.get(role) or sel.get("wired") or sel.get("wireless")
                res = await self._trigger_pcap(iface, params.get("reason", "手动按需抓包"), int(params.get("duration_sec", 6)))
            else:
                res = {"error": f"unknown action {action}"}
            await asyncio.to_thread(
                _http_post_json,
                f"{self.server_url}/api/v1/agent/commands/{cmd['id']}/complete",
                {"status": "done", "result": {"ok": True, "summary": str(res)[:300]}},
            )
        except Exception as exc:
            await asyncio.to_thread(
                _http_post_json,
                f"{self.server_url}/api/v1/agent/commands/{cmd['id']}/complete",
                {"status": "failed", "result": {"error": str(exc)}},
            )

    async def run_forever(self) -> None:
        await self.register()
        # Run initial burst immediately so dashboard is populated within seconds
        await asyncio.gather(
            self.run_telemetry_once(),
            self.run_air_once(),
            self.run_discovery_once(),
        )
        # Run initial onboarding cycle shortly after startup
        asyncio.create_task(self.run_onboarding_once())

        t_tele = time.time()
        t_air = time.time()
        t_onb = time.time()
        t_disc = time.time()

        while True:
            # Poll server for config updates & on-demand commands every 4s
            poll = await asyncio.to_thread(_http_get_json, f"{self.server_url}/api/v1/agent/{self.probe_id}/poll")
            if poll:
                if poll.get("config"):
                    self.cfg = poll["config"]
                for cmd in poll.get("commands", []):
                    asyncio.create_task(self._handle_command(cmd))

            now = time.time()
            if now - t_tele >= max(15, int(self.cfg.get("probe_interval_sec", 30))):
                t_tele = now
                asyncio.create_task(self.run_telemetry_once())
            if now - t_air >= max(10, int(self.cfg.get("air_interval_sec", 15))):
                t_air = now
                asyncio.create_task(self.run_air_once())
            if now - t_onb >= max(60, int(self.cfg.get("onboarding_interval_sec", 300))):
                t_onb = now
                asyncio.create_task(self.run_onboarding_once())
            if now - t_disc >= max(60, int(self.cfg.get("discovery_interval_sec", 300))):
                t_disc = now
                asyncio.create_task(self.run_discovery_once())

            await asyncio.sleep(4.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="NetPulse UXI Edge Probe Agent")
    parser.add_argument("--server", default=os.environ.get("NETPULSE_SERVER", "https://127.0.0.1:8447"))
    parser.add_argument("--probe-id", default=os.environ.get("NETPULSE_PROBE_ID", f"edge-{socket.gethostname()}"))
    parser.add_argument("--wired", default=os.environ.get("NETPULSE_WIRED_IFACE", ""))
    parser.add_argument("--wireless", default=os.environ.get("NETPULSE_WIRELESS_IFACE", ""))
    parser.add_argument("--monitor", default=os.environ.get("NETPULSE_MONITOR_IFACE", ""))
    args = parser.parse_args()

    agent = NetPulseAgent(args.server, args.probe_id, args.wired, args.wireless, args.monitor)
    asyncio.run(agent.run_forever())


if __name__ == "__main__":
    main()
