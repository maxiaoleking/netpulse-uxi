"""NetPulse UXI Central Server — FastAPI + asyncio + SSE live stream."""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from netpulse import __version__
from netpulse.server.ai_diag import generate_ai_diagnosis, stream_ai_chat
from netpulse.server.alerts import AlertDispatcher
from netpulse.server.fusion import build_fusion_diagnosis
from netpulse.server.rca import analyze_rca, compare_ab_snapshots, compute_health_score
from netpulse.server.storage import Storage


DATA_DIR = os.environ.get("NETPULSE_DATA_DIR", os.path.abspath("./data"))
DB_PATH = os.path.join(DATA_DIR, "netpulse.db")
PCAP_DIR = os.path.join(DATA_DIR, "pcaps")
WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")


class EventBus:
    """Lightweight in-memory SSE fan-out bus."""

    def __init__(self) -> None:
        self._queues: Set[asyncio.Queue] = set()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._queues.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._queues.discard(q)

    def publish(self, event_type: str, payload: Dict[str, Any]) -> None:
        msg = f"event: {event_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        dead = []
        for q in self._queues:
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self._queues.discard(q)


def create_app(db_path: Optional[str] = None, pcap_dir: Optional[str] = None) -> FastAPI:
    os.makedirs(pcap_dir or PCAP_DIR, exist_ok=True)
    store = Storage(db_path or DB_PATH)
    bus = EventBus()
    alerter = AlertDispatcher()
    active_pcap_dir = pcap_dir or PCAP_DIR

    async def _compaction_loop() -> None:
        while True:
            await asyncio.sleep(900)  # every 15 minutes
            try:
                store.run_compaction()
            except Exception:
                pass

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(_compaction_loop())
        try:
            yield
        finally:
            task.cancel()
            store.close()

    app = FastAPI(title="NetPulse UXI Server", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.store = store
    app.state.bus = bus

    # ------------------------------------------------------------------
    # Health & Meta
    # ------------------------------------------------------------------
    @app.get("/api/v1/health")
    def api_health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "ts": time.time(),
            "db": store.db_stats(),
            "probe_count": len(store.list_probes()),
        }

    # ------------------------------------------------------------------
    # SSE Live Stream
    # ------------------------------------------------------------------
    @app.get("/api/v1/stream")
    async def api_stream():
        q = bus.subscribe()

        async def gen():
            try:
                yield f"event: hello\ndata: {json.dumps({'ts': time.time(), 'version': __version__})}\n\n"
                while True:
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=20.0)
                        yield msg
                    except asyncio.TimeoutError:
                        yield f"event: ping\ndata: {json.dumps({'ts': time.time()})}\n\n"
            finally:
                bus.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream")

    # ------------------------------------------------------------------
    # Agent Registration, Heartbeat, Config & Command Poll
    # ------------------------------------------------------------------
    @app.post("/api/v1/agent/register")
    def api_agent_register(body: Dict[str, Any]) -> Dict[str, Any]:
        if not body.get("probe_id"):
            raise HTTPException(400, "probe_id required")
        store.upsert_probe(body)
        bus.publish("probe", {"probe_id": body["probe_id"], "status": "online"})
        return {"ok": True, "config": store.get_config()}

    @app.get("/api/v1/agent/{probe_id}/poll")
    def api_agent_poll(probe_id: str) -> Dict[str, Any]:
        store.touch_probe(probe_id)
        cmds = store.pop_pending_commands(probe_id)
        return {"config": store.get_config(), "commands": cmds}

    @app.post("/api/v1/agent/commands/{cmd_id}/complete")
    def api_agent_cmd_complete(cmd_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        store.complete_command(cmd_id, body.get("status", "done"), body.get("result", {}))
        bus.publish("command", {"id": cmd_id, "status": body.get("status", "done")})
        return {"ok": True}

    # ------------------------------------------------------------------
    # Telemetry Ingestion
    # ------------------------------------------------------------------
    @app.post("/api/v1/ingest/telemetry")
    def api_ingest_telemetry(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        ts = float(body.get("ts", time.time()))
        wired = body.get("wired", {})
        wireless = body.get("wireless", {})
        latest_air = store.get_latest_air(probe_id)

        health = compute_health_score(wired, wireless, latest_air)
        store.insert_snapshot(ts, probe_id, wired, wireless, health)

        # Keep probe online
        if body.get("probe_meta"):
            meta = dict(body["probe_meta"])
            meta["probe_id"] = probe_id
            store.upsert_probe(meta)

        # Flatten key metrics into samples_raw for fast history replay
        samples = []
        samples.append((ts, probe_id, "overall", "health_score", "", health, "score", "{}"))
        for role, path in (("wired", wired), ("wireless", wireless)):
            if not path or not path.get("available"):
                continue
            for mkey, unit in (
                ("gw_rtt_ms", "ms"),
                ("ext_rtt_ms", "ms"),
                ("ext_loss_pct", "%"),
                ("dns_avg_ms", "ms"),
                ("http_avg_ms", "ms"),
                ("voip_mos", "mos"),
                ("voip_jitter_ms", "ms"),
                ("bufferbloat_delta_ms", "ms"),
                ("dhcp_offer_ms", "ms"),
            ):
                val = path.get(mkey)
                if isinstance(val, (int, float)):
                    samples.append((ts, probe_id, role, mkey, "", float(val), unit, "{}"))
            if role == "wireless":
                rf = path.get("rf", {})
                for rkey, mname, unit in (
                    ("signal_dbm", "rssi_dbm", "dBm"),
                    ("tx_bitrate_mbps", "tx_bitrate_mbps", "Mbps"),
                    ("tx_retry_pct", "tx_retry_pct", "%"),
                ):
                    val = rf.get(rkey)
                    if isinstance(val, (int, float)):
                        samples.append((ts, probe_id, "wireless", mname, rf.get("ssid", ""), float(val), unit, "{}"))
        store.insert_samples(samples)

        # Run Evidence-First RCA
        latest_onb_list = store.list_onboarding(probe_id, limit=1)
        latest_onb = latest_onb_list[0] if latest_onb_list else None
        recent_anoms = store.list_anomalies(probe_id, limit=10)
        rca = analyze_rca(probe_id, wired, wireless, latest_air, latest_onb, recent_anoms)
        store.insert_rca(rca)

        # Record anomalies & alert if critical/warning
        cfg = store.get_config()
        if rca["severity"] in ("critical", "warning"):
            alerter.dispatch(
                cfg.get("alerts", {}),
                {
                    "probe_id": probe_id,
                    "category": rca["fault_domain"],
                    "severity": rca["severity"],
                    "title": rca["fault_domain"],
                    "detail": rca["summary"],
                    "recommendation": (rca.get("recommendations") or [""])[0],
                },
            )

        # Auto-record half-duplex or rogue DHCP anomalies once per cooldown
        if wired.get("l1", {}).get("duplex", "").lower() == "half":
            recent_dup = [a for a in recent_anoms if a["category"] == "duplex" and (ts - a["ts"]) < 3600]
            if not recent_dup:
                store.insert_anomaly({
                    "ts": ts,
                    "probe_id": probe_id,
                    "category": "duplex",
                    "severity": "critical",
                    "title": f"有线网卡 {wired.get('iface', 'eth1')} 协商为 Half Duplex",
                    "detail": rca["summary"],
                    "evidence": {"l1": wired.get("l1"), "lldp": wired.get("lldp")},
                })

        bus.publish("telemetry", {"probe_id": probe_id, "ts": ts, "health_score": health, "rca": rca})
        return {"ok": True, "health_score": health, "rca": rca}

    @app.post("/api/v1/ingest/onboarding")
    def api_ingest_onboarding(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        ts = float(body.get("ts", time.time()))
        body["ts"] = ts
        run_id = store.insert_onboarding(body)
        store.insert_samples([
            (ts, probe_id, "wireless", "onboarding_ms", body.get("ssid", ""), float(body.get("total_ms", 0.0)), "ms", "{}"),
            (ts, probe_id, "wireless", "onboarding_ok", body.get("ssid", ""), 1.0 if body.get("success") else 0.0, "bool", "{}"),
        ])
        if not body.get("success"):
            store.insert_anomaly({
                "ts": ts,
                "probe_id": probe_id,
                "category": "onboarding",
                "severity": "critical",
                "title": f"SSID '{body.get('ssid')}' 入网失败 ({body.get('failed_stage')})",
                "detail": body.get("error_msg", "无线入网模拟失败"),
                "evidence": body.get("phases", {}),
            })
            cfg = store.get_config()
            alerter.dispatch(
                cfg.get("alerts", {}),
                {
                    "probe_id": probe_id,
                    "category": "onboarding",
                    "severity": "critical",
                    "title": f"SSID '{body.get('ssid')}' 入网失败",
                    "detail": f"阶段: {body.get('failed_stage')} | {body.get('error_msg', '')}",
                },
            )
        bus.publish("onboarding", {"id": run_id, **body})
        return {"ok": True, "id": run_id}

    @app.post("/api/v1/ingest/air")
    def api_ingest_air(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        ts = float(body.get("ts", time.time()))
        body["ts"] = ts
        store.insert_air_snapshot(body)
        store.insert_samples([
            (ts, probe_id, "air", "air_retry_pct", "", float(body.get("retry_pct", 0.0)), "%", "{}"),
            (ts, probe_id, "air", "air_util_pct", "", float(body.get("channel_util_pct", 0.0)), "%", "{}"),
            (ts, probe_id, "air", "air_deauth_cnt", "", float(body.get("deauth_count", 0)), "cnt", "{}"),
        ])
        for anom in body.get("anomalies", []):
            anom["probe_id"] = probe_id
            anom.setdefault("ts", ts)
            store.insert_anomaly(anom)
        bus.publish("air", {"probe_id": probe_id, "ts": ts, "retry_pct": body.get("retry_pct", 0), "deauth_count": body.get("deauth_count", 0)})
        return {"ok": True}

    @app.post("/api/v1/ingest/discovery")
    def api_ingest_discovery(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        store.upsert_discovery_hosts(probe_id, body.get("hosts", []))
        for anom in body.get("anomalies", []):
            anom["probe_id"] = probe_id
            store.insert_anomaly(anom)
        bus.publish("discovery", {"probe_id": probe_id, "host_count": len(body.get("hosts", []))})
        return {"ok": True}

    @app.post("/api/v1/ingest/pcap")
    async def api_ingest_pcap(
        probe_id: str = Form(...),
        iface: str = Form(...),
        trigger_reason: str = Form(...),
        packet_count: int = Form(0),
        triage_json: str = Form("{}"),
        file: UploadFile = File(...),
    ) -> Dict[str, Any]:
        pcap_id = f"pcap-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        save_path = os.path.join(active_pcap_dir, f"{pcap_id}.pcap")
        content = await file.read()
        with open(save_path, "wb") as f:
            f.write(content)
        try:
            triage = json.loads(triage_json)
        except Exception:
            triage = {}
        rec = {
            "id": pcap_id,
            "ts": time.time(),
            "probe_id": probe_id,
            "iface": iface,
            "trigger_reason": trigger_reason,
            "file_path": save_path,
            "size_bytes": len(content),
            "packet_count": packet_count,
            "triage": triage,
        }
        store.insert_pcap(rec)
        bus.publish("pcap", {"id": pcap_id, "probe_id": probe_id, "trigger_reason": trigger_reason})
        return {"ok": True, "id": pcap_id}

    # ------------------------------------------------------------------
    # Dashboard & Query APIs
    # ------------------------------------------------------------------
    @app.get("/api/v1/probes")
    def api_probes() -> Dict[str, Any]:
        return {"probes": store.list_probes()}

    @app.get("/api/v1/overview")
    def api_overview(probe_id: Optional[str] = None) -> Dict[str, Any]:
        probes = store.list_probes()
        if not probe_id and probes:
            probe_id = probes[0]["probe_id"]
        if not probe_id:
            return {"probes": [], "selected_probe": None, "snapshot": None, "rca": None, "fusion": None, "peer_summaries": [], "air": None, "onboarding": [], "anomalies": [], "db": store.db_stats()}

        snap = store.get_latest_snapshot(probe_id)
        air = store.get_latest_air(probe_id)
        onb = store.list_onboarding(probe_id, limit=10)
        rcas = store.list_rca(probe_id, limit=1)
        anoms = store.list_anomalies(probe_id, limit=20)

        # Multi-probe comparison summaries (e.g. 172.16.2.26 vs Raspberry Pi 172.16.2.221)
        peer_snaps = []
        peer_summaries = []
        for p in probes:
            ps = store.get_latest_snapshot(p["probe_id"])
            if ps:
                peer_snaps.append(ps)
                pw = ps.get("wired") or {}
                pwf = ps.get("wireless") or {}
                prf = pwf.get("rf") or {}
                peer_summaries.append({
                    "probe_id": p["probe_id"],
                    "hostname": p["hostname"],
                    "ip_addr": p["ip_addr"],
                    "status": p["status"],
                    "health_score": ps.get("health_score"),
                    "wired_gw_ms": pw.get("gw_rtt_ms"),
                    "wired_duplex": (pw.get("l1") or {}).get("duplex", "-"),
                    "wifi_ssid": prf.get("ssid", "-"),
                    "wifi_rssi": prf.get("signal_dbm"),
                    "wifi_gw_ms": pwf.get("gw_rtt_ms"),
                    "wifi_loss": pwf.get("ext_loss_pct"),
                    "voip_mos": pwf.get("voip_mos") or pw.get("voip_mos"),
                })

        fusion = build_fusion_diagnosis(probe_id, snap, air, onb[0] if onb else None, anoms, peer_snaps)
        return {
            "probes": probes,
            "selected_probe": probe_id,
            "snapshot": snap,
            "rca": rcas[0] if rcas else None,
            "fusion": fusion,
            "peer_summaries": peer_summaries,
            "air": air,
            "onboarding": onb,
            "anomalies": anoms,
            "db": store.db_stats(),
        }

    @app.get("/api/v1/history")
    def api_history(
        probe_id: str,
        metric: str = "gw_rtt_ms",
        iface_role: Optional[str] = None,
        range_sec: int = Query(3600, ge=60, le=30 * 86400),
    ) -> Dict[str, Any]:
        end_ts = time.time()
        start_ts = end_ts - range_sec
        return store.query_timeseries(probe_id, metric, iface_role=iface_role, start_ts=start_ts, end_ts=end_ts)

    @app.get("/api/v1/onboarding")
    def api_onboarding_list(probe_id: str, limit: int = 30) -> Dict[str, Any]:
        return {"runs": store.list_onboarding(probe_id, limit=limit)}

    @app.get("/api/v1/air")
    def api_air_latest(probe_id: str) -> Dict[str, Any]:
        return {"air": store.get_latest_air(probe_id)}

    @app.get("/api/v1/discovery")
    def api_discovery(probe_id: str) -> Dict[str, Any]:
        return {
            "hosts": store.list_discovery_hosts(probe_id),
            "anomalies": store.list_anomalies(probe_id, limit=50),
        }

    @app.post("/api/v1/anomalies/{anomaly_id}/ack")
    def api_ack_anomaly(anomaly_id: int) -> Dict[str, Any]:
        store.ack_anomaly(anomaly_id)
        return {"ok": True}

    # --- PCAPs ---
    @app.get("/api/v1/pcaps")
    def api_pcaps(probe_id: Optional[str] = None) -> Dict[str, Any]:
        return {"pcaps": store.list_pcaps(probe_id=probe_id, limit=50)}

    @app.get("/api/v1/pcaps/{pcap_id}/download")
    def api_pcap_download(pcap_id: str):
        rec = store.get_pcap(pcap_id)
        if not rec or not os.path.exists(rec["file_path"]):
            raise HTTPException(404, "PCAP not found")
        return FileResponse(rec["file_path"], filename=f"{pcap_id}.pcap", media_type="application/vnd.tcpdump.pcap")

    # --- Commands (On-demand triggers) ---
    @app.post("/api/v1/commands")
    def api_enqueue_command(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        action = body.get("action")
        if not probe_id or not action:
            raise HTTPException(400, "probe_id and action required")
        cmd_id = f"cmd-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        return store.enqueue_command(cmd_id, probe_id, action, body.get("params", {}))

    @app.get("/api/v1/commands/{cmd_id}")
    def api_get_command(cmd_id: str) -> Dict[str, Any]:
        cmd = store.get_command(cmd_id)
        if not cmd:
            raise HTTPException(404, "Command not found")
        return cmd

    # --- Before/After A/B Verification (wifi-optimizer style) ---
    @app.post("/api/v1/ab/snapshot")
    def api_ab_snapshot(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        snap = store.get_latest_snapshot(probe_id)
        if not snap:
            raise HTTPException(400, "No telemetry snapshot available yet for this probe")
        air = store.get_latest_air(probe_id) or {}
        onb_list = store.list_onboarding(probe_id, limit=1)
        onb = onb_list[0] if onb_list else {}
        wired = snap.get("wired", {})
        wifi = snap.get("wireless", {})
        rf = wifi.get("rf", {})
        metrics = {
            "health_score": snap.get("health_score"),
            "wired_gw_rtt_ms": wired.get("gw_rtt_ms"),
            "wifi_gw_rtt_ms": wifi.get("gw_rtt_ms"),
            "wifi_ext_loss_pct": wifi.get("ext_loss_pct"),
            "wifi_dns_ms": wifi.get("dns_avg_ms"),
            "wifi_http_ms": wifi.get("http_avg_ms"),
            "wifi_voip_mos": wifi.get("voip_mos"),
            "wifi_bufferbloat_ms": wifi.get("bufferbloat_delta_ms"),
            "wifi_rssi_dbm": rf.get("signal_dbm"),
            "wifi_retry_pct": rf.get("tx_retry_pct"),
            "air_util_pct": air.get("channel_util_pct"),
            "onboarding_ms": onb.get("total_ms"),
        }
        rec = {
            "id": f"ab-{int(time.time())}-{uuid.uuid4().hex[:6]}",
            "ts": time.time(),
            "probe_id": probe_id,
            "label": body.get("label", f"{body.get('kind', 'before').upper()} 快照"),
            "kind": body.get("kind", "before"),
            "pair_id": body.get("pair_id", ""),
            "metrics": metrics,
            "note": body.get("note", ""),
        }
        store.insert_ab_snapshot(rec)
        return rec

    @app.get("/api/v1/ab/snapshots")
    def api_ab_list(probe_id: str) -> Dict[str, Any]:
        return {"snapshots": store.list_ab_snapshots(probe_id)}

    @app.post("/api/v1/ab/compare")
    def api_ab_compare(body: Dict[str, Any]) -> Dict[str, Any]:
        before = store.get_ab_snapshot(body.get("before_id", ""))
        after = store.get_ab_snapshot(body.get("after_id", ""))
        if not before or not after:
            raise HTTPException(404, "Before or After snapshot not found")
        return compare_ab_snapshots(before, after)

    # --- AI Diagnosis & Streaming AI Ops Copilot ---
    def _build_ai_context(probe_id: str) -> Dict[str, Any]:
        ov = api_overview(probe_id)
        pcaps = store.list_pcaps(probe_id, limit=3)
        return {
            "probe_id": probe_id,
            "latest_snapshot": ov.get("snapshot") or {},
            "rca": ov.get("rca") or {},
            "fusion": ov.get("fusion") or {},
            "peer_summaries": ov.get("peer_summaries") or [],
            "latest_air": ov.get("air"),
            "latest_onboarding": (ov.get("onboarding") or [None])[0],
            "recent_anomalies": (ov.get("anomalies") or [])[:5],
            "recent_pcaps": [{"id": p["id"], "trigger_reason": p["trigger_reason"], "packet_count": p["packet_count"], "triage": p["triage"]} for p in pcaps],
        }

    @app.post("/api/v1/ai/diagnose")
    def api_ai_diagnose(body: Dict[str, Any]) -> Dict[str, Any]:
        probe_id = body.get("probe_id")
        if not probe_id:
            raise HTTPException(400, "probe_id required")
        context = _build_ai_context(probe_id)
        cfg = store.get_config()
        res = generate_ai_diagnosis(cfg.get("llm", {}), context, question=body.get("question", ""))
        rep_id = store.insert_ai_report({
            "probe_id": probe_id,
            "mode": res["mode"],
            "model": res["model"],
            "context": context,
            "report_md": res["report_md"],
        })
        return {"id": rep_id, "ts": time.time(), **res}

    @app.post("/api/v1/ai/chat/stream")
    async def api_ai_chat_stream(body: Dict[str, Any]):
        probe_id = body.get("probe_id")
        messages = body.get("messages") or []
        if not probe_id or not messages:
            raise HTTPException(400, "probe_id and messages required")
        context = _build_ai_context(probe_id)
        cfg = store.get_config()

        def _gen():
            for chunk in stream_ai_chat(cfg.get("llm", {}), context, messages):
                yield f"data: {json.dumps({'delta': chunk}, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @app.get("/api/v1/ai/reports")
    def api_ai_reports(probe_id: str) -> Dict[str, Any]:
        return {"reports": store.list_ai_reports(probe_id)}

    # --- Config & Alert Test ---
    @app.get("/api/v1/config")
    def api_get_config() -> Dict[str, Any]:
        return store.get_config()

    @app.put("/api/v1/config")
    def api_put_config(body: Dict[str, Any]) -> Dict[str, Any]:
        cfg = store.update_config(body)
        bus.publish("config", {"updated": True})
        return cfg

    @app.post("/api/v1/alerts/test")
    def api_test_alert() -> Dict[str, Any]:
        cfg = store.get_config()
        return alerter.dispatch(
            cfg.get("alerts", {}),
            {
                "probe_id": "netpulse-server",
                "category": "test",
                "severity": "info",
                "title": "NetPulse UXI 告警通道测试",
                "detail": "这是一条来自 NetPulse UXI 体验洞察平台的测试告警消息，通道连接正常。",
                "recommendation": "无需操作。",
            },
            force=True,
        )

    @app.post("/api/v1/admin/compact")
    def api_compact() -> Dict[str, Any]:
        return {"compacted": store.run_compaction(), "db": store.db_stats()}

    # --- Static Web UI ---
    if os.path.isdir(WEB_DIR):
        app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

        @app.get("/", response_class=HTMLResponse)
        def index():
            return FileResponse(os.path.join(WEB_DIR, "index.html"))

    return app


app = create_app()
