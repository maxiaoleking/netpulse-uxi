"""SQLite WAL storage engine with tiered downsampling and strict TTL compaction.

Retention policy (prevents unbounded DB bloat like legacy 1.5GB DBs):
- samples_raw : 24 hours (full probe precision)
- samples_1m  : 7 days   (1-minute min/avg/p95/max rollups)
- samples_1h  : 30 days  (1-hour min/avg/p95/max rollups)
- events / onboarding / air_snapshots / anomalies : 14-30 days
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_CONFIG: Dict[str, Any] = {
    "probe_interval_sec": 30,
    "onboarding_interval_sec": 300,
    "discovery_interval_sec": 300,
    "air_interval_sec": 15,
    "ssids": [
        {
            "id": "auto-current",
            "ssid": "",
            "security": "auto",
            "password": "",
            "eap_identity": "",
            "bssid_lock": "",
            "enabled": True,
            "full_reassoc": True,
            "note": "自动继承探针当前已配置无线档案",
        }
    ],
    "dns_servers": ["223.5.5.5", "119.29.29.29", "114.114.114.114"],
    "dns_domains": ["www.baidu.com", "www.qq.com", "www.bilibili.com", "www.taobao.com"],
    "http_targets": [
        {"name": "Baidu", "url": "https://www.baidu.com"},
        {"name": "WeChat", "url": "https://mp.weixin.qq.com/"},
        {"name": "Bilibili", "url": "https://www.bilibili.com"},
    ],
    "voip_target": {"host": "223.5.5.5", "port": 53},
    "bufferbloat_url": "https://www.baidu.com/img/PCtm_d9c8750bed0b3c7d089fa7d55720d6cf.png",
    "captive_portal_url": "http://connect.rom.miui.com/generate_204",
    "auto_pcap_on_issue": True,
    "alerts": {
        "enabled": False,
        "cooldown_sec": 300,
        "feishu_webhook": "",
        "generic_webhook": "",
        "min_severity": "warning",
    },
    "llm": {
        "enabled": False,
        "base_url": "https://api.openai.com/v1",
        "api_key": "",
        "model": "gpt-4o-mini",
    },
}


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS config_kv (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS probes (
    probe_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    ip_addr TEXT DEFAULT '',
    os_info TEXT DEFAULT '',
    version TEXT DEFAULT '',
    interfaces_json TEXT DEFAULT '{}',
    capabilities_json TEXT DEFAULT '{}',
    status TEXT DEFAULT 'online',
    last_seen REAL NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS samples_raw (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    iface_role TEXT NOT NULL,   -- wired | wireless | air
    metric TEXT NOT NULL,
    target TEXT DEFAULT '',
    value REAL NOT NULL,
    unit TEXT DEFAULT '',
    meta_json TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_raw_lookup ON samples_raw(probe_id, iface_role, metric, ts);
CREATE INDEX IF NOT EXISTS idx_raw_ts ON samples_raw(ts);

CREATE TABLE IF NOT EXISTS samples_1m (
    bucket_ts INTEGER NOT NULL,
    probe_id TEXT NOT NULL,
    iface_role TEXT NOT NULL,
    metric TEXT NOT NULL,
    target TEXT DEFAULT '',
    cnt INTEGER NOT NULL,
    val_min REAL NOT NULL,
    val_avg REAL NOT NULL,
    val_p95 REAL NOT NULL,
    val_max REAL NOT NULL,
    PRIMARY KEY (bucket_ts, probe_id, iface_role, metric, target)
);
CREATE INDEX IF NOT EXISTS idx_1m_lookup ON samples_1m(probe_id, iface_role, metric, bucket_ts);

CREATE TABLE IF NOT EXISTS samples_1h (
    bucket_ts INTEGER NOT NULL,
    probe_id TEXT NOT NULL,
    iface_role TEXT NOT NULL,
    metric TEXT NOT NULL,
    target TEXT DEFAULT '',
    cnt INTEGER NOT NULL,
    val_min REAL NOT NULL,
    val_avg REAL NOT NULL,
    val_p95 REAL NOT NULL,
    val_max REAL NOT NULL,
    PRIMARY KEY (bucket_ts, probe_id, iface_role, metric, target)
);
CREATE INDEX IF NOT EXISTS idx_1h_lookup ON samples_1h(probe_id, iface_role, metric, bucket_ts);

CREATE TABLE IF NOT EXISTS probe_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    wired_json TEXT DEFAULT '{}',
    wireless_json TEXT DEFAULT '{}',
    health_score REAL DEFAULT 100.0
);
CREATE INDEX IF NOT EXISTS idx_snap_probe_ts ON probe_snapshots(probe_id, ts);

CREATE TABLE IF NOT EXISTS onboarding_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    ssid TEXT NOT NULL,
    bssid TEXT DEFAULT '',
    channel INTEGER DEFAULT 0,
    success INTEGER NOT NULL,
    failed_stage TEXT DEFAULT '',
    total_ms REAL DEFAULT 0.0,
    phases_json TEXT NOT NULL,
    error_msg TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_onboard_probe_ts ON onboarding_runs(probe_id, ts);

CREATE TABLE IF NOT EXISTS air_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    iface TEXT DEFAULT 'mon0',
    total_frames INTEGER DEFAULT 0,
    retry_pct REAL DEFAULT 0.0,
    deauth_count INTEGER DEFAULT 0,
    disassoc_count INTEGER DEFAULT 0,
    channel_util_pct REAL DEFAULT 0.0,
    bssids_json TEXT NOT NULL,
    channels_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_air_probe_ts ON air_snapshots(probe_id, ts);

CREATE TABLE IF NOT EXISTS discovery_hosts (
    probe_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    mac TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    vendor TEXT DEFAULT '',
    iface TEXT DEFAULT '',
    open_ports_json TEXT DEFAULT '[]',
    services_json TEXT DEFAULT '[]',
    is_gateway INTEGER DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (probe_id, ip)
);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    category TEXT NOT NULL,     -- rogue_ap | rogue_dhcp | arp_spoof | duplex | deauth_storm | onboarding | dns | bufferbloat
    severity TEXT NOT NULL,     -- critical | warning | info
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    evidence_json TEXT DEFAULT '{}',
    acknowledged INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_anom_probe_ts ON anomalies(probe_id, ts);

CREATE TABLE IF NOT EXISTS pcap_captures (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    iface TEXT NOT NULL,
    trigger_reason TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes INTEGER DEFAULT 0,
    packet_count INTEGER DEFAULT 0,
    triage_json TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_pcap_ts ON pcap_captures(ts);

CREATE TABLE IF NOT EXISTS ab_snapshots (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    label TEXT NOT NULL,
    kind TEXT NOT NULL,         -- before | after
    pair_id TEXT DEFAULT '',
    metrics_json TEXT NOT NULL,
    note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ab_ts ON ab_snapshots(ts);

CREATE TABLE IF NOT EXISTS rca_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    fault_domain TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rca_probe_ts ON rca_incidents(probe_id, ts);

CREATE TABLE IF NOT EXISTS ai_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    mode TEXT NOT NULL,         -- llm | heuristic
    model TEXT DEFAULT '',
    prompt_context_json TEXT DEFAULT '{}',
    report_md TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    probe_id TEXT NOT NULL,
    action TEXT NOT NULL,
    params_json TEXT DEFAULT '{}',
    status TEXT DEFAULT 'pending', -- pending | running | done | failed
    result_json TEXT DEFAULT '{}',
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cmd_probe_status ON commands(probe_id, status);
"""


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


class Storage:
    """Thread-safe SQLite WAL store with tiered downsampling & TTL compaction."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._ensure_default_config()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_default_config(self) -> None:
        cur = self._conn.execute("SELECT value_json FROM config_kv WHERE key = 'global'")
        if cur.fetchone() is None:
            self._conn.execute(
                "INSERT INTO config_kv(key, value_json, updated_at) VALUES('global', ?, ?)",
                (json.dumps(DEFAULT_CONFIG, ensure_ascii=False), time.time()),
            )
            self._conn.commit()

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM config_kv WHERE key = 'global'").fetchone()
            if not row:
                return json.loads(json.dumps(DEFAULT_CONFIG))
            cfg = json.loads(row["value_json"])
            merged = json.loads(json.dumps(DEFAULT_CONFIG))
            merged.update(cfg)
            return merged

    def update_config(self, patch: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            cfg = self.get_config()
            for k, v in patch.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    cfg[k].update(v)
                else:
                    cfg[k] = v
            self._conn.execute(
                "INSERT OR REPLACE INTO config_kv(key, value_json, updated_at) VALUES('global', ?, ?)",
                (json.dumps(cfg, ensure_ascii=False), time.time()),
            )
            self._conn.commit()
            return cfg

    # --- Probes ---
    def upsert_probe(self, probe: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO probes(probe_id, hostname, ip_addr, os_info, version, interfaces_json, capabilities_json, status, last_seen, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, 'online', ?, ?)
                ON CONFLICT(probe_id) DO UPDATE SET
                    hostname=excluded.hostname,
                    ip_addr=excluded.ip_addr,
                    os_info=excluded.os_info,
                    version=excluded.version,
                    interfaces_json=excluded.interfaces_json,
                    capabilities_json=excluded.capabilities_json,
                    status='online',
                    last_seen=excluded.last_seen
                """,
                (
                    probe["probe_id"],
                    probe.get("hostname", probe["probe_id"]),
                    probe.get("ip_addr", ""),
                    probe.get("os_info", ""),
                    probe.get("version", "1.0.0"),
                    json.dumps(probe.get("interfaces", {}), ensure_ascii=False),
                    json.dumps(probe.get("capabilities", {}), ensure_ascii=False),
                    now,
                    now,
                ),
            )
            self._conn.commit()

    def touch_probe(self, probe_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE probes SET last_seen=?, status='online' WHERE probe_id=?", (time.time(), probe_id))
            self._conn.commit()

    def list_probes(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            rows = self._conn.execute("SELECT * FROM probes ORDER BY last_seen DESC").fetchall()
            out = []
            for r in rows:
                online = (now - r["last_seen"]) < 120.0
                out.append({
                    "probe_id": r["probe_id"],
                    "hostname": r["hostname"],
                    "ip_addr": r["ip_addr"],
                    "os_info": r["os_info"],
                    "version": r["version"],
                    "interfaces": json.loads(r["interfaces_json"] or "{}"),
                    "capabilities": json.loads(r["capabilities_json"] or "{}"),
                    "status": "online" if online else "offline",
                    "last_seen": r["last_seen"],
                })
            return out

    # --- Metrics & Snapshots ---
    def insert_samples(self, samples: List[Tuple[float, str, str, str, str, float, str, str]]) -> None:
        if not samples:
            return
        with self._lock:
            self._conn.executemany(
                "INSERT INTO samples_raw(ts, probe_id, iface_role, metric, target, value, unit, meta_json) VALUES(?,?,?,?,?,?,?,?)",
                samples,
            )
            self._conn.commit()

    def insert_snapshot(self, ts: float, probe_id: str, wired: Dict[str, Any], wireless: Dict[str, Any], health_score: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO probe_snapshots(ts, probe_id, wired_json, wireless_json, health_score) VALUES(?,?,?,?,?)",
                (ts, probe_id, json.dumps(wired, ensure_ascii=False), json.dumps(wireless, ensure_ascii=False), health_score),
            )
            self._conn.commit()

    def get_latest_snapshot(self, probe_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM probe_snapshots WHERE probe_id=? ORDER BY ts DESC LIMIT 1",
                (probe_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "ts": row["ts"],
                "probe_id": row["probe_id"],
                "wired": json.loads(row["wired_json"] or "{}"),
                "wireless": json.loads(row["wireless_json"] or "{}"),
                "health_score": row["health_score"],
            }

    def query_timeseries(
        self,
        probe_id: str,
        metric: str,
        iface_role: Optional[str] = None,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        end_ts = end_ts or now
        start_ts = start_ts or (end_ts - 3600)
        span = max(1.0, end_ts - start_ts)

        with self._lock:
            if span <= 6 * 3600:
                q = "SELECT ts, iface_role, target, value FROM samples_raw WHERE probe_id=? AND metric=? AND ts BETWEEN ? AND ?"
                args: List[Any] = [probe_id, metric, start_ts, end_ts]
                if iface_role:
                    q += " AND iface_role=?"
                    args.append(iface_role)
                q += " ORDER BY ts ASC LIMIT 4000"
                rows = self._conn.execute(q, args).fetchall()
                points = [{"ts": r["ts"], "role": r["iface_role"], "target": r["target"], "avg": r["value"], "p95": r["value"], "max": r["value"]} for r in rows]
                return {"resolution": "raw", "metric": metric, "points": points}

            table = "samples_1m" if span <= 7 * 86400 else "samples_1h"
            q = f"SELECT bucket_ts as ts, iface_role, target, val_min, val_avg, val_p95, val_max FROM {table} WHERE probe_id=? AND metric=? AND bucket_ts BETWEEN ? AND ?"
            args = [probe_id, metric, int(start_ts), int(end_ts)]
            if iface_role:
                q += " AND iface_role=?"
                args.append(iface_role)
            q += " ORDER BY bucket_ts ASC LIMIT 4000"
            rows = self._conn.execute(q, args).fetchall()
            if not rows:
                # Fallback to raw if rollup hasn't run yet for recent data
                q2 = "SELECT ts, iface_role, target, value FROM samples_raw WHERE probe_id=? AND metric=? AND ts BETWEEN ? AND ?"
                args2: List[Any] = [probe_id, metric, start_ts, end_ts]
                if iface_role:
                    q2 += " AND iface_role=?"
                    args2.append(iface_role)
                q2 += " ORDER BY ts ASC LIMIT 4000"
                rows2 = self._conn.execute(q2, args2).fetchall()
                points = [{"ts": r["ts"], "role": r["iface_role"], "target": r["target"], "avg": r["value"], "p95": r["value"], "max": r["value"]} for r in rows2]
                return {"resolution": "raw_fallback", "metric": metric, "points": points}
            points = [
                {
                    "ts": r["ts"],
                    "role": r["iface_role"],
                    "target": r["target"],
                    "min": r["val_min"],
                    "avg": r["val_avg"],
                    "p95": r["val_p95"],
                    "max": r["val_max"],
                }
                for r in rows
            ]
            return {"resolution": "1m" if table == "samples_1m" else "1h", "metric": metric, "points": points}

    # --- Onboarding ---
    def insert_onboarding(self, run: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO onboarding_runs(ts, probe_id, ssid, bssid, channel, success, failed_stage, total_ms, phases_json, error_msg)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    run.get("ts", time.time()),
                    run["probe_id"],
                    run.get("ssid", ""),
                    run.get("bssid", ""),
                    int(run.get("channel", 0) or 0),
                    1 if run.get("success") else 0,
                    run.get("failed_stage", ""),
                    float(run.get("total_ms", 0.0) or 0.0),
                    json.dumps(run.get("phases", {}), ensure_ascii=False),
                    run.get("error_msg", ""),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_onboarding(self, probe_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM onboarding_runs WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                (probe_id, limit),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "probe_id": r["probe_id"],
                    "ssid": r["ssid"],
                    "bssid": r["bssid"],
                    "channel": r["channel"],
                    "success": bool(r["success"]),
                    "failed_stage": r["failed_stage"],
                    "total_ms": r["total_ms"],
                    "phases": json.loads(r["phases_json"] or "{}"),
                    "error_msg": r["error_msg"],
                }
                for r in rows
            ]

    # --- Airspace ---
    def insert_air_snapshot(self, snap: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO air_snapshots(ts, probe_id, iface, total_frames, retry_pct, deauth_count, disassoc_count, channel_util_pct, bssids_json, channels_json)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    snap.get("ts", time.time()),
                    snap["probe_id"],
                    snap.get("iface", "mon0"),
                    int(snap.get("total_frames", 0)),
                    float(snap.get("retry_pct", 0.0)),
                    int(snap.get("deauth_count", 0)),
                    int(snap.get("disassoc_count", 0)),
                    float(snap.get("channel_util_pct", 0.0)),
                    json.dumps(snap.get("bssids", []), ensure_ascii=False),
                    json.dumps(snap.get("channels", []), ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def get_latest_air(self, probe_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM air_snapshots WHERE probe_id=? ORDER BY ts DESC LIMIT 1",
                (probe_id,),
            ).fetchone()
            if not r:
                return None
            return {
                "ts": r["ts"],
                "probe_id": r["probe_id"],
                "iface": r["iface"],
                "total_frames": r["total_frames"],
                "retry_pct": r["retry_pct"],
                "deauth_count": r["deauth_count"],
                "disassoc_count": r["disassoc_count"],
                "channel_util_pct": r["channel_util_pct"],
                "bssids": json.loads(r["bssids_json"] or "[]"),
                "channels": json.loads(r["channels_json"] or "[]"),
            }

    # --- Discovery & Anomalies ---
    def upsert_discovery_hosts(self, probe_id: str, hosts: List[Dict[str, Any]]) -> None:
        now = time.time()
        with self._lock:
            for h in hosts:
                self._conn.execute(
                    """
                    INSERT INTO discovery_hosts(probe_id, ip, mac, hostname, vendor, iface, open_ports_json, services_json, is_gateway, first_seen, last_seen)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(probe_id, ip) DO UPDATE SET
                        mac=CASE WHEN excluded.mac != '' THEN excluded.mac ELSE discovery_hosts.mac END,
                        hostname=CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE discovery_hosts.hostname END,
                        vendor=CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE discovery_hosts.vendor END,
                        iface=excluded.iface,
                        open_ports_json=excluded.open_ports_json,
                        services_json=excluded.services_json,
                        is_gateway=excluded.is_gateway,
                        last_seen=excluded.last_seen
                    """,
                    (
                        probe_id,
                        h["ip"],
                        h.get("mac", ""),
                        h.get("hostname", ""),
                        h.get("vendor", ""),
                        h.get("iface", ""),
                        json.dumps(h.get("open_ports", [])),
                        json.dumps(h.get("services", [])),
                        1 if h.get("is_gateway") else 0,
                        now,
                        now,
                    ),
                )
            self._conn.commit()

    def list_discovery_hosts(self, probe_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM discovery_hosts WHERE probe_id=? ORDER BY is_gateway DESC, last_seen DESC LIMIT 256",
                (probe_id,),
            ).fetchall()
            return [
                {
                    "ip": r["ip"],
                    "mac": r["mac"],
                    "hostname": r["hostname"],
                    "vendor": r["vendor"],
                    "iface": r["iface"],
                    "open_ports": json.loads(r["open_ports_json"] or "[]"),
                    "services": json.loads(r["services_json"] or "[]"),
                    "is_gateway": bool(r["is_gateway"]),
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                }
                for r in rows
            ]

    def insert_anomaly(self, anom: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO anomalies(ts, probe_id, category, severity, title, detail, evidence_json, acknowledged)
                VALUES(?,?,?,?,?,?,?,0)
                """,
                (
                    anom.get("ts", time.time()),
                    anom["probe_id"],
                    anom["category"],
                    anom["severity"],
                    anom["title"],
                    anom["detail"],
                    json.dumps(anom.get("evidence", {}), ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_anomalies(self, probe_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if probe_id:
                rows = self._conn.execute(
                    "SELECT * FROM anomalies WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                    (probe_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM anomalies ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "probe_id": r["probe_id"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "title": r["title"],
                    "detail": r["detail"],
                    "evidence": json.loads(r["evidence_json"] or "{}"),
                    "acknowledged": bool(r["acknowledged"]),
                }
                for r in rows
            ]

    def ack_anomaly(self, anomaly_id: int) -> None:
        with self._lock:
            self._conn.execute("UPDATE anomalies SET acknowledged=1 WHERE id=?", (anomaly_id,))
            self._conn.commit()

    # --- PCAPs ---
    def insert_pcap(self, rec: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO pcap_captures(id, ts, probe_id, iface, trigger_reason, file_path, size_bytes, packet_count, triage_json)
                VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    rec["id"],
                    rec.get("ts", time.time()),
                    rec["probe_id"],
                    rec["iface"],
                    rec["trigger_reason"],
                    rec["file_path"],
                    int(rec.get("size_bytes", 0)),
                    int(rec.get("packet_count", 0)),
                    json.dumps(rec.get("triage", {}), ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def list_pcaps(self, probe_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            if probe_id:
                rows = self._conn.execute(
                    "SELECT * FROM pcap_captures WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                    (probe_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM pcap_captures ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "probe_id": r["probe_id"],
                    "iface": r["iface"],
                    "trigger_reason": r["trigger_reason"],
                    "file_path": r["file_path"],
                    "size_bytes": r["size_bytes"],
                    "packet_count": r["packet_count"],
                    "triage": json.loads(r["triage_json"] or "{}"),
                }
                for r in rows
            ]

    def get_pcap(self, pcap_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM pcap_captures WHERE id=?", (pcap_id,)).fetchone()
            if not r:
                return None
            return dict(r)

    # --- Before/After A/B Snapshots ---
    def insert_ab_snapshot(self, snap: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO ab_snapshots(id, ts, probe_id, label, kind, pair_id, metrics_json, note)
                VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    snap["id"],
                    snap.get("ts", time.time()),
                    snap["probe_id"],
                    snap["label"],
                    snap["kind"],
                    snap.get("pair_id", ""),
                    json.dumps(snap["metrics"], ensure_ascii=False),
                    snap.get("note", ""),
                ),
            )
            self._conn.commit()

    def list_ab_snapshots(self, probe_id: str, limit: int = 40) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ab_snapshots WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                (probe_id, limit),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "probe_id": r["probe_id"],
                    "label": r["label"],
                    "kind": r["kind"],
                    "pair_id": r["pair_id"],
                    "metrics": json.loads(r["metrics_json"] or "{}"),
                    "note": r["note"],
                }
                for r in rows
            ]

    def get_ab_snapshot(self, snap_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM ab_snapshots WHERE id=?", (snap_id,)).fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "ts": r["ts"],
                "probe_id": r["probe_id"],
                "label": r["label"],
                "kind": r["kind"],
                "pair_id": r["pair_id"],
                "metrics": json.loads(r["metrics_json"] or "{}"),
                "note": r["note"],
            }

    # --- RCA & AI ---
    def insert_rca(self, rca: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO rca_incidents(ts, probe_id, fault_domain, severity, confidence, summary, evidence_json, recommendations_json)
                VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    rca.get("ts", time.time()),
                    rca["probe_id"],
                    rca["fault_domain"],
                    rca["severity"],
                    float(rca.get("confidence", 0.8)),
                    rca["summary"],
                    json.dumps(rca.get("evidence", []), ensure_ascii=False),
                    json.dumps(rca.get("recommendations", []), ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_rca(self, probe_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM rca_incidents WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                (probe_id, limit),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "probe_id": r["probe_id"],
                    "fault_domain": r["fault_domain"],
                    "severity": r["severity"],
                    "confidence": r["confidence"],
                    "summary": r["summary"],
                    "evidence": json.loads(r["evidence_json"] or "[]"),
                    "recommendations": json.loads(r["recommendations_json"] or "[]"),
                }
                for r in rows
            ]

    def insert_ai_report(self, rep: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO ai_reports(ts, probe_id, mode, model, prompt_context_json, report_md)
                VALUES(?,?,?,?,?,?)
                """,
                (
                    rep.get("ts", time.time()),
                    rep["probe_id"],
                    rep["mode"],
                    rep.get("model", ""),
                    json.dumps(rep.get("context", {}), ensure_ascii=False),
                    rep["report_md"],
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_ai_reports(self, probe_id: str, limit: int = 15) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, probe_id, mode, model, report_md FROM ai_reports WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
                (probe_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Agent Command Queue ---
    def enqueue_command(self, cmd_id: str, probe_id: str, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO commands(id, ts, probe_id, action, params_json, status, result_json, updated_at) VALUES(?,?,?,?,?,'pending','{}',?)",
                (cmd_id, now, probe_id, action, json.dumps(params, ensure_ascii=False), now),
            )
            self._conn.commit()
        return {"id": cmd_id, "probe_id": probe_id, "action": action, "params": params, "status": "pending"}

    def pop_pending_commands(self, probe_id: str) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM commands WHERE probe_id=? AND status='pending' ORDER BY ts ASC LIMIT 10",
                (probe_id,),
            ).fetchall()
            out = []
            for r in rows:
                self._conn.execute("UPDATE commands SET status='running', updated_at=? WHERE id=?", (now, r["id"]))
                out.append({"id": r["id"], "action": r["action"], "params": json.loads(r["params_json"] or "{}")})
            self._conn.commit()
            return out

    def complete_command(self, cmd_id: str, status: str, result: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE commands SET status=?, result_json=?, updated_at=? WHERE id=?",
                (status, json.dumps(result, ensure_ascii=False), time.time(), cmd_id),
            )
            self._conn.commit()

    def get_command(self, cmd_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute("SELECT * FROM commands WHERE id=?", (cmd_id,)).fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "probe_id": r["probe_id"],
                "action": r["action"],
                "params": json.loads(r["params_json"] or "{}"),
                "status": r["status"],
                "result": json.loads(r["result_json"] or "{}"),
                "updated_at": r["updated_at"],
            }

    # --- Tiered Rollup & TTL Compaction ---
    def run_compaction(self, now: Optional[float] = None) -> Dict[str, int]:
        """Roll up raw -> 1m -> 1h and enforce strict TTL to keep DB < 200MB."""
        now = now or time.time()
        stats = {"rolled_1m": 0, "rolled_1h": 0, "pruned_raw": 0, "pruned_1m": 0, "pruned_1h": 0}
        with self._lock:
            # 1. Roll up last 2 hours of raw into 1m buckets
            raw_rows = self._conn.execute(
                "SELECT ts, probe_id, iface_role, metric, target, value FROM samples_raw WHERE ts >= ?",
                (now - 7200,),
            ).fetchall()
            buckets_1m: Dict[Tuple[int, str, str, str, str], List[float]] = {}
            for r in raw_rows:
                b = int(r["ts"] // 60) * 60
                key = (b, r["probe_id"], r["iface_role"], r["metric"], r["target"])
                buckets_1m.setdefault(key, []).append(float(r["value"]))
            for (b, pid, role, metric, target), vals in buckets_1m.items():
                vals.sort()
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO samples_1m(bucket_ts, probe_id, iface_role, metric, target, cnt, val_min, val_avg, val_p95, val_max)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (b, pid, role, metric, target, len(vals), vals[0], round(sum(vals) / len(vals), 3), round(_percentile(vals, 0.95), 3), vals[-1]),
                )
            stats["rolled_1m"] = len(buckets_1m)

            # 2. Roll up last 24 hours of 1m into 1h buckets
            m_rows = self._conn.execute(
                "SELECT bucket_ts, probe_id, iface_role, metric, target, val_min, val_avg, val_p95, val_max FROM samples_1m WHERE bucket_ts >= ?",
                (int(now - 86400),),
            ).fetchall()
            buckets_1h: Dict[Tuple[int, str, str, str, str], List[Tuple[float, float, float, float]]] = {}
            for r in m_rows:
                b = int(r["bucket_ts"] // 3600) * 3600
                key = (b, r["probe_id"], r["iface_role"], r["metric"], r["target"])
                buckets_1h.setdefault(key, []).append((r["val_min"], r["val_avg"], r["val_p95"], r["val_max"]))
            for (b, pid, role, metric, target), tuples in buckets_1h.items():
                mins = [t[0] for t in tuples]
                avgs = [t[1] for t in tuples]
                p95s = sorted([t[2] for t in tuples])
                maxs = [t[3] for t in tuples]
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO samples_1h(bucket_ts, probe_id, iface_role, metric, target, cnt, val_min, val_avg, val_p95, val_max)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (b, pid, role, metric, target, len(tuples), min(mins), round(sum(avgs) / len(avgs), 3), round(_percentile(p95s, 0.95), 3), max(maxs)),
                )
            stats["rolled_1h"] = len(buckets_1h)

            # 3. Enforce TTLs
            stats["pruned_raw"] = self._conn.execute("DELETE FROM samples_raw WHERE ts < ?", (now - 86400,)).rowcount
            stats["pruned_1m"] = self._conn.execute("DELETE FROM samples_1m WHERE bucket_ts < ?", (int(now - 7 * 86400),)).rowcount
            stats["pruned_1h"] = self._conn.execute("DELETE FROM samples_1h WHERE bucket_ts < ?", (int(now - 30 * 86400),)).rowcount
            self._conn.execute("DELETE FROM probe_snapshots WHERE ts < ?", (now - 3 * 86400,))
            self._conn.execute("DELETE FROM air_snapshots WHERE ts < ?", (now - 3 * 86400,))
            self._conn.execute("DELETE FROM anomalies WHERE ts < ?", (now - 14 * 86400,))
            self._conn.execute("DELETE FROM rca_incidents WHERE ts < ?", (now - 14 * 86400,))
            self._conn.commit()
            self._conn.execute("PRAGMA incremental_vacuum(256)")
            return stats

    def db_stats(self) -> Dict[str, Any]:
        size_bytes = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
        wal_path = self.db_path + "-wal"
        wal_bytes = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
        with self._lock:
            raw_cnt = self._conn.execute("SELECT COUNT(*) FROM samples_raw").fetchone()[0]
            m1_cnt = self._conn.execute("SELECT COUNT(*) FROM samples_1m").fetchone()[0]
            h1_cnt = self._conn.execute("SELECT COUNT(*) FROM samples_1h").fetchone()[0]
        return {
            "db_mb": round((size_bytes + wal_bytes) / (1024 * 1024), 2),
            "raw_rows": raw_cnt,
            "rollup_1m_rows": m1_cnt,
            "rollup_1h_rows": h1_cnt,
        }
