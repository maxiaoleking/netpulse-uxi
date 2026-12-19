"""Alerting dispatcher with deduplication, cooldown, Feishu (飞书) & generic Webhooks."""

from __future__ import annotations

import json
import time
import urllib.request
from typing import Any, Dict, Tuple


SEV_LEVEL = {"info": 1, "warning": 2, "critical": 3}


class AlertDispatcher:
    def __init__(self) -> None:
        self._last_sent: Dict[Tuple[str, str], float] = {}

    def should_send(self, probe_id: str, category: str, severity: str, cfg: Dict[str, Any]) -> bool:
        if not cfg.get("enabled"):
            return False
        min_sev = SEV_LEVEL.get(cfg.get("min_severity", "warning"), 2)
        if SEV_LEVEL.get(severity, 1) < min_sev:
            return False
        cooldown = float(cfg.get("cooldown_sec", 300))
        key = (probe_id, category)
        now = time.time()
        if now - self._last_sent.get(key, 0.0) < cooldown:
            return False
        self._last_sent[key] = now
        return True

    def dispatch(self, alert_cfg: Dict[str, Any], payload: Dict[str, Any], force: bool = False) -> Dict[str, Any]:
        probe_id = payload.get("probe_id", "unknown")
        category = payload.get("category", "general")
        severity = payload.get("severity", "warning")

        if not force and not self.should_send(probe_id, category, severity, alert_cfg):
            return {"sent": False, "reason": "suppressed_or_disabled"}

        results: Dict[str, Any] = {"sent": False, "channels": {}}

        feishu_url = (alert_cfg.get("feishu_webhook") or "").strip()
        if feishu_url:
            color = "red" if severity == "critical" else ("orange" if severity == "warning" else "blue")
            feishu_body = {
                "msg_type": "interactive",
                "card": {
                    "header": {
                        "title": {"tag": "plain_text", "content": f"[NetPulse UXI] {payload.get('title', '网络告警')}"},
                        "template": color,
                    },
                    "elements": [
                        {
                            "tag": "markdown",
                            "content": (
                                f"**探针**: `{probe_id}`  |  **级别**: `{severity.upper()}`  |  **分类**: `{category}`\n"
                                f"**详情**: {payload.get('detail', '')}\n"
                                f"**建议**: {payload.get('recommendation', '请登录 NetPulse UXI 查看完整证据链与抓包摘要')}"
                            ),
                        }
                    ],
                },
            }
            results["channels"]["feishu"] = self._post_json(feishu_url, feishu_body)
            results["sent"] = results["sent"] or results["channels"]["feishu"]["ok"]

        generic_url = (alert_cfg.get("generic_webhook") or "").strip()
        if generic_url:
            results["channels"]["webhook"] = self._post_json(generic_url, payload)
            results["sent"] = results["sent"] or results["channels"]["webhook"]["ok"]

        return results

    @staticmethod
    def _post_json(url: str, body: Dict[str, Any], timeout: float = 5.0) -> Dict[str, Any]:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return {"ok": 200 <= resp.status < 300, "status": resp.status}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
