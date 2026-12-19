"""OLAV-Inspired AI Ops Copilot (Streaming Chat + Grounded E1..E8 Diagnosis)."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict, Generator, List


SYSTEM_PROMPT = """你是 NetPulse UXI × OLAV 智能网络运维架构师，严格遵循「规则定罪、AI 解释与编排」原则：
1. 你只能基于输入的实测编号证据（E1..E8）、5 层诊断漏斗（layers）、多探针交叉对比（如主探针 172.16.2.26 与树莓派 172.16.2.221）和 PCAP 摘要进行推理，严禁编造任何未给出的数值。
2. 回答中直接引用证据编号（如 `[E1]`、`[E5]`），给出清晰的故障定界、因果链解释、最小改动修复命令/步骤，以及 Before/After 验证指标。
3. 语言简洁专业，优先使用结构化 Markdown（分点、表格或代码块）。"""


def _heuristic_report(context: Dict[str, Any], question: str = "") -> str:
    fusion = context.get("fusion") or {}
    findings = fusion.get("findings") or []
    cross = fusion.get("cross_checks") or []
    rca = context.get("rca") or {}
    snap = context.get("latest_snapshot") or {}

    hits = [f for f in findings if f.get("status") == "hit"]
    lines = []
    if question:
        lines.append(f"### 针对问题：「{question}」的证据链研判")
    else:
        lines.append("### 1. 核心定界结论（基于代码规则 E1–E8）")

    lines.append(f"- **主故障域**：`{rca.get('fault_domain', '网络正常')}`（综合体验分 `{snap.get('health_score', '-')}` / 100）")
    lines.append(f"- **核心摘要**：{rca.get('summary', '全栈探测正常')}")
    lines.append("")
    lines.append("### 2. 命中异常的实测证据")
    if hits:
        for h in hits:
            lines.append(f"- **`[{h['id']}] {h['label']}`**（{str(h.get('severity','')).upper()}）：`{h['value']}` — {h['detail']}（来源：`{h['source']}`）")
    else:
        lines.append("- 所有 `E1–E8` 维度均处于正常基线内。")

    if cross:
        lines.append("")
        lines.append("### 3. 多源与多探针交叉印证")
        for c in cross:
            lines.append(f"- **{c['pair']}**（`{c['status']}`）：{c['detail']}")

    lines.append("")
    lines.append("### 4. 最小改动修复建议 & Before/After 验证")
    recs = rca.get("recommendations") or ["保存当前状态为 Before 基线，便于后续调优对比。"]
    for i, r in enumerate(recs, 1):
        lines.append(f"{i}. {r}")

    return "\n".join(lines)


def generate_ai_diagnosis(llm_cfg: Dict[str, Any], context: Dict[str, Any], question: str = "") -> Dict[str, Any]:
    """One-shot AI diagnosis (LLM when enabled & keyed, else grounded expert fallback)."""
    api_key = (llm_cfg.get("api_key") or "").strip()
    base_url = (llm_cfg.get("base_url") or "https://token-plan.maas.qianwenaiapi.com/compatible-mode/v1").rstrip("/")
    model = (llm_cfg.get("model") or "qwen3.8-flash").strip()

    if not llm_cfg.get("enabled") or not api_key:
        return {"mode": "heuristic", "model": "olav-rules-engine", "report_md": _heuristic_report(context, question)}

    q_part = f"用户提问：{question}\n\n" if question else "请生成一份结构化排障诊断报告：\n\n"
    user_msg = q_part + "实测上下文（含 E1..E8 证据与 5 层漏斗）：\n```json\n" + json.dumps(context, ensure_ascii=False)[:14000] + "\n```"
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ],
    }
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=35.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"]
            return {"mode": "llm", "model": model, "report_md": content}
    except Exception as exc:
        fb = _heuristic_report(context, question)
        return {"mode": "heuristic_fallback", "model": f"{model} (fallback)", "report_md": f"> ⚠️ LLM 接口暂不可用（`{exc}`），已切换为确定性规则研判：\n\n{fb}"}


def stream_ai_chat(llm_cfg: Dict[str, Any], context: Dict[str, Any], messages: List[Dict[str, str]]) -> Generator[str, None, None]:
    """Stream SSE text chunks for interactive multi-turn AI Ops Copilot."""
    api_key = (llm_cfg.get("api_key") or "").strip()
    base_url = (llm_cfg.get("base_url") or "https://token-plan.maas.qianwenaiapi.com/compatible-mode/v1").rstrip("/")
    model = (llm_cfg.get("model") or "qwen3.8-flash").strip()
    last_q = messages[-1]["content"] if messages else ""

    if not llm_cfg.get("enabled") or not api_key:
        text = _heuristic_report(context, last_q)
        for line in text.splitlines(True):
            yield line
        return

    sys_ctx = SYSTEM_PROMPT + "\n\n当前实时网络证据上下文：\n```json\n" + json.dumps(context, ensure_ascii=False)[:12000] + "\n```"
    chat_msgs = [{"role": "system", "content": sys_ctx}] + messages[-8:]
    body = {"model": model, "temperature": 0.25, "stream": True, "messages": chat_msgs}
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45.0) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    chunk = json.loads(payload)
                    delta = chunk["choices"][0].get("delta", {}).get("content", "")
                    if delta:
                        yield delta
                except Exception:
                    continue
    except Exception as exc:
        yield f"> ⚠️ LLM 流式请求失败（`{exc}`），自动切换确定性证据链研判：\n\n"
        yield _heuristic_report(context, last_q)
