"""可选的 LLM 复诊：把本地模型筛出的候选交给 OpenAI 兼容接口的模型做二次判断。

默认不启用；设置以下环境变量后，`adsentry analyze --llm` 会自动调用：
  ADSENTRY_LLM_BASE_URL   例：http://127.0.0.1:11434/v1（Ollama）或 https://api.xxx.com/v1
  ADSENTRY_LLM_API_KEY    API Key（本地 Ollama 可随便填）
  ADSENTRY_LLM_MODEL      模型名，例：qwen2.5:7b / gpt-4o-mini

隐私提示：启用后候选域名列表会发送给你配置的服务方；默认的本地模型分析完全不出本机。
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict, List

_SYSTEM_PROMPT = (
    "你是一名广告与追踪域名审查助手。用户会给出一些从 DNS 日志中筛出的、尚未被规则拦截的可疑域名，"
    "每个域名附带本地模型的评分和理由。请结合域名的命名习惯、常见广告/追踪服务商命名规则，"
    "判断它是否更像广告/追踪域名。只输出 JSON 数组，每个元素形如 "
    '{"hostname": "...", "verdict": "ad_tracker" | "likely_legit" | "unknown", "note": "一句中文理由"}，不要输出其他内容。'
)


def configured() -> bool:
    return bool(os.environ.get("ADSENTRY_LLM_BASE_URL") and os.environ.get("ADSENTRY_LLM_MODEL"))


def review(candidates: List[Dict], timeout: float = 60.0) -> Dict[str, Dict]:
    """返回 {hostname: {"verdict": ..., "note": ...}}；配置缺失或调用失败时抛 RuntimeError。"""
    base = os.environ.get("ADSENTRY_LLM_BASE_URL", "").rstrip("/")
    key = os.environ.get("ADSENTRY_LLM_API_KEY", "")
    model = os.environ.get("ADSENTRY_LLM_MODEL", "")
    if not (base and model):
        raise RuntimeError(
            "未配置 LLM：请设置 ADSENTRY_LLM_BASE_URL / ADSENTRY_LLM_API_KEY / ADSENTRY_LLM_MODEL"
        )

    payload = {
        "model": model,
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(
                    [
                        {"hostname": c["hostname"], "score": c["score"], "hits": c["hits"], "reasons": c["reasons"]}
                        for c in candidates
                    ],
                    ensure_ascii=False,
                ),
            },
        ],
    }
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise RuntimeError(f"LLM 接口调用失败：{exc}") from exc

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("LLM 返回格式异常") from exc

    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", content.strip())
    try:
        items = json.loads(text)
    except ValueError:
        m = re.search(r"\[[\s\S]*\]", text)
        if not m:
            raise RuntimeError("LLM 返回内容不是合法 JSON")
        items = json.loads(m.group(0))

    result: Dict[str, Dict] = {}
    for item in items:
        if isinstance(item, dict) and item.get("hostname"):
            result[str(item["hostname"])] = {
                "verdict": str(item.get("verdict", "unknown")),
                "note": str(item.get("note", "")),
            }
    return result