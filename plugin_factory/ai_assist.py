"""可选 AI 辅助（只做结构化建议，不决定判定；不可用时明确降级）。

约束：
- 本原型只从环境变量启用 AI（RUOYI_AI_BASE_URL / RUOYI_AI_API_KEY / RUOYI_AI_MODEL），
  不读取任何 key 文件（尤其不读取仓库历史遗留的密钥文件）。
- AI 输出必须通过 schema 校验，并交给确定性模板渲染 + 契约校验；AI 不能直接生成
  lab_case 真值，也不能决定 CONFIRMED。
- 调用失败 / 未配置 / 输出非法 → status 为 unavailable/invalid，由调用方退回模板草稿。
"""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Dict, Optional, Tuple

REQUIRED_AI_KEYS = (
    "id",
    "name",
    "cve",
    "framework",
    "severity",
    "category",
    "description",
    "fix",
    "probe",
    "validation",
)


def ai_status() -> Dict[str, Any]:
    base_url = os.environ.get("RUOYI_AI_BASE_URL", "").strip()
    api_key = os.environ.get("RUOYI_AI_API_KEY", "").strip()
    model = os.environ.get("RUOYI_AI_MODEL", "").strip()
    if not model:
        return {"available": False, "reason": "not_configured", "detail": "未设置 RUOYI_AI_MODEL"}
    if not base_url and not api_key:
        return {"available": False, "reason": "not_configured", "detail": "未设置 RUOYI_AI_BASE_URL/RUOYI_AI_API_KEY"}
    if not base_url:
        return {
            "available": False,
            "reason": "not_configured",
            "detail": "设置了 RUOYI_AI_API_KEY 但未设置 RUOYI_AI_BASE_URL",
        }
    return {"available": True, "reason": "configured", "base_url": base_url, "model": model}


def _default_post(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
    import requests

    resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    raw = (text or "").strip()
    fence = chr(96) * 3
    if raw.startswith(fence):
        lines = raw.splitlines()
        if lines and lines[0].startswith(fence):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith(fence):
            lines = lines[:-1]
        raw = "\n".join(lines).strip()
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def propose_spec(
    description: str,
    *,
    post: Optional[Callable[[str, Dict[str, str], Dict[str, Any], float], Dict[str, Any]]] = None,
    timeout: float = 20.0,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """向配置的 OpenAI 兼容端点请求结构化 PluginHypothesis。

    返回 (spec_dict_or_none, meta)。无论成功失败都不抛异常到调用方。
    """
    status = ai_status()
    if not status.get("available"):
        return None, {"status": "unavailable", "reason": status.get("reason"), "detail": status.get("detail")}
    base_url = str(status["base_url"]).rstrip("/")
    model = str(status["model"])
    api_key = os.environ.get("RUOYI_AI_API_KEY", "").strip()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    prompt = (
        "你是漏洞插件草稿助手。只输出 JSON 对象，不要 markdown。字段："
        "id,name,cve,framework,severity,category,description,fix,probe,validation。"
        "probe 至少含 endpoint_template/target_user_id/visible_list_path/form_marker/denied_marker；"
        "validation 至少含 surface_account（若无法确定填空）。不要编造 CVE 编号，缺失填 N/A。"
        "不要输出 lab_case；靶场真值必须由人工提供。\n漏洞描述：\n" + description
    )
    transport = post or _default_post
    try:
        body = transport(
            base_url + "/chat/completions",
            headers,
            {"model": model, "temperature": 0, "messages": [{"role": "user", "content": prompt}]},
            timeout,
        )
        content = (((body or {}).get("choices") or [{}])[0].get("message") or {}).get("content", "")
        parsed = _extract_json(str(content))
    except Exception as exc:  # noqa: BLE001 - AI 失败必须静默降级
        return None, {"status": "unavailable", "reason": "call_failed", "detail": type(exc).__name__}
    if not parsed:
        return None, {"status": "invalid", "reason": "invalid_json"}
    missing = [key for key in REQUIRED_AI_KEYS if not str(parsed.get(key, "") or "").strip()]
    if missing:
        return None, {"status": "invalid", "reason": "missing_fields", "missing": missing}
    return parsed, {"status": "used", "model": model, "base_url": base_url}
