"""v2.9 内置 Agent（枚依助手）API：状态与对话。

边界：
- 不接收凭据字段（递归检查，只回显键名，不回显值）；
- 判定与排序全部由引擎/确定性规划器给出（经共享工具层 lib/mcp_tools）；
- AI 未启用或未配置时：`/api/agent/status` 返回「未启用（可选）」态，
  `/api/agent/chat` 返回 409，且不会 import 任何 `lib.ai_*`、不发请求。
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from lib import mcp_tools

router = APIRouter(tags=["枚依助手（内置 Agent，可选）"])

_ALLOWED_FIELDS = {"session_id", "message", "confirm_token"}


def _runtime_of(request: Request) -> Optional[Any]:
    return getattr(request.app.state, "agent_runtime", None)


def _bad_request(error: str, detail: str) -> JSONResponse:
    return JSONResponse(status_code=400, content={"error": error, "detail": detail})


def _validate_body(body: Any) -> tuple:
    """返回 (payload, error_response)。先查凭据键，再查未知字段与类型。"""
    if not isinstance(body, dict):
        return None, _bad_request("invalid_request", "body 必须为 JSON 对象")
    # 协议字段本身（session_id / confirm_token）不是凭据；只对协议之外的字段做凭据扫描
    extra_fields = {key: value for key, value in body.items() if key not in _ALLOWED_FIELDS}
    secret_keys = mcp_tools.find_credential_keys(extra_fields)
    if secret_keys:
        return None, _bad_request(
            "credentials_not_accepted",
            "Agent API 不接收凭据字段：%s。请在扫描器侧配置凭据，不要通过对话传递。"
            % ", ".join(sorted(set(secret_keys))),
        )
    unknown = sorted(str(key) for key in body if key not in _ALLOWED_FIELDS)
    if unknown:
        return None, _bad_request("unknown_field", "不支持的字段：%s" % ", ".join(unknown))
    session_id = body.get("session_id", "")
    message = body.get("message", "")
    confirm_token = body.get("confirm_token", "")
    for key, value in (("session_id", session_id), ("message", message), ("confirm_token", confirm_token)):
        if not isinstance(value, str):
            return None, _bad_request("invalid_request", "字段 %s 必须是字符串" % key)
    if not message.strip() and not confirm_token.strip():
        return None, _bad_request("invalid_request", "需要 message 或 confirm_token")
    return {"session_id": session_id, "message": message, "confirm_token": confirm_token}, None


@router.get("/agent/status", summary="枚依助手状态（不联网；未启用时返回未启用态）")
def get_agent_status(request: Request) -> Dict[str, Any]:
    runtime = _runtime_of(request)
    if runtime is None:
        return {
            "feature": "agent",
            "state": "unavailable",
            "available": False,
            "enabled": False,
            "configured": False,
            "reason": "runtime_unavailable",
            "label": "未启用（可选）",
            "hint": "未启用（可选）：Agent 运行时不可用",
            "scan_gate": {"allow_scan": False, "allow_targets": []},
            "tools": [],
        }
    return runtime.status()


@router.post("/agent/chat", summary="枚依助手对话（只读工具 + 授权确认后发起扫描）")
def post_agent_chat(request: Request, body: Optional[dict] = None):
    payload, guard = _validate_body(body)
    if guard is not None or payload is None:
        return guard
    runtime = _runtime_of(request)
    if runtime is None:
        return JSONResponse(
            status_code=503,
            content={"error": "agent_unavailable", "detail": "Agent 运行时不可用", "state": "unavailable"},
        )
    try:
        result = runtime.chat(
            session_id=payload["session_id"],
            message=payload["message"],
            confirm_token=payload["confirm_token"],
        )
    except Exception:  # noqa: BLE001 - 内部错误不得把堆栈/路径回显给前端
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "detail": "Agent 处理失败（内部错误详情已隐藏）。"},
        )
    status = str(result.get("status") or "")
    if status == "disabled":
        return JSONResponse(
            status_code=409,
            content={
                "error": "agent_disabled",
                "state": result.get("state", "disabled"),
                "reason": result.get("reason", ""),
                "hint": result.get("hint", "未启用（可选）：AI 未启用或未配置"),
                "detail": result.get("hint", "未启用（可选）：AI 未启用或未配置"),
                "label": "未启用（可选）",
            },
        )
    if status == "error":
        confirm_errors = {
            "confirmation_rejected",
            "confirmation_expired",
            "confirmation_cancelled",
            "confirmation_invalid",
        }
        code = int(409 if result.get("error") in confirm_errors else 400)
        out = dict(result)
        out["error"] = result.get("error", "invalid_request")
        out["detail"] = result.get("reply", "")
        return JSONResponse(status_code=code, content=out)
    if status == "stopped" and payload["confirm_token"]:
        # 确认流程的终态（拒绝/取消/过期）仍按确认失败返回 409，便于调用方区分；
        # 意图阶段的闸门拒绝（未带 confirm_token）保持 HTTP 200 业务状态。
        out = dict(result)
        out["error"] = result.get("error", "confirmation_rejected")
        out["detail"] = result.get("reply", "")
        return JSONResponse(status_code=409, content=out)
    return result


__all__ = ["router"]
