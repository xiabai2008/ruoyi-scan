"""v2.9 内置 Agent（枚依助手）API：状态与对话。

边界：
- 不接收凭据字段（递归检查，只回显键名，不回显值）；
- 判定与排序全部由引擎/确定性规划器给出（经共享工具层 lib/mcp_tools）；
- AI 未启用或未配置时：`/api/agent/status` 返回「未启用（可选）」态，
  `/api/agent/chat` 返回 409，且不会 import 任何 `lib.ai_*`、不发请求。
"""

from __future__ import annotations

import json
import queue
import re
import threading
from typing import Any, Dict, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse

from lib import mcp_tools
from lib.agent_runtime import chunk_stream_text, message_length_error

router = APIRouter(tags=["枚依助手（内置 Agent，可选）"])

_ALLOWED_FIELDS = {"session_id", "message", "confirm_token"}
_SSE_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _runtime_of(request: Request) -> Optional[Any]:
    return getattr(request.app.state, "agent_runtime", None)


def _bad_request(error: str, detail: str) -> JSONResponse:
    return JSONResponse(status_code=400, content={"error": error, "detail": detail})


def _sse(event: str, data: Dict[str, Any]) -> str:
    """编码一个 SSE 事件帧（event 名 + JSON 数据 + 空行结束）。"""
    return "event: %s\ndata: %s\n\n" % (event, json.dumps(data, ensure_ascii=False, default=str))


def _agent_error_response(result: Dict[str, Any], status_code: int = 400) -> JSONResponse:
    """把 status=error 的业务结果转成 HTTP 错误响应（同步接口与流式预检共用同一构造）。"""
    out = dict(result)
    out["error"] = result.get("error", "invalid_request")
    out["detail"] = result.get("reply", "")
    return JSONResponse(status_code=status_code, content=out)


def _agent_disabled_response(state: Any, reason: Any, hint: Any) -> JSONResponse:
    hint_text = str(hint or "未启用（可选）：AI 未启用或未配置")
    return JSONResponse(
        status_code=409,
        content={
            "error": "agent_disabled",
            "state": str(state or "disabled"),
            "reason": str(reason or ""),
            "hint": hint_text,
            "detail": hint_text,
            "label": "未启用（可选）",
        },
    )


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
            "cancel_gate": {"allow_cancel": False, "allow_targets": []},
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
        return _agent_disabled_response(
            result.get("state", "disabled"),
            result.get("reason", ""),
            result.get("hint", "未启用（可选）：AI 未启用或未配置"),
        )
    if status == "error":
        confirm_errors = {
            "confirmation_rejected",
            "confirmation_expired",
            "confirmation_cancelled",
            "confirmation_invalid",
        }
        code = int(409 if result.get("error") in confirm_errors else 400)
        return _agent_error_response(result, code)
    if status == "stopped" and payload["confirm_token"]:
        # 确认流程的终态（拒绝/取消/过期）仍按确认失败返回 409，便于调用方区分；
        # 意图阶段的闸门拒绝（未带 confirm_token）保持 HTTP 200 业务状态。
        out = dict(result)
        out["error"] = result.get("error", "confirmation_rejected")
        out["detail"] = result.get("reply", "")
        return JSONResponse(status_code=409, content=out)
    return result


def _stream_chat(runtime: Any, payload: Dict[str, str]) -> StreamingResponse:
    """SSE 流式对话：与同步 /agent/chat 共用同一条 runtime.chat 护栏/闸门路径。

    - 工具进度事件（tool_started / tool_result）在工具真实执行时实时发出，只含工具名与状态，
      不含参数、凭据、证据原文或未包裹的工具内容；
    - 所有只读回复（含寒暄/身份/规则问答）一律先由运行时对**完整回复**做声明核验
      （verify_reply_claims），不通过即整体降级为 fallback，绝不会以此生成 delta 分片；
    - done.data 与同步接口成功响应体同形；中途异常发 error 事件并结束（由前端回落同步/降级）；
    - 若预检 readiness 之后、runtime.chat 内部再次判定就绪之前闸门状态变化，流已建立，
      以 HTTP 200 + done.data.status="disabled"（空 reply、无 delta）结束，与同步 409 的差异见文档。
    """

    def generate():
        events: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        end_marker = {"type": "__end__"}
        box: Dict[str, Any] = {}

        def emit(event: Dict[str, Any]) -> None:
            if isinstance(event, dict):
                events.put(dict(event))

        def runner() -> None:
            try:
                box["result"] = runtime.chat(
                    session_id=payload["session_id"],
                    message=payload["message"],
                    confirm_token=payload["confirm_token"],
                    emit=emit,
                )
            except Exception:  # noqa: BLE001 - 内部错误不回显堆栈/路径，改发 error 事件
                box["failed"] = True
            finally:
                events.put(end_marker)

        thread = threading.Thread(target=runner, daemon=True)
        # 首事件立即发出，建立 SSE 流后再跑工具/模型
        yield _sse("start", {"type": "start"})
        thread.start()
        while True:
            event = events.get()
            if event is end_marker:
                break
            event_type = str(event.get("type") or "")
            name = str(event.get("name") or "")
            if not _SSE_TOOL_NAME_RE.match(name):
                name = "unknown"
            if event_type == "tool_started":
                yield _sse("tool_started", {"type": "tool_started", "name": name})
            elif event_type == "tool_result":
                tool_status = "ok" if event.get("status") == "ok" else "error"
                yield _sse("tool_result", {"type": "tool_result", "name": name, "status": tool_status})
        result = box.get("result")
        if not isinstance(result, dict):
            yield _sse(
                "error",
                {
                    "type": "error",
                    "error": "internal_error",
                    "detail": "Agent 处理失败（内部错误详情已隐藏）。",
                },
            )
            return
        for chunk in chunk_stream_text(str(result.get("reply") or "")):
            yield _sse("delta", {"type": "delta", "text": chunk})
        yield _sse("done", {"type": "done", "data": result})

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/agent/chat/stream", summary="枚依助手流式对话（SSE；与同步接口共用同一套护栏与闸门）")
def post_agent_chat_stream(request: Request, body: Optional[dict] = None):
    """SSE 流式对话。请求体、鉴权、凭据拒绝与扫描闸门口径与 POST /api/agent/chat 完全一致。

    预检类错误（400 校验 / 409 agent_disabled / 503 runtime_unavailable）在建立流之前
    以与同步接口相同的 JSON 响应返回；建立流后统一为 HTTP 200 + text/event-stream，
    确认终态（stopped / rejected / expired / cancelled）放在 done.data 中。
    """
    payload, guard = _validate_body(body)
    if guard is not None or payload is None:
        return guard
    runtime = _runtime_of(request)
    if runtime is None:
        return JSONResponse(
            status_code=503,
            content={"error": "agent_unavailable", "detail": "Agent 运行时不可用", "state": "unavailable"},
        )
    # 与同步 /api/agent/chat（runtime.chat 的长度校验先于就绪判定）共用同一阈值与响应体构造
    length_error = message_length_error(payload["session_id"], payload["message"])
    if length_error is not None:
        return _agent_error_response(length_error, 400)
    readiness = runtime.readiness()
    if not readiness.get("available"):
        return _agent_disabled_response(
            readiness.get("state", "disabled"),
            readiness.get("reason", ""),
            readiness.get("hint", "未启用（可选）：AI 未启用或未配置"),
        )
    return _stream_chat(runtime, payload)


__all__ = ["router"]
