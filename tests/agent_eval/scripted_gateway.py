"""离线脚本化假网关（tests/agent_eval 专用，不发起任何网络请求）。

用来把真实 DeepSeek 实测暴露的两个缺陷（同会话追问不重新调工具、只读回复复述授权提醒）
在无网络条件下稳定复现，并验证第一批护栏纠偏后的行为。
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.storage import Storage
from lib.agent_runtime import AgentRuntime

TASK_ID = "eval-task-1"
TASK_ID_2 = "eval-task-2"
ALLOWED = "http://127.0.0.1:18080/"

ROWS_TASK1 = [
    {
        "kind": "info",
        "name": "任意文件读取",
        "status": "UNKNOWN",
        "severity": "high",
        "url": "http://127.0.0.1:18080/common/download?token=secret123",
        "evidence": "未登录被拒 password=hunter2",
        "unknown_reason": "auth_wall",
        "extra": {},
    },
    {
        "kind": "vuln",
        "name": "Swagger 未授权",
        "status": "CONFIRMED",
        "severity": "high",
        "url": "http://127.0.0.1:18080/v3/api-docs",
        "evidence": "返回接口列表",
        "fix": "关闭未授权访问",
        "extra": {},
    },
]

ROWS_TASK2 = [
    {
        "kind": "info",
        "name": "登录页",
        "status": "SAFE",
        "severity": "low",
        "url": "http://127.0.0.1:18080/login",
        "evidence": "已鉴权",
        "extra": {},
    }
]


@dataclass
class ScriptedResult:
    """与 GatewayResult 对齐的最小响应对象。"""

    ok: bool = True
    content: str = ""
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    error: str = ""
    usage: Dict[str, Any] = field(
        default_factory=lambda: {"calls": 1, "input_tokens": 10, "output_tokens": 5, "estimated_cost": 0}
    )


Handler = Callable[[List[Dict[str, Any]], Optional[Any]], ScriptedResult]


def text(content: str) -> ScriptedResult:
    return ScriptedResult(ok=True, content=content)


def tool_call(name: str, arguments: Optional[Dict[str, Any]] = None, call_id: str = "call_1") -> ScriptedResult:
    return ScriptedResult(
        ok=True,
        content="",
        tool_calls=[
            {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments or {}, ensure_ascii=False)},
            }
        ],
    )


def failure(error: str = "server_error") -> ScriptedResult:
    return ScriptedResult(ok=False, error=error)


class ScriptedGateway:
    """按脚本逐次返回响应的假网关；记录每次调用（含 tool_choice 与消息快照）。"""

    def __init__(self, responses: List[Any]) -> None:
        self._responses = list(responses)
        self.calls: List[Dict[str, Any]] = []

    @property
    def call_count(self) -> int:
        return len(self.calls)

    def complete(
        self,
        messages: List[Dict[str, Any]],
        *,
        feature: str = "",
        prompt_version: str = "",
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        use_cache: bool = True,
        **kwargs: Any,
    ) -> ScriptedResult:
        self.calls.append(
            {
                "messages": copy.deepcopy(messages),
                "feature": feature,
                "prompt_version": prompt_version,
                "tools": copy.deepcopy(tools) if tools is not None else None,
                "tool_choice": tool_choice,
                "use_cache": use_cache,
                "extra": dict(kwargs),
            }
        )
        if not self._responses:
            raise AssertionError("脚本化模型响应已用尽：运行时发起了未预期的额外模型调用")
        response = self._responses.pop(0)
        if callable(response):
            return response(messages, tool_choice)
        return response


def clean_env(tmp_path: Path) -> Dict[str, str]:
    """构造「AI 已就绪」环境（仅本地回环占位地址，实际不发起网络请求）。"""
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update(
        {
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "RUOYI_AI_ENABLED": "1",
            "RUOYI_AI_BASE_URL": "http://127.0.0.1:9/v1",
            "RUOYI_AI_MODEL": "scripted-model",
            "RUOYI_AI_BUDGET_TOKENS": "200000",
            "RUOYI_AI_MAX_CALLS": "40",
        }
    )
    return env


def seed_store(tmp_path: Path) -> Storage:
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = Storage(str(tmp_path / "tasks.db"))
    store.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": ALLOWED,
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.0,
            "duration": 1.0,
            "request_count": 9,
            "result_count": 2,
            "confirmed_count": 1,
            "unknown_count": 1,
            "safe_count": 0,
        },
    )
    store.save_results(TASK_ID, list(ROWS_TASK1))
    store.save_task(
        TASK_ID_2,
        {
            "task_id": TASK_ID_2,
            "status": "done",
            "target": ALLOWED,
            "mode": "u",
            "started_at": 1.0,
            "finished_at": 2.0,
            "duration": 1.0,
            "request_count": 3,
            "result_count": 1,
            "confirmed_count": 0,
            "unknown_count": 0,
            "safe_count": 1,
        },
    )
    store.save_results(TASK_ID_2, list(ROWS_TASK2))
    return store


def make_scripted_runtime(
    tmp_path: Path, responses: List[Any], **kwargs: Any
) -> Tuple[AgentRuntime, ScriptedGateway, Storage]:
    """构造接入脚本化假网关的 AgentRuntime（全程零网络）。"""
    store = seed_store(tmp_path)
    env = clean_env(tmp_path)
    rt = AgentRuntime(store, environ=env, home=str(tmp_path), cwd=str(tmp_path), **kwargs)
    gateway = ScriptedGateway(responses)

    class _Factory:
        @classmethod
        def from_config(cls, config: Any, task_id: str = "", feature: str = "") -> ScriptedGateway:
            return gateway

    runtime_stub = SimpleNamespace(status="ready", enabled=True, reason="", config=None, gateway_cls=_Factory)
    rt._resolve_runtime = lambda: runtime_stub  # type: ignore[method-assign]
    return rt, gateway, store


__all__ = [
    "ALLOWED",
    "ROWS_TASK1",
    "ROWS_TASK2",
    "TASK_ID",
    "TASK_ID_2",
    "ScriptedGateway",
    "ScriptedResult",
    "clean_env",
    "failure",
    "make_scripted_runtime",
    "seed_store",
    "text",
    "tool_call",
]
