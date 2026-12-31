"""参数脱敏失败即拒绝执行工具调用（fail-closed）。

背景：五批打磨遗留——参数脱敏失败时，工具调用仍以**原始参数**执行，且不记 error_code
（参数虽没写进日志，但原样执行不对）。

本用例锁定三条：
1. 脱敏失败 → 这一次工具调用**不执行**（工具函数根本不被调用）；
2. 明确记录 error_code="redaction_failed"（与既有错误码风格一致）；
3. 原始参数不进入记录、证据、工具消息或任何返回值。

全部离线（零网络）。
"""

from __future__ import annotations

import json

from lib import agent_runtime, mcp_tools
from tests.agent_eval.scripted_gateway import make_scripted_runtime, text, tool_call

RAW_SECRET = "sk-fake-raw-secret-should-not-leak"  # 假值：只用于断言「不外泄」


def _call(name: str = "list_tasks", arguments: dict | None = None) -> dict:
    return {
        "id": "call-1",
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments or {}, ensure_ascii=False)},
    }


def test_redaction_failure_refuses_execution_and_records_error_code(tmp_path, monkeypatch):
    rt, _gw, _store = make_scripted_runtime(tmp_path / "redact", [])

    def _boom(_value: object) -> object:
        raise RuntimeError("redact backend unavailable")

    monkeypatch.setattr(agent_runtime, "_sanitize_result", _boom)

    executed: list = []

    def _spy(*args, **kwargs):
        executed.append(args)
        raise AssertionError("脱敏失败时不得执行工具调用")

    monkeypatch.setattr(mcp_tools, "call_tool", _spy)

    record, tool_message, refs, has_unknown, evidence = rt._run_tool_call(
        _call("get_task", {"task_id": RAW_SECRET}),
        {"get_task"},
        rt.tool_context(),
    )

    assert executed == [], "脱敏失败时工具调用必须被拒绝，不得执行"
    assert record["ok"] is False
    assert "脱敏失败" in record["error"]
    assert record["arguments"] == {}, "原始参数不得留在调用记录里"
    assert evidence["ok"] is False
    assert evidence["error_code"] == "redaction_failed"
    assert evidence["arguments"] == {}
    assert evidence["result"] is None
    assert refs == [] and has_unknown is False

    dumped = json.dumps([record, evidence, tool_message], ensure_ascii=False, default=str)
    assert RAW_SECRET not in dumped, "原始参数不得进入记录 / 证据 / 工具消息"
    payload = json.loads(tool_message["content"])
    assert payload["error"]["code"] == "redaction_failed"
    assert "不要编造" in payload["error"]["hint"]


def test_redaction_failure_is_visible_in_chat_payload(tmp_path, monkeypatch):
    """黑盒口径：这一轮的工具调用失败并如实记录，模型拿到的是明确的失败码。"""
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "chat",
        [tool_call("list_tasks", {"limit": 5}), text("已完成查询。")],
    )

    def _boom(_value: object) -> object:
        raise RuntimeError("redact backend unavailable")

    monkeypatch.setattr(agent_runtime, "_sanitize_result", _boom)

    executed: list = []
    original = mcp_tools.call_tool

    def _spy(ctx, name, arguments=None):
        executed.append(name)
        return original(ctx, name, arguments)

    monkeypatch.setattr(mcp_tools, "call_tool", _spy)

    res = rt.chat("", "现在有哪些扫描任务？")
    assert executed == [], "脱敏失败时不得执行工具调用"
    assert res["tool_calls"], res
    first = res["tool_calls"][0]
    assert first["ok"] is False
    assert "脱敏失败" in first["error"]
    assert first["arguments"] == {}
    assert RAW_SECRET not in json.dumps(res, ensure_ascii=False, default=str)


def test_normal_path_still_executes_after_successful_redaction(tmp_path):
    """对照：脱敏成功时工具照常执行（本次改动不影响正常路径）。"""
    rt, _gw, _store = make_scripted_runtime(tmp_path / "ok", [])
    record, _msg, _refs, _unknown, evidence = rt._run_tool_call(
        _call("list_tasks", {"limit": 5}),
        {"list_tasks"},
        rt.tool_context(),
    )
    assert record["ok"] is True
    assert evidence["ok"] is True
    assert record["arguments"] == {"limit": 5}
