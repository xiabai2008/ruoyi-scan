"""v2.9 第二批：Agent 按轮裁剪只读工具子集 + 工具声明 token 预算（零网络）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from lib import agent_guard, agent_runtime, mcp_tools
from tests.agent_eval.scripted_gateway import (
    ALLOWED,
    TASK_ID,
    ScriptedResult,
    make_scripted_runtime,
    text,
    tool_call,
)

READONLY_SPECS = [spec for spec in mcp_tools.TOOL_SPECS if spec.read_only]
READONLY_ORDER = [spec.name for spec in READONLY_SPECS]

TURN4_REPLY = "任务 eval-task-1 的结论与修复建议见本轮查询结果（引用：get_results/get_report）。"
FOLLOWUP_REPLY = "本轮重新查询：任务 eval-task-1 的待定项为 1 条（引用：get_results(task_id=eval-task-1)）。"


def _tool_names(call: Dict[str, Any]) -> List[str]:
    return [tool["function"]["name"] for tool in (call.get("tools") or [])]


def _tool_message_error(call: Dict[str, Any], name: str) -> Dict[str, Any]:
    message = next(
        m for m in call["messages"] if isinstance(m, dict) and m.get("role") == "tool" and m.get("name") == name
    )
    payload = json.loads(message["content"])
    assert set(payload) == {"error"}
    error = payload["error"]
    assert set(error) == {"code", "message", "hint"}
    for key in ("code", "message", "hint"):
        assert isinstance(error[key], str) and error[key].strip(), key
    return error


# ── 纯函数：按轮工具选择矩阵 ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("message", "has_history", "expected"),
    [
        ("现在有哪些扫描任务？", False, ["list_tasks"]),
        ("看一下任务 eval-task-1 的结果", False, ["get_results"]),
        ("给任务 eval-task-1 出一个复扫计划", False, ["plan_rescan"]),
        ("解释任务 eval-task-1 的结论和修复建议", False, ["get_results", "get_report"]),
        ("看看任务 eval-task-1 的 AI 分析", False, ["get_ai_analysis"]),
        ("列出扫描插件，并查看能力分级", False, ["list_plugins", "get_capabilities"]),
        ("有哪些报告？", False, ["list_reports"]),
        ("探测 http://127.0.0.1:18080/", False, ["fingerprint", "probe"]),
        ("预检 http://127.0.0.1:18080/", False, ["probe"]),
        ("你好，你能做什么？", False, []),
        ("它的待定项还有吗？", False, []),
        ("它的待定项还有吗？", True, ["get_results"]),
        ("那第一个任务一共有多少条结果？其中待定、命中和安全各多少？", True, ["get_task", "get_results"]),
        ("那漏洞情况呢？", True, ["list_tasks", "get_task", "get_results"]),
        ("给任务 eval-task-1 出个复扫计划，并预检 http://127.0.0.1:18080/", False, ["plan_rescan", "probe"]),
    ],
)
def test_select_readonly_tools_matrix(message, has_history, expected):
    selected = agent_runtime.select_readonly_tools(message, READONLY_SPECS, has_history=has_history)
    names = [spec.name for spec in selected]
    assert names == expected, message
    assert all(spec.read_only for spec in selected)
    assert "submit_scan" not in names
    assert names == sorted(names, key=READONLY_ORDER.index)


def test_select_readonly_tools_never_returns_write_tool_and_skips_non_readonly_specs():
    with_write = list(mcp_tools.TOOL_SPECS)
    selected = agent_runtime.select_readonly_tools("列出扫描任务并预检 http://127.0.0.1:18080/", with_write)
    names = [spec.name for spec in selected]
    assert names == ["list_tasks", "probe"]
    assert "submit_scan" not in names


def test_select_readonly_tools_handles_empty_and_non_data_inputs():
    for message in ("", "   ", "你好", "谢谢！"):
        assert agent_runtime.select_readonly_tools(message, READONLY_SPECS) == []
    assert not agent_guard.looks_like_data_question("你好")


# ── 运行时：每轮只声明所需子集、重试同一子集、全程无 submit_scan ─────────────


def test_runtime_prunes_tool_declarations_per_turn(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            # 第 1 轮：任务列表
            tool_call("list_tasks", {"limit": 10}, call_id="call_list"),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
            # 第 2 轮：同会话追问 → 首次不调工具，tool_choice=required 重试后查询结果
            text("根据上一轮结果，仍是 1 个待定项。"),
            tool_call("get_results", {"task_id": TASK_ID}, call_id="call_retry"),
            text(FOLLOWUP_REPLY),
            # 第 3 轮：寒暄不声明任何工具
            text("我可以帮你查询扫描任务、结果、报告与复扫计划等只读信息。"),
            # 第 4 轮：结论 + 修复建议 → get_results + get_report
            tool_call("get_results", {"task_id": TASK_ID}, call_id="call_results"),
            tool_call("get_report", {"task_id": TASK_ID}, call_id="call_report"),
            text(TURN4_REPLY),
        ],
    )

    first = rt.chat("", "现在有哪些扫描任务？")
    assert first["status"] == "ok", first
    assert [c["name"] for c in first["tool_calls"]] == ["list_tasks"]
    sid = first["session_id"]

    second = rt.chat(sid, "它的待定项还有吗？")
    assert second["status"] == "ok", second
    assert [c["name"] for c in second["tool_calls"]] == ["get_results"]
    assert [ref["tool"] for ref in second["evidence_refs"]] == ["get_results"]

    greeting = rt.chat(sid, "你好，你能做什么？")
    assert greeting["status"] == "ok", greeting
    assert greeting["tool_calls"] == []

    fourth = rt.chat(sid, "解释任务 eval-task-1 的结论和修复建议")
    assert fourth["status"] == "ok", fourth
    assert [c["name"] for c in fourth["tool_calls"]] == ["get_results", "get_report"]
    assert [ref["tool"] for ref in fourth["evidence_refs"]] == ["get_results", "get_report"]

    expected_subsets = [
        ["list_tasks"],
        ["list_tasks"],
        ["get_results"],
        ["get_results"],
        ["get_results"],
        [],
        ["get_results", "get_report"],
        ["get_results", "get_report"],
        ["get_results", "get_report"],
    ]
    assert gateway.call_count == len(expected_subsets)
    full_readonly_tokens = mcp_tools.estimate_tool_tokens(
        [agent_runtime._tool_definition(spec) for spec in READONLY_SPECS]
    )
    for call, expected_names in zip(gateway.calls, expected_subsets):
        assert call["use_cache"] is False
        assert _tool_names(call) == expected_names
        assert "submit_scan" not in expected_names
        tokens = mcp_tools.estimate_tool_tokens(call["tools"] or [])
        assert tokens <= agent_runtime.MAX_TURN_TOOL_DECLARATION_TOKENS
        if expected_names == ["list_tasks"]:
            assert tokens < full_readonly_tokens

    # 同轮 required 重试复用同一份工具声明；寒暄 0 工具
    assert gateway.calls[2]["tool_choice"] is None
    assert gateway.calls[3]["tool_choice"] == "required"
    assert _tool_names(gateway.calls[2]) == _tool_names(gateway.calls[3]) == ["get_results"]
    assert gateway.calls[5]["tools"] == []
    assert gateway.calls[5]["tool_choice"] is None


def test_runtime_rejects_pruned_out_tool_with_structured_error(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("fingerprint", {"target": ALLOWED}, call_id="call_bad"),
            text("本次未取得指纹数据，无法确认结果。"),
        ],
    )

    res = rt.chat("", "现在有哪些扫描任务？")
    assert [c["name"] for c in res["tool_calls"]] == ["fingerprint"]
    assert res["tool_calls"][0]["ok"] is False
    assert "未开放" in res["tool_calls"][0]["error"]
    assert res["evidence_refs"] == []
    assert _tool_names(gateway.calls[0]) == ["list_tasks"]

    error = _tool_message_error(gateway.calls[1], "fingerprint")
    assert error["code"] == "tool_not_allowed"
    assert error["message"] == res["tool_calls"][0]["error"]
    assert "本轮" in error["hint"]


def test_runtime_invalid_tool_arguments_message_has_hint(tmp_path: Path):
    bad_args = ScriptedResult(
        ok=True,
        content="",
        tool_calls=[
            {
                "id": "call_bad_json",
                "type": "function",
                "function": {"name": "get_task", "arguments": "{not-json"},
            }
        ],
    )
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [bad_args, text("工具参数无效，本次未形成结论。")],
    )

    res = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert [c["name"] for c in res["tool_calls"]] == ["get_task"]
    assert res["tool_calls"][0]["ok"] is False
    assert res["evidence_refs"] == []
    assert _tool_names(gateway.calls[0]) == ["get_task"]

    error = _tool_message_error(gateway.calls[1], "get_task")
    assert error["code"] == "invalid_arguments"
    assert "JSON" in error["message"]
    assert "JSON" in error["hint"]
