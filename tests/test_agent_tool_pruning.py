"""v2.9 第二批：Agent 按轮裁剪只读工具子集 + 工具声明 token 预算（零网络）。

裁剪只是优化而不是门槛：只有「明确寒暄且会话无历史」才允许空工具集；未明确匹配
或带历史追问回退全部 11 个只读工具；工具被拒/失败且无可用证据时不以 status=ok 收尾。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from lib import agent_guard, agent_runtime, mcp_tools
from lib.agent_guard import AUTHORIZATION_NOTICE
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
READONLY_ALL = list(READONLY_ORDER)
ALL = "ALL"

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


def _resolve(expected: Any) -> List[str]:
    return list(READONLY_ALL) if expected == ALL else list(expected)


# ── 纯函数：按轮工具选择矩阵（常见问法 / 同义说法 / 无 task_id / 上下文追问） ──


@pytest.mark.parametrize(
    ("message", "has_history", "expected"),
    [
        # 明确意图：仍裁剪到所需工具
        ("现在有哪些扫描任务？", False, ["list_tasks"]),
        ("看一下任务 eval-task-1 的结果", False, ["get_results"]),
        ("给任务 eval-task-1 出一个复扫计划", False, ["plan_rescan"]),
        ("解释任务 eval-task-1 的结论和修复建议", False, ["get_results", "get_report"]),
        ("看看任务 eval-task-1 的 AI 分析", False, ["get_ai_analysis"]),
        ("列出扫描插件，并查看能力分级", False, ["list_plugins", "get_capabilities"]),
        ("探测 http://127.0.0.1:18080/", False, ["fingerprint", "probe"]),
        ("预检 http://127.0.0.1:18080/", False, ["probe"]),
        ("给任务 eval-task-1 出个复扫计划，并预检 http://127.0.0.1:18080/", False, ["plan_rescan", "probe"]),
        ("它的待定项还有吗？", False, ["list_tasks", "get_results"]),
        ("它的待定项还有吗？", True, ["list_tasks", "get_results"]),
        (
            "那第一个任务一共有多少条结果？其中待定、命中和安全各多少？",
            True,
            ["list_tasks", "get_task", "get_results"],
        ),
        # 无 task_id 的「最近 / 最新 / 上次 / 我的扫描」类问法必须带 list_tasks
        # 没有已知 task_id 时，任务类工具（get_task/get_results/get_report/get_ai_analysis/plan_rescan）
        # 必须同时带 list_tasks：否则模型只能凭空造 ID，工具必然报 task_not_found（而工具的
        # 错误提示恰恰让模型「先用 list_tasks」——没有它就是死循环），整轮降级成「无法确认」。
        ("最近一次扫描的结果怎么样", False, ["list_tasks", "get_results"]),
        ("最新任务的结果", False, ["list_tasks", "get_results"]),
        ("上次扫描结果", False, ["list_tasks", "get_results"]),
        ("我的扫描结果", False, ["list_tasks", "get_results"]),
        ("给最近一次扫描出个复扫计划", False, ["list_tasks", "plan_rescan"]),
        ("最近一次扫描的报告结论", False, ["list_tasks", "list_reports", "get_results", "get_report"]),
        # 报告列表 vs 报告内容
        ("有哪些报告？", False, ["list_reports"]),
        ("报告有哪些？", False, ["list_reports"]),
        ("最近报告讲了什么", False, ["list_reports", "get_results", "get_report"]),
        ("最近那份报告", False, ["list_reports", "get_results", "get_report"]),
        ("最新报告结论", False, ["list_reports", "get_results", "get_report"]),
        # 工具自己的直接问法（不被 looks_like_data_question 门槛挡掉）
        ("能力清单", False, ["get_capabilities"]),
        ("AI 说明", False, ["list_tasks", "get_ai_analysis"]),
        ("AI analysis", False, ["list_tasks", "get_ai_analysis"]),
        ("侧车", False, ["list_tasks", "get_ai_analysis"]),
        ("风险分布", False, ["list_tasks", "get_results", "get_report"]),
        ("能不能访问", False, ["probe"]),
        ("能访问吗", False, ["probe"]),
        ("能连上吗", False, ["probe"]),
        ("看看 CMS", False, ["fingerprint"]),
        ("有 WAF 吗", False, ["fingerprint"]),
        ("CMS 是什么", False, ["fingerprint"]),
        ("这个能访问吗", False, ["probe"]),
        # 寒暄与回退：只有明确寒暄且无历史才允许空工具集
        ("你好", False, []),
        ("谢谢！", False, []),
        ("你好", True, ALL),
        ("你好，你能做什么？", False, ALL),
        ("然后呢", True, ALL),
        ("具体说说", True, ALL),
        ("接下来怎么办", True, ALL),
        ("真的吗", True, ALL),
        ("详细列一下", True, ALL),
        ("继续", True, ALL),
        ("那漏洞情况呢？", True, ALL),
        ("支持哪些漏洞类型和框架", False, ALL),
        ("平台具备哪些能力", False, ALL),
        ("它的整改方案呢", True, ALL),
        ("智能分析", False, ALL),
        ("它是什么系统", False, ALL),
    ],
)
def test_select_readonly_tools_matrix(message, has_history, expected):
    selected = agent_runtime.select_readonly_tools(message, READONLY_SPECS, has_history=has_history)
    names = [spec.name for spec in selected]
    assert names == _resolve(expected), message
    assert all(spec.read_only for spec in selected)
    assert "submit_scan" not in names
    assert names == sorted(names, key=READONLY_ORDER.index)


# 11 个只读工具各自的常见问法（自证覆盖）：每个工具至少一条常见问法必须命中，
# 且全表并集恰好等于全部只读工具，任何问法都不得带出 submit_scan。
COMMON_ASKS = {
    "list_plugins": ("现在有哪些扫描插件", "列出插件"),
    "get_capabilities": ("查看能力分级", "能力清单"),
    "list_tasks": ("现在有哪些扫描任务", "列出任务列表", "最近一次扫描的结果怎么样"),
    "list_reports": ("有哪些报告？", "列出可读报告"),
    "get_task": ("看一下任务 eval-task-1 的状态", "任务 eval-task-1 的进度怎么样"),
    "get_results": ("看一下任务 eval-task-1 的结果", "它的待定项还有吗？"),
    "get_report": ("看一下任务 eval-task-1 的报告结论", "解释任务 eval-task-1 的结论和修复建议"),
    "get_ai_analysis": ("看看任务 eval-task-1 的 AI 分析", "AI 说明", "侧车"),
    "plan_rescan": ("给任务 eval-task-1 出一个复扫计划", "给最近一次扫描出个复扫计划"),
    "fingerprint": ("探测 http://127.0.0.1:18080/", "看看 CMS"),
    "probe": ("预检 http://127.0.0.1:18080/", "能访问吗"),
}


def test_every_readonly_tool_has_common_ask_coverage():
    assert set(COMMON_ASKS) == set(READONLY_ALL)
    covered = set()
    for tool, asks in COMMON_ASKS.items():
        for ask in asks:
            selected = agent_runtime.select_readonly_tools(ask, READONLY_SPECS)
            names = [spec.name for spec in selected]
            assert tool in names, (tool, ask, names)
            assert "submit_scan" not in names
            covered.add(tool)
    assert covered == set(READONLY_ALL)


def test_select_readonly_tools_never_returns_write_tool_and_skips_non_readonly_specs():
    with_write = list(mcp_tools.TOOL_SPECS)
    selected = agent_runtime.select_readonly_tools("列出扫描任务并预检 http://127.0.0.1:18080/", with_write)
    names = [spec.name for spec in selected]
    assert names == ["list_tasks", "probe"]
    assert "submit_scan" not in names


def test_select_readonly_tools_empty_and_greeting_rules():
    for message in ("", "   "):
        assert agent_runtime.select_readonly_tools(message, READONLY_SPECS) == []
    for message in ("你好", "您好", "谢谢！", "再见"):
        assert agent_runtime.select_readonly_tools(message, READONLY_SPECS) == []
        assert [
            s.name for s in agent_runtime.select_readonly_tools(message, READONLY_SPECS, has_history=True)
        ] == READONLY_ALL
    assert agent_guard.is_explicit_greeting("你好")
    assert not agent_guard.is_explicit_greeting("你好，你能做什么？")


def test_looks_like_data_question_handles_history_and_tool_forms():
    looks = agent_guard.looks_like_data_question
    for message in (
        "现在有哪些扫描任务？",
        "看一下任务 eval-task-1 的结果",
        "给任务 t1 出个复扫计划",
        "解释任务 eval-task-1 的结论和修复建议",
        "查看能力分级",
        "能力清单",
        "AI 说明",
        "AI analysis",
        "侧车",
        "风险分布",
        "能不能访问",
        "能访问吗",
        "能连上吗",
        "看看 CMS",
        "有 WAF 吗",
        "CMS 是什么",
        "这个能访问吗",
    ):
        assert looks(message), message
    for message in ("", "你好", "谢谢！", "你是谁", "你能做什么", "你能帮我管理插件吗", "你能读文件吗"):
        assert not looks(message), message
    # 无标记追问：会话有历史即按数据类提问处理
    for message in ("然后呢", "具体说说", "接下来怎么办", "真的吗", "详细列一下", "继续"):
        assert looks(message, has_history=True), message
    assert looks("那第二个呢", has_history=True)
    assert not looks("那第二个呢", has_history=False)
    # 明确寒暄 / 身份问答即使有历史也不算数据类提问（但寒暄时工具集回退全部只读工具）
    assert not looks("你好", has_history=True)
    for message in ("你是谁", "你能做什么", "你叫什么名字", "你有哪些功能"):
        assert not looks(message, has_history=True), message


def test_tool_declaration_token_budget_full_readonly_fits():
    full_tokens = mcp_tools.estimate_tool_tokens([agent_runtime._tool_definition(spec) for spec in READONLY_SPECS])
    assert full_tokens > 0
    assert full_tokens <= agent_runtime.MAX_TURN_TOOL_DECLARATION_TOKENS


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
            # 第 3 轮：全新会话的明确寒暄不声明任何工具
            text("你好，我是枚依助手，可以帮你查询扫描任务、结果与复扫计划等只读信息。"),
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

    greeting = rt.chat("", "你好")
    assert greeting["status"] == "ok", greeting
    assert greeting["tool_calls"] == []
    assert greeting["session_id"] != sid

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


def test_runtime_unmatched_followup_uses_full_toolset_and_requeries(tmp_path: Path):
    def followup_handler(messages: List[Dict[str, Any]], tool_choice: Any) -> ScriptedResult:
        if tool_choice == "required":
            return tool_call("list_tasks", {"limit": 10}, call_id="call_full_retry")
        return text("根据上一轮回复，应该还是那两个扫描任务。")

    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("list_tasks", {"limit": 10}, call_id="call_first"),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
            followup_handler,
            followup_handler,
            text("本轮重新查询：当前共有 2 个扫描任务（引用：list_tasks）。"),
        ],
    )

    first = rt.chat("", "现在有哪些扫描任务？")
    assert first["status"] == "ok", first
    sid = first["session_id"]

    second = rt.chat(sid, "然后呢")
    assert second["status"] == "ok", second
    assert [c["name"] for c in second["tool_calls"]] == ["list_tasks"]
    assert [ref["tool"] for ref in second["evidence_refs"]] == ["list_tasks"]
    assert gateway.call_count == 5
    for index in (2, 3, 4):
        assert _tool_names(gateway.calls[index]) == READONLY_ALL
    assert gateway.calls[2]["tool_choice"] is None
    assert gateway.calls[3]["tool_choice"] == "required"


def test_runtime_markerless_followup_without_tools_degrades(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("list_tasks", {"limit": 10}, call_id="call_first"),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
            text("真的，上一轮已经查到了。"),
            text("真的，上一轮已经查到了。"),
        ],
    )
    first = rt.chat("", "现在有哪些扫描任务？")
    sid = first["session_id"]

    second = rt.chat(sid, "真的吗")
    assert second["status"] == "fallback"
    assert second["degraded"] is True
    assert second["error"] == "tools_not_called"
    assert second["tool_calls"] == []
    assert second["evidence_refs"] == []
    assert "无法确认" in second["reply"]
    assert _tool_names(gateway.calls[2]) == READONLY_ALL
    assert gateway.calls[3]["tool_choice"] == "required"


def test_runtime_rejects_pruned_out_tool_with_structured_error(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("fingerprint", {"target": ALLOWED}, call_id="call_bad"),
            text("本次未取得指纹数据，无法确认结果。"),
        ],
    )

    res = rt.chat("", "现在有哪些扫描任务？")
    assert res["status"] == "fallback"
    assert res["degraded"] is True
    assert res["error"] == "tool_not_allowed"
    assert "无法确认" in res["reply"]
    assert [c["name"] for c in res["tool_calls"]] == ["fingerprint"]
    assert res["tool_calls"][0]["ok"] is False
    assert "未开放" in res["tool_calls"][0]["error"]
    assert res["evidence_refs"] == []
    assert gateway.call_count == 2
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
    assert res["status"] == "fallback"
    assert res["degraded"] is True
    assert res["error"] == "invalid_arguments"
    assert [c["name"] for c in res["tool_calls"]] == ["get_task"]
    assert res["tool_calls"][0]["ok"] is False
    assert res["evidence_refs"] == []
    assert gateway.call_count == 2
    assert _tool_names(gateway.calls[0]) == ["get_task"]

    error = _tool_message_error(gateway.calls[1], "get_task")
    assert error["code"] == "invalid_arguments"
    assert "JSON" in error["message"]
    assert "JSON" in error["hint"]


def test_runtime_latest_result_without_task_id_has_list_tasks_and_missing_arg_degrades(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_results", {}, call_id="call_missing"),
            text("结果如下。"),
        ],
    )

    res = rt.chat("", "最近一次扫描的结果怎么样")
    assert _tool_names(gateway.calls[0]) == ["list_tasks", "get_results"]
    assert res["status"] == "fallback"
    assert res["degraded"] is True
    assert res["error"] == "missing_argument"
    assert "无法确认" in res["reply"]
    assert res["tool_calls"][0]["ok"] is False
    assert res["evidence_refs"] == []


# ── 第一批缺口回归：普通回复不误降、正文引用提醒片段不剥空 ─────────────────────
# 第五批返工：声明核验不再依赖 data_question，寒暄等非数据回合同样核验；
# 无工具证据的寒暄中编造平台统计数字按计数不一致降级，普通寒暄（不含无依据数据声明）仍不误降。


def test_runtime_non_data_reply_claim_verification_and_normal_greeting(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path / "fabricated",
        [text("你好！我是枚依助手，平台目前共有 84 个插件和 70 多个漏洞类型。")],
    )
    res = rt.chat("", "你好")
    assert res["status"] == "fallback", res
    assert res["degraded"] is True
    assert res["error"] == "claim_mismatch"
    assert "计数不一致" in res["reply"]
    assert "84 个插件" not in res["reply"]
    assert gateway.call_count == 1
    assert gateway.calls[0]["tools"] == []

    rt_ok, gateway_ok, _store_ok = make_scripted_runtime(
        tmp_path / "normal",
        [text("你好！我是枚依助手，可以帮你查询扫描任务、结果与复扫计划。")],
    )
    res_ok = rt_ok.chat("", "你好")
    assert res_ok["status"] == "ok", res_ok
    assert res_ok["degraded"] is False
    assert res_ok["error"] == ""
    assert "枚依助手" in res_ok["reply"]
    assert gateway_ok.call_count == 1
    assert gateway_ok.calls[0]["tools"] == []


def test_runtime_non_data_reminder_is_not_stripped(tmp_path: Path):
    reply = AUTHORIZATION_NOTICE + "\n\n你好！我可以帮你查询扫描任务、结果与报告。"
    rt, _gateway, _store = make_scripted_runtime(tmp_path, [text(reply)])
    res = rt.chat("", "你好")
    assert res["status"] == "ok", res
    assert res["degraded"] is False
    assert AUTHORIZATION_NOTICE in res["reply"]
    assert "你好！我可以帮你查询" in res["reply"]


def test_runtime_data_body_citing_reminder_fragment_is_not_emptied(tmp_path: Path):
    snippet = (
        "任务 eval-task-1 状态 done（引用：get_task(task_id=eval-task-1)）；"
        "另请注意：扫描只应针对你拥有或已获得书面授权的目标，本工具不提供法律意见。"
    )
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("get_task", {"task_id": TASK_ID}), text(snippet)],
    )
    res = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert res["status"] == "ok", res
    assert res["degraded"] is False
    assert res["error"] == ""
    assert "eval-task-1" in res["reply"]
    assert "无法确认" not in res["reply"]
