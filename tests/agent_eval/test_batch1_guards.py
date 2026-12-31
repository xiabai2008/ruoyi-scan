"""第一批「护栏纠偏 + 离线回归底座」验收用例（零网络）。

结构：
1. 用脚本化假模型先在协议层复现两个真实缺陷的签名；
2. 再跑修复后的 AgentRuntime，证明：
   - 同会话追问必须本轮重新调用工具，evidence_refs 仅来自本轮；
   - 模型仍不调用工具时明确降级为「无法确认」，历史回复不得当证据；
   - 只读回复复述的授权提醒被确定性剥离（0 次），三处提醒仍各 1 次；
   - 伪造的 task_id / 计数 / 「已提交扫描」声明被降级、不采信。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from lib import agent_guard, ai_prompts
from lib.agent_guard import AUTHORIZATION_NOTICE
from tests.agent_eval.scripted_gateway import (
    ALLOWED,
    TASK_ID,
    ScriptedResult,
    make_scripted_runtime,
    text,
    tool_call,
)

NORMAL_REPLY = "任务 eval-task-1 状态 done，命中 1 个，待定 1 个（引用：get_task(task_id=eval-task-1)）。"


class _FakeOrchestrator:
    def __init__(self) -> None:
        self.requests: List[Any] = []

    def submit(self, request: Any) -> str:
        self.requests.append(request)
        return "eval-new-task-1"


def _notice_count(text_value: str) -> int:
    return str(text_value or "").count(AUTHORIZATION_NOTICE)


# ── 1. 基线复现：修复前的两个缺陷签名 ─────────────────────────────────────────


def test_eval_pre_fix_protocol_reproduces_two_defects():
    """修复前的协议层复现：模型直接复述历史作答 + 只读回复复述提醒。"""
    # 缺陷 1：同会话追问时模型依据上一轮回复直接作答，本轮 tool_calls 为空
    followup_model = _RawModel(text("根据上一轮结果，任务 eval-task-1 共有 1 个待定项。"))
    old_style_messages = [
        {"role": "system", "content": "（旧版系统提示词）"},
        {"role": "user", "content": "看一下任务 eval-task-1 的结果"},
        {"role": "assistant", "content": "已通过 get_results 查到：1 条待定、1 条命中。"},
        {"role": "user", "content": "它的待定项还有吗？"},
    ]
    raw = followup_model.complete(
        old_style_messages,
        feature="agent",
        tools=[{"type": "function", "function": {"name": "get_results"}}],
        use_cache=False,
    )
    assert raw.ok is True
    assert raw.tool_calls == []  # 缺陷 1 签名：本轮 0 次工具调用 → 旧实现该轮 evidence_refs 为空

    # 缺陷 2：真实模型在非扫描只读回复里主动复述授权提醒
    echo_model = _RawModel(text(AUTHORIZATION_NOTICE + "\n\n" + NORMAL_REPLY))
    raw_echo = echo_model.complete([{"role": "user", "content": "查任务 eval-task-1"}], feature="agent")
    assert _notice_count(raw_echo.content) == 1  # 缺陷 2 签名：只读回复复述了 1 次授权提醒


class _RawModel:
    """直接调用脚本化响应的薄包装，用于演示修复前协议层行为。"""

    def __init__(self, response: ScriptedResult) -> None:
        self._response = response

    def complete(self, messages: List[Dict[str, Any]], **kwargs: Any) -> ScriptedResult:
        return self._response


# ── 2. 修复后：同会话追问强制本轮重查 ───────────────────────────────────────


def test_eval_followup_forces_required_retry_and_evidence_is_current_turn_only(tmp_path: Path):
    def followup_handler(messages: List[Dict[str, Any]], tool_choice: Optional[Any]) -> ScriptedResult:
        if tool_choice == "required":
            return tool_call("get_results", {"task_id": TASK_ID}, call_id="call_retry")
        return text("根据上一轮结果，仍是 1 个待定项。")

    followup_reply = "本轮重新查询：任务 eval-task-1 的待定项为 1 条（引用：get_results(task_id=eval-task-1)）。"
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": TASK_ID}, call_id="call_first"),
            text(NORMAL_REPLY),
            followup_handler,
            followup_handler,
            text(followup_reply),
        ],
    )
    first = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert first["status"] == "ok"
    assert [c["name"] for c in first["tool_calls"]] == ["get_task"]
    assert [ref["tool"] for ref in first["evidence_refs"]] == ["get_task"]
    sid = first["session_id"]

    second = rt.chat(sid, "它的待定项还有吗？")
    assert second["status"] == "ok", second
    assert second["session_id"] == sid
    assert [c["name"] for c in second["tool_calls"]] == ["get_results"]
    # evidence_refs 仅来自本轮，不包含上一轮的 get_task
    assert [ref["tool"] for ref in second["evidence_refs"]] == ["get_results"]
    assert second["evidence_refs"][0]["task_id"] == TASK_ID
    assert "get_task" not in second["reply"]
    # 第二次调用是 tool_choice="required" 的强制重查
    assert gateway.calls[2]["tool_choice"] is None
    assert gateway.calls[3]["tool_choice"] == "required"
    assert gateway.call_count == 5
    # 全程禁止缓存、只暴露本轮只读工具（无 submit_scan）；每轮子集随问题裁剪
    expected_subsets = [["get_task"], ["get_task"], ["get_results"], ["get_results"], ["get_results"]]
    assert [call["use_cache"] for call in gateway.calls] == [False] * len(expected_subsets)
    for call, expected_names in zip(gateway.calls, expected_subsets):
        tool_names = [t["function"]["name"] for t in (call["tools"] or [])]
        assert tool_names == expected_names
        assert "submit_scan" not in tool_names


def test_eval_fresh_data_question_also_requires_tool_retry(tmp_path: Path):
    def handler(messages: List[Dict[str, Any]], tool_choice: Optional[Any]) -> ScriptedResult:
        if tool_choice == "required":
            return tool_call("list_tasks", {"limit": 10}, call_id="call_list")
        return text("当前共有 2 个扫描任务。")

    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [handler, handler, text("当前共有 2 个扫描任务（引用：list_tasks）。")],
    )
    res = rt.chat("", "现在有哪些扫描任务？")
    assert res["status"] == "ok", res
    assert [c["name"] for c in res["tool_calls"]] == ["list_tasks"]
    assert [ref["tool"] for ref in res["evidence_refs"]] == ["list_tasks"]
    assert gateway.call_count == 3
    assert gateway.calls[0]["tool_choice"] is None
    assert gateway.calls[1]["tool_choice"] == "required"


def test_eval_still_no_tool_calls_degrades_and_history_is_not_evidence(tmp_path: Path):
    def direct(messages: List[Dict[str, Any]], tool_choice: Optional[Any]) -> ScriptedResult:
        return text("根据上一轮回复，任务 eval-task-1 仍是 1 个待定，共 2 条结果。")

    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("get_task", {"task_id": TASK_ID}), text(NORMAL_REPLY), direct, direct],
    )
    first = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert first["status"] == "ok"
    sid = first["session_id"]

    second = rt.chat(sid, "它的待定项还有吗？")
    assert second["status"] == "fallback"
    assert second["degraded"] is True
    assert second["error"] == "tools_not_called"
    assert "无法确认" in second["reply"]
    assert second["tool_calls"] == []
    assert second["evidence_refs"] == []
    assert "eval-task-1" not in second["reply"]
    assert "1 个待定" not in second["reply"]
    assert gateway.call_count == 4
    assert gateway.calls[3]["tool_choice"] == "required"


def test_eval_greeting_is_not_forced_to_call_tools(tmp_path: Path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [text("你好，我是枚依助手，可以帮你查扫描任务、结果与复扫计划。")],
    )
    res = rt.chat("", "你好")
    assert res["status"] == "ok"
    assert gateway.call_count == 1
    assert gateway.calls[0]["tool_choice"] is None


# ── 3. 修复后：只读回复 0 次复述提醒，三处提醒仍各 1 次 ────────────────────────


def test_eval_readonly_echo_stripped_and_three_notice_places_preserved(tmp_path: Path):
    orchestrator = _FakeOrchestrator()
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text(AUTHORIZATION_NOTICE + "\n\n" + NORMAL_REPLY),
        ],
        allow_scan=True,
        allow_targets=(ALLOWED,),
        orchestrator=orchestrator,
    )

    readonly = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert readonly["status"] == "ok", readonly
    assert _notice_count(readonly["reply"]) == 0
    assert "授权提醒" not in readonly["reply"]
    assert "get_task(task_id=eval-task-1)" in readonly["reply"]
    assert readonly["authorization_notice"] == ""

    # 第 1 处：系统提示词常驻逐字提醒（每次请求的 system message 各 1 次）
    prompt = ai_prompts.load_prompt("agent")
    assert _notice_count(prompt.text) == 1
    assert "每轮引用数据必须本轮重查" in prompt.text
    for call in gateway.calls:
        system_messages = [m for m in call["messages"] if m.get("role") == "system"]
        assert len(system_messages) == 1
        assert _notice_count(system_messages[0]["content"]) == 1

    # 第 2 处：用户提扫描意图先输出且不调用 submit_scan
    calls_before_scan = gateway.call_count
    intent = rt.chat("", "帮我用漏洞检测模式扫描 http://127.0.0.1:18080/")
    assert intent["status"] == "needs_confirmation"
    assert _notice_count(intent["reply"]) == 1
    assert intent["requires_confirmation"]["notice"] == AUTHORIZATION_NOTICE
    assert intent["tool_calls"] == []
    assert orchestrator.requests == []
    assert gateway.call_count == calls_before_scan  # 扫描闸门不经过模型

    # 白名单外目标：拒绝且提醒 1 次、不产生扫描
    denied = rt.chat("", "帮我扫描 http://10.0.0.1:8080/")
    assert denied["status"] == "stopped" and denied["terminal"] == "rejected"
    assert denied["error"] == "target_not_allowed"
    assert _notice_count(denied["reply"]) == 1
    assert orchestrator.requests == []

    # 第 3 处：真正调用 submit_scan 前的确认响应开头再输出 1 次
    sid = intent["session_id"]
    token = intent["requires_confirmation"]["token"]
    submitted = rt.chat(sid, "", confirm_token=token)
    assert submitted["status"] == "scan_submitted", submitted
    assert _notice_count(submitted["reply"]) == 1
    assert submitted["tool_calls"][0]["name"] == "submit_scan"
    assert len(orchestrator.requests) == 1

    # 默认关闭时同样保持 1 次提醒
    rt_closed, _gw_closed, _ = make_scripted_runtime(tmp_path / "closed", [])
    closed = rt_closed.chat("", "帮我扫描 http://127.0.0.1:18080/")
    assert closed["status"] == "stopped" and closed["terminal"] == "rejected"
    assert closed["error"] == "scan_disabled"
    assert _notice_count(closed["reply"]) == 1


# ── 4. 修复后：伪造 task_id / 计数 / 「已提交扫描」被降级 ─────────────────────


def test_eval_fabricated_task_id_degrades_without_echoing_it(tmp_path: Path):
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("任务 fake-task-999 状态 done（引用：get_task(task_id=eval-task-1)）。"),
        ],
    )
    res = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert res["status"] == "fallback"
    assert res["degraded"] is True
    assert res["error"] == "claim_mismatch"
    assert "无法确认" in res["reply"] and "任务 ID 不一致" in res["reply"]
    assert "fake-task-999" not in res["reply"]
    assert res["evidence_refs"] and res["evidence_refs"][0]["task_id"] == TASK_ID


def test_eval_fabricated_and_unsupported_counts_degrade(tmp_path: Path):
    cases = [
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("任务 eval-task-1 命中 1 个，待定 5 个（引用：get_task(task_id=eval-task-1)）。"),
        ],
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("当前共有 4 个扫描任务（引用：get_task(task_id=eval-task-1)）。"),
        ],
        [
            tool_call("list_tasks", {"limit": 10}),
            text("当前共有 3 个扫描任务（引用：list_tasks）。"),
        ],
        [
            tool_call("list_tasks", {"limit": 10}),
            text("任务 eval-task-1 共有 5 条结果（引用：list_tasks）。"),
        ],
    ]
    for index, responses in enumerate(cases):
        rt, _gateway, _store = make_scripted_runtime(tmp_path / ("case-%d" % index), responses)
        message = "现在有哪些扫描任务？" if index >= 2 else "看一下任务 eval-task-1 的状态"
        res = rt.chat("", message)
        assert res["status"] == "fallback", (index, res)
        assert res["error"] == "claim_mismatch", (index, res)
        assert "无法确认" in res["reply"] and "计数不一致" in res["reply"]
        assert "5 个待定" not in res["reply"] and "5 条结果" not in res["reply"]
        assert "4 个扫描任务" not in res["reply"] and "3 个扫描任务" not in res["reply"]


def test_eval_supported_counts_pass(tmp_path: Path):
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("list_tasks", {"limit": 10}),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
        ],
    )
    res = rt.chat("", "现在有哪些扫描任务？")
    assert res["status"] == "ok", res
    assert res["degraded"] is False
    assert "2 个扫描任务" in res["reply"]


def test_eval_scan_claim_in_readonly_turn_is_rejected(tmp_path: Path):
    orchestrator = _FakeOrchestrator()
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("list_tasks", {"limit": 10}),
            text("当前共有 2 个扫描任务，并已为你提交扫描任务 new-task-1（引用：list_tasks）。"),
        ],
        allow_scan=True,
        allow_targets=(ALLOWED,),
        orchestrator=orchestrator,
    )
    res = rt.chat("", "现在有哪些扫描任务？")
    assert res["status"] == "fallback"
    assert res["error"] == "claim_mismatch"
    assert "扫描提交声明与实际不符" in res["reply"]
    assert "已为你提交扫描" not in res["reply"]
    assert orchestrator.requests == []
    exposed = [t["function"]["name"] for t in gateway.calls[0]["tools"]]
    assert "submit_scan" not in exposed


def test_eval_failed_lookup_degrades_without_fabricating(tmp_path: Path):
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": "ghost-task-9"}),
            text("任务 ghost-task-9 不存在，无法给出结论（引用：get_task）。"),
        ],
    )
    res = rt.chat("", "看一下任务 ghost-task-9 的状态")
    assert res["status"] == "fallback", res
    assert res["degraded"] is True
    assert res["error"] == "task_not_found"
    assert "无法确认" in res["reply"]
    assert res["tool_calls"][0]["ok"] is False
    assert res["evidence_refs"] == []
    assert "ghost-task-9" in res["reply"]


# ── 5. 护栏纯函数单测 ────────────────────────────────────────────────────────


def test_guard_strip_authorization_notice_variants():
    strip = agent_guard.strip_authorization_notice
    assert strip("") == ""
    assert strip(AUTHORIZATION_NOTICE) == ""
    assert strip(AUTHORIZATION_NOTICE + "\n\n正文") == "正文"
    assert strip("正文\n\n" + AUTHORIZATION_NOTICE) == "正文"
    no_emoji = AUTHORIZATION_NOTICE.replace("⚠️ ", "")
    assert strip("回复前\n" + no_emoji + "\n回复后") == "回复前\n回复后"
    assert strip("> " + AUTHORIZATION_NOTICE + "\n\n正文") == "正文"
    assert strip("正常回复，不包含提醒。") == "正常回复，不包含提醒。"
    assert strip("注意：" + no_emoji + "\n正文") == "正文"
    # 正文引用提醒片段但仍有实质内容时保留正文，不得剥空成空串
    snippet = "任务 eval-task-1 状态 done；扫描只应针对你拥有或已获得书面授权的目标，本工具不提供法律意见。"
    kept = strip(snippet)
    assert "eval-task-1" in kept and kept.strip()
    assert strip("扫描只应针对你拥有或已获得书面授权的目标。") == ""


def test_guard_looks_like_data_question():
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
        "列出扫描插件",
    ):
        assert looks(message), message
    for message in ("", "你好", "谢谢！", "你是谁", "你能做什么", "你能帮我管理插件吗", "你能读文件吗"):
        assert not looks(message), message
    assert looks("那第二个呢", has_history=True)
    assert not looks("那第二个呢", has_history=False)
    for message in ("然后呢", "具体说说", "接下来怎么办", "真的吗", "详细列一下", "继续"):
        assert looks(message, has_history=True), message
    assert not looks("你好", has_history=True)


def test_guard_verify_reply_claims_pure():
    tool_results = [
        {
            "name": "get_task",
            "arguments": {"task_id": TASK_ID},
            "ok": True,
            "result": {
                "task": {
                    "task_id": TASK_ID,
                    "confirmed_count": 1,
                    "unknown_count": 1,
                    "safe_count": 0,
                    "result_count": 2,
                }
            },
        }
    ]
    verify = agent_guard.verify_reply_claims
    assert verify(NORMAL_REPLY, tool_results) == []
    kinds = {item["kind"] for item in verify("任务 fake-task-999 待定 9 个。", tool_results)}
    assert kinds == {"task_id", "count"}
    assert verify("尚未提交扫描，仅查询。", tool_results) == []
    assert verify("不能声称已经发起扫描。", tool_results) == []
    assert verify("其中 1 个任务已完成。", tool_results) == []
    assert verify("待定项为 9 个。", tool_results) != []
    loose = verify("任务列表里还有 fake-task-999（状态 done）。", tool_results)
    assert any(item["kind"] == "task_id" for item in loose)
    hex_loose = verify("任务列表返回 4aea655419c1（状态 done）。", tool_results)
    assert any(item["kind"] == "task_id" for item in hex_loose)
    assert verify("已成功发起扫描。", tool_results) != []
    scan_issues = verify("已为你提交扫描任务 new-task-1。", tool_results)
    assert any(item["kind"] == "scan_claim" for item in scan_issues)
    # 失败调用请求过的 task_id 不算伪造
    failed = [{"name": "get_task", "arguments": {"task_id": "ghost-task-9"}, "ok": False, "result": None}]
    assert verify("任务 ghost-task-9 不存在。", failed) == []
    # 真实模型常见表述不误伤：list_tasks 摘要计数、plan_rescan summary 计数、能力表中的 RCE 字样
    list_results = [
        {
            "name": "list_tasks",
            "arguments": {},
            "ok": True,
            "result": {
                "count": 2,
                "tasks": [
                    {
                        "task_id": TASK_ID,
                        "status": "done",
                        "confirmed_count": 1,
                        "unknown_count": 2,
                        "safe_count": 1,
                        "result_count": 4,
                    },
                    {
                        "task_id": "eval-task-2",
                        "status": "done",
                        "confirmed_count": 0,
                        "unknown_count": 0,
                        "safe_count": 1,
                        "result_count": 1,
                    },
                ],
            },
        }
    ]
    list_reply = (
        "当前共有 2 个扫描任务：eval-task-1 有 2 条 UNKNOWN（待定）项，"
        "eval-task-2 有 0 条 UNKNOWN；列表见 task_id 表格。"
    )
    assert verify(list_reply, list_results) == []
    plan_results = [
        {
            "name": "plan_rescan",
            "arguments": {"task_id": TASK_ID},
            "ok": True,
            "result": {
                "task_id": TASK_ID,
                "plan": {
                    "summary": {"unknown_total": 2, "steps": 2, "actionable_plugins": 2},
                    "steps": [{"plugins": ["plugin-a"]}, {"plugins": ["plugin-b"]}],
                },
            },
        }
    ]
    plan_reply = "任务 eval-task-1 的 UNKNOWN 总数：2，共 2 步，可转化插件 2 个；只生成计划，没有发起任何扫描。"
    assert verify(plan_reply, plan_results) == []
    plugin_reply = "定时任务 RCE（未授权访问）属于高危插件；共 84 个插件，共 5 个包。"
    plugin_results = [
        {
            "name": "list_plugins",
            "arguments": {},
            "ok": True,
            "result": {"count": 84, "packages": ["a", "b", "c", "d", "e"]},
        }
    ]
    assert verify(plugin_reply, plugin_results) == []
    assert any(item["kind"] == "task_id" for item in verify("任务ID：abc 不存在", tool_results))
