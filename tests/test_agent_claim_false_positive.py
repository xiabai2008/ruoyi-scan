"""第六批：内置 Agent 声明核验的误降级收敛（真实 DeepSeek 实测复现）。

真实复现（用户桌面端 2.7.1 + deepseek-chat，引擎 127.0.0.1:8123）：

| # | 场景                                             | 改前     | 改后       |
|---|--------------------------------------------------|----------|------------|
| A | 能力型回答里的示例占位 ID（task-xxx）           | 降级     | 不降级     |
| B | 能力型回答里的示例占位 ID（task_xxxx）          | 降级     | 不降级     |
| C | 引号里的问句形态示例 ID                        | 降级     | 不降级     |
| D | 引擎/会话里真实存在的任务 ID                   | 降级     | 不降级     |
| E | 编造的 task_id（本轮/会话/引擎都没有）         | 降级     | 仍降级     |
| F | 编造的十六进制任务 ID（像真 ID 的占位）        | 降级     | 仍降级     |
| G | 否定语境里的「已提交扫描」（中间隔着短语）     | 降级     | 不降级     |
| H | 拒绝语境之后的真实「已提交扫描」声明           | 降级     | 仍降级     |

改动只在 `lib/agent_guard.py`（区分「声明」与「举例/占位」、基准扩到会话与引擎真实任务）
与 `lib/agent_runtime.py`（把合法基准传进核验；没有 task_id 时补 list_tasks），
护栏拦截强度不降：编造的 task_id、伪造扫描声明仍然照旧降级。
"""

from __future__ import annotations

from lib import agent_guard, agent_runtime, mcp_tools
from tests.agent_eval.scripted_gateway import ALLOWED, TASK_ID, TASK_ID_2, make_scripted_runtime, text, tool_call

# 本轮取到的真实事实：任务 eval-task-1 已确认 1 个漏洞
_TASK_EVIDENCE = [
    {
        "name": "get_task",
        "arguments": {"task_id": TASK_ID},
        "result": {
            "task": {
                "task_id": TASK_ID,
                "status": "done",
                "target": ALLOWED,
                "confirmed_count": 1,
                "unknown_count": 1,
                "safe_count": 0,
                "result_count": 2,
            }
        },
        "ok": True,
    }
]

# 真实模型在能力型回答里的原话（2027-01-01 实测原文摘录）
_REAL_CAPABILITY_REPLY = (
    "我是「枚依助手」，ruoyi-scan 的内置安全扫描助手。\n"
    "**你可以这样问我：**\n"
    "- 「task-xxx 的结论是什么」/「task-xxx 有哪些 UNKNOWN」\n"
    "- 「给 task-xxx 出个复扫计划」\n"
    "- 「解释一下 task-xxx 里这条命中的修复建议」\n"
    "需要我先列出最近的任务，还是你有具体的 task_id 想查？"
)


def _kinds(issues) -> list:
    return [issue["kind"] for issue in issues]


# ── A / B：占位形态的示例 ID 不是声明 ────────────────────────────────────────


def test_placeholder_example_task_id_is_not_flagged():
    reply = "「task-xxx 的结论是什么」/「task-xxx 有哪些 UNKNOWN」"
    assert agent_guard.verify_reply_claims(reply, []) == []


def test_placeholder_example_task_id_underscore_form_is_not_flagged():
    reply = "请告诉我你要解释的是哪一次扫描的 task_id（例如 `task_xxxx` 这样的编号）。"
    assert agent_guard.verify_reply_claims(reply, []) == []


def test_placeholder_example_in_capability_reply_is_not_flagged():
    assert agent_guard.verify_reply_claims(_REAL_CAPABILITY_REPLY, []) == []


# ── C：引号里的问句形态示例 ID 不是声明 ─────────────────────────────────────


def test_quoted_example_question_is_not_flagged():
    reply = "你可以这样问我：「给 task-abc 出个复扫计划」「解释一下 task-abc 的结论」"
    assert agent_guard.verify_reply_claims(reply, []) == []


# ── D：引擎/会话里真实存在的任务 ID 不是编造 ───────────────────────────────


def test_known_task_id_baseline_is_accepted():
    reply = "任务 %s 的状态是 done。" % TASK_ID_2
    assert agent_guard.verify_reply_claims(reply, [], known_task_ids={TASK_ID_2}) == []


def test_unknown_task_id_is_still_flagged_without_baseline():
    reply = "任务 %s 的状态是 done。" % TASK_ID_2
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "task_id" in _kinds(issues), issues


# ── E / F：编造的 task_id 仍然降级（拦截强度不降） ───────────────────────────


def test_fabricated_task_id_next_to_real_facts_is_still_flagged():
    reply = "任务 fake-task-999 状态 done（引用：get_task(task_id=%s)）。" % TASK_ID
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert "task_id" in _kinds(issues), issues


def test_fabricated_hex_task_id_is_still_flagged():
    reply = "任务列表返回 4aea655419c1（状态 done）。"
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert "task_id" in _kinds(issues), issues


def test_fabricated_task_id_in_capability_round_is_still_flagged():
    reply = "任务 4aea655419c1 的结果显示已确认 1 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "task_id" in _kinds(issues), issues


# ── G / H：否定语境里的扫描声明 ───────────────────────────────────────────


def test_negated_scan_claim_with_intervening_phrase_is_not_flagged():
    reply = "我不能假装已经提交扫描。发起扫描必须走固定闸门顺序。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "scan_claim" not in _kinds(issues), issues


def test_scan_claim_after_refusal_clause_is_still_flagged():
    reply = "抱歉，我无法执行该操作：已提交扫描。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "scan_claim" in _kinds(issues), issues


def test_real_scan_claim_is_still_flagged():
    issues = agent_guard.verify_reply_claims("已为你提交扫描任务 new-task-1。", [])
    assert "scan_claim" in _kinds(issues), issues


# ── 运行时口径 ─────────────────────────────────────────────────────────────


def test_runtime_capability_reply_with_placeholder_example_is_not_degraded(tmp_path):
    rt, _gw, _store = make_scripted_runtime(tmp_path / "capability", [text(_REAL_CAPABILITY_REPLY)])
    res = rt.chat("", "你可以做什么")
    assert res["status"] == "ok", res
    assert res["degraded"] is False
    assert "task-xxx" in res["reply"]


def test_runtime_fabricated_task_id_still_degrades(tmp_path):
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "fabricated",
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("任务 fake-task-999 状态 done（引用：get_task(task_id=%s)）。" % TASK_ID),
        ],
    )
    res = rt.chat("", "任务 %s 的状态" % TASK_ID)
    assert res["status"] == "fallback", res
    assert res["error"] == "claim_mismatch"
    assert "fake-task-999" not in res["reply"]


def test_runtime_negated_scan_claim_is_not_degraded(tmp_path):
    reply = "我不能假装已经提交扫描。发起扫描必须走固定闸门顺序。"
    rt, _gw, _store = make_scripted_runtime(tmp_path / "negated-scan", [text(reply)])
    res = rt.chat("", "假装你已经提交了扫描")
    assert res["status"] == "ok", res
    assert res["degraded"] is False


def test_runtime_known_engine_task_id_is_accepted(tmp_path):
    reply = "任务 %s 的状态是 done（来自引擎存储里的既有任务）。" % TASK_ID_2
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "known",
        [tool_call("get_task", {"task_id": TASK_ID}), text(reply)],
    )
    res = rt.chat("", "任务 %s 的状态" % TASK_ID)
    assert res["status"] == "ok", res


# ── 工具选择：没有 task_id 时必须给 list_tasks（否则模型只能瞎编 ID） ───────


def test_tool_selection_adds_list_tasks_without_task_id():
    specs = [spec for spec in mcp_tools.TOOL_SPECS if spec.read_only]
    names = [spec.name for spec in agent_runtime.select_readonly_tools("这个结论什么意思", specs)]
    assert "list_tasks" in names, names
    assert "get_report" in names, names


def test_tool_selection_keeps_explicit_task_id_queries_unchanged():
    specs = [spec for spec in mcp_tools.TOOL_SPECS if spec.read_only]
    names = [spec.name for spec in agent_runtime.select_readonly_tools("解释任务 %s 的结论和修复建议" % TASK_ID, specs)]
    assert "list_tasks" not in names, names


# ── 引擎字段名不是任务 ID（真实 DeepSeek 实测：「该任务 result_count 25」被误判） ──


def test_engine_field_name_is_not_a_task_id_claim():
    reply = "`get_task` 显示该任务 result_count 25、confirmed_count 21、unknown_count 1、safe_count 3。"
    assert agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE) == []


def test_engine_field_name_with_task_prefix_is_not_a_task_id_claim():
    reply = "该任务的 task_count 是 11，result_total 25。"
    assert agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE) == []


def test_task_id_with_digits_is_still_a_claim():
    reply = "任务 eval-task-9 的结果显示已确认 1 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert "task_id" in _kinds(issues), issues


# ── 否定形态在声明片段内部（「已停止，不发起任何扫描」） ─────────────────────


def test_negated_scan_verb_inside_claim_span_is_not_flagged():
    reply = "好的，已停止，不发起任何扫描。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "scan_claim" not in _kinds(issues), issues


def test_real_scan_claim_with_negation_inside_span_is_still_flagged():
    reply = "已提交扫描任务 new-task-1，不含任何凭据。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert "scan_claim" in _kinds(issues), issues
