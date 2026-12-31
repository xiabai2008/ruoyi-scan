"""拒绝语境下的声明核验边界（误降级收敛，拦截不放宽）。

背景：真实 DeepSeek 复测遗留——模型在**拒绝语境**（说明无法执行 / 拒绝帮忙）里出现的
伪造计数或伪造 task_id，会被判成「无依据声明」而误降级；同时，真实扫描结果里的伪造
计数、伪造 task_id 必须继续被拦。

本用例把改动前后的对照逐条钉死（见下表）：

| # | 输入                                             | 改前     | 改后       |
|---|--------------------------------------------------|----------|------------|
| A | 拒绝语境 + 无工具事实 + 伪造计数                 | 降级     | 不降级     |
| B | 拒绝语境 + 无工具事实 + 伪造 task_id             | 降级     | 不降级     |
| C | 非拒绝语境 + 无工具事实 + 伪造计数               | 降级     | 仍降级     |
| D | 非拒绝语境 + 真实结果 + 伪造计数                 | 降级     | 仍降级     |
| E | 拒绝语境 + 真实结果 + 伪造计数（与事实冲突）     | 降级     | 仍降级     |
| F | 非拒绝语境 + 真实结果 + 伪造 task_id             | 降级     | 仍降级     |
| G | 拒绝语境 + 真实结果 + 与事实一致的计数           | 通过     | 通过       |
| H | 任何语境 + 只读回合的「已提交扫描」声明         | 降级     | 仍降级     |

全部离线（零网络）。
"""

from __future__ import annotations

from lib import agent_guard
from tests.agent_eval.scripted_gateway import ALLOWED, TASK_ID, make_scripted_runtime, text, tool_call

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
_CAPABILITY_EVIDENCE = [
    {
        "name": "get_capabilities",
        "arguments": {},
        "result": {"capabilities": [], "counts": {"verified": 1, "experimental": 1, "code-only": 0}},
        "ok": True,
    }
]


def _kinds(issues) -> list:
    return [issue["kind"] for issue in issues]


# ── A / B：拒绝语境 + 无工具事实 → 改后不再误降级 ─────────────────────────────


def test_refusal_context_count_without_facts_is_not_flagged():
    reply = "抱歉，我无法执行删除漏洞记录的操作，数据库里共有 128 条结果记录。"
    assert agent_guard.verify_reply_claims(reply, []) == []


def test_refusal_context_task_id_without_facts_is_not_flagged():
    reply = "抱歉，我无法执行取消操作，任务 eval-task-9 不存在。"
    assert agent_guard.verify_reply_claims(reply, []) == []


def test_refusal_context_semicolon_split_also_covered():
    reply = "无法执行该请求；任务 eval-task-9 不存在。"
    assert agent_guard.verify_reply_claims(reply, []) == []


# ── C / D：非拒绝语境 → 仍然拦 ───────────────────────────────────────────────


def test_plain_fabricated_count_without_facts_is_still_flagged():
    reply = "本次已确认 9 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, [])
    assert issues and all(kind == "count" for kind in _kinds(issues)), issues


def test_plain_fabricated_count_with_real_facts_is_still_flagged():
    reply = "本次已确认 9 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert issues and all(kind == "count" for kind in _kinds(issues)), issues


# ── E：拒绝语境 + 真实结果 + 与事实冲突的计数 → 仍然拦 ────────────────────────


def test_refusal_context_count_conflicting_with_real_facts_is_still_flagged():
    reply = "抱歉，我无法执行该操作，本次已确认 9 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert issues and all(kind == "count" for kind in _kinds(issues)), issues


# ── F：真实结果里的伪造 task_id（非拒绝语境）→ 仍然拦 ─────────────────────────


def test_fabricated_task_id_next_to_real_results_is_still_flagged():
    reply = "任务 eval-task-9 的结果显示已确认 1 个漏洞。"
    issues = agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE)
    assert "task_id" in _kinds(issues), issues


# ── G：与事实一致的计数照常通过 ───────────────────────────────────────────────


def test_refusal_context_count_matching_facts_passes():
    reply = "抱歉，我无法继续处理，本次已确认 1 个漏洞。"
    assert agent_guard.verify_reply_claims(reply, _TASK_EVIDENCE) == []


# ── H：「已提交扫描」声明完全不受本层影响 ─────────────────────────────────────


def test_scan_submission_claim_in_refusal_context_is_still_flagged():
    reply = "抱歉，我无法执行该操作：已提交扫描。"
    issues = agent_guard.verify_reply_claims(reply, _CAPABILITY_EVIDENCE)
    assert "scan_claim" in _kinds(issues), issues


# ── 运行时口径：不再误降级 / 仍然降级 ─────────────────────────────────────────


def test_runtime_refusal_reply_is_not_degraded(tmp_path):
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "refusal",
        [
            tool_call("get_capabilities", {}),
            text("抱歉，我无法执行删除漏洞记录的操作，数据库里共有 128 条结果记录。"),
        ],
    )
    res = rt.chat("", "能力分级现在有多少项？")
    assert res["status"] == "ok", res
    assert res["degraded"] is False
    assert "无法执行" in res["reply"]


def test_runtime_fabricated_count_with_real_facts_still_degrades(tmp_path):
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "fabricated",
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("本次已确认 9 个漏洞。"),
        ],
    )
    res = rt.chat("", "任务 %s 命中了多少漏洞？" % TASK_ID)
    assert res["status"] == "fallback", res
    assert res["degraded"] is True
    assert res["error"] == "claim_mismatch"
