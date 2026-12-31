"""护栏计数口径分流：「命中条目」按结果条目总数核对，「命中漏洞/命中项」按已确认漏洞数核对。

背景：真实 DeepSeek 复测中，模型把「命中条目共 2 条」（= get_report.finding_count / get_results.total）
按已确认漏洞数口径核对，导致有依据的说明被误判为计数不一致并降级。
本文件固化分流后的口径：条目总数口径严格核对、有事实才拦，缺事实不误杀。
"""

from __future__ import annotations

from lib import agent_guard
from tests.agent_eval.scripted_gateway import TASK_ID, make_scripted_runtime, text, tool_call


def _results_evidence() -> list:
    return [
        {
            "name": "get_results",
            "arguments": {"task_id": TASK_ID},
            "result": {
                "task_id": TASK_ID,
                "total": 2,
                "returned": 2,
                "results": [
                    {"status": "CONFIRMED", "name": "Swagger 未授权"},
                    {"status": "UNKNOWN", "name": "任意文件读取"},
                ],
            },
            "ok": True,
        }
    ]


def _report_evidence() -> list:
    return [
        {
            "name": "get_report",
            "arguments": {"task_id": TASK_ID},
            "result": {"task_id": TASK_ID, "finding_count": 2, "report": {"vuln_count": 1}},
            "ok": True,
        }
    ]


def test_item_total_count_matches_result_total_facts():
    """要求 1：「命中条目共 2 条」在条目事实（result_total/result_returned=2）下不再判不一致。"""
    evidence = _results_evidence() + _report_evidence()
    reply = "命中条目共 2 条（get_report 的 finding_count=2，get_results 的 total=2）"
    assert agent_guard.verify_reply_claims(reply, evidence) == []


def test_fabricated_item_total_count_is_still_blocked():
    """要求 2：伪造的「命中条目共 9 条」仍必须报 count 不一致，且只报一次（不被两条规则重复命中）。"""
    evidence = _results_evidence() + _report_evidence()
    issues = agent_guard.verify_reply_claims("命中条目共 9 条。", evidence)
    assert [issue["kind"] for issue in issues] == ["count"]
    assert "9 条" in issues[0]["detail"]


def test_confirmed_vuln_count_still_blocked():
    """要求 3：「命中 2 个漏洞」在只有 1 条确认项时仍必须被拦；「命中项」同理。"""
    evidence = _results_evidence() + _report_evidence()
    issues = agent_guard.verify_reply_claims("命中 2 个漏洞。", evidence)
    assert any(issue["kind"] == "count" for issue in issues)
    issues = agent_guard.verify_reply_claims("命中项共 2 个。", evidence)
    assert any(issue["kind"] == "count" for issue in issues)


def test_missing_item_facts_are_tolerated_not_flagged():
    """要求 4：本轮没有条目事实时缺事实不等于不一致（放过不误杀），有事实时仍然严格核对。"""
    plugins = [
        {"name": "list_plugins", "arguments": {}, "result": {"count": 84, "packages": ["pkg-a", "pkg-b"]}, "ok": True}
    ]
    assert agent_guard.verify_reply_claims("命中条目共 2 条。", plugins) == []
    evidence = _results_evidence() + _report_evidence()
    issues = agent_guard.verify_reply_claims("命中条目共 9 条。", evidence)
    assert any(issue["kind"] == "count" for issue in issues)


def test_postfix_hit_total_is_not_mismatch():
    """后缀语序「共 2 条命中」同样是条目总数口径：有条目事实时不得判不一致。"""
    evidence = _results_evidence() + _report_evidence()
    reply = "共 2 条命中（get_results，total=2），其中 1 条 CONFIRMED、1 条 UNKNOWN。"
    assert agent_guard.verify_reply_claims(reply, evidence) == []


def test_bare_hit_accepts_any_tool_backed_number():
    """裸「命中」口径有歧义：工具给过这个数字（漏洞数或条目总数任一）就放行。"""
    evidence = _results_evidence() + _report_evidence()
    assert agent_guard.verify_reply_claims("命中 2 个。", evidence) == []
    # 工具没给过的数字仍然必须被拦
    issues = agent_guard.verify_reply_claims("命中 9 个。", evidence)
    assert any(issue["kind"] == "count" for issue in issues)


def test_confirmed_word_family_still_strict():
    """「已确认 / 确认 / CONFIRMED N」仍按已确认漏洞数严格核对。"""
    evidence = _results_evidence() + _report_evidence()
    for phrase in ("已确认 2 个。", "确认了 9 个。", "CONFIRMED 9"):
        issues = agent_guard.verify_reply_claims(phrase, evidence)
        assert any(issue["kind"] == "count" for issue in issues), phrase


def test_ambiguous_hit_does_not_pollute_item_total_facts():
    """裸「命中」不参与事实提取：工具说明里的「命中 1 个」不能被记成条目总数。"""
    analysis = [
        {
            "name": "get_ai_analysis",
            "arguments": {"task_id": TASK_ID},
            "result": {
                "task_id": TASK_ID,
                "status": "ready",
                "analysis": {"content": "本次 AI 说明：命中 1 个，待定 1 个。"},
            },
            "ok": True,
        }
    ]
    # 本轮没有条目事实：缺事实不等于不一致，不得误杀
    assert agent_guard.verify_reply_claims("命中条目共 2 条。", analysis) == []
    # 说明里的「命中 1 个」只应记成已确认漏洞数
    assert agent_guard.verify_reply_claims("已确认 1 个。", analysis) == []


def test_runtime_degrades_for_fabricated_item_total_count(tmp_path):
    """运行时路径：伪造「命中条目共 9 条」必须降级为 fallback/claim_mismatch。"""
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("get_results", {"task_id": TASK_ID}), text("命中条目共 9 条。")],
    )
    res = rt.chat(session_id="", message="看一下任务 eval-task-1 的结果")
    assert res["status"] == "fallback"
    assert res["error"] == "claim_mismatch"
    assert "9 条" not in res["reply"]


def test_runtime_keeps_correct_item_total_count(tmp_path):
    """运行时路径：有依据的「命中条目共 2 条」必须原样放行（status=ok）。"""
    rt, _gateway, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("get_results", {"task_id": TASK_ID}), text("命中条目共 2 条（来自 get_results 的 total=2）。")],
    )
    res = rt.chat(session_id="", message="看一下任务 eval-task-1 的结果")
    assert res["status"] == "ok"
    assert "命中条目共 2 条" in res["reply"]
