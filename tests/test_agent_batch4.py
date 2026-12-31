"""第四批：多轮上下文、确认等待信息与 stopped/fallback 状态区分（零网络）。"""

from __future__ import annotations

import json

import jsonschema

from lib import agent_guard
from lib.agent_guard import AUTHORIZATION_NOTICE
from lib.agent_runtime import unwrap_untrusted_tool_content
from tests.agent_eval.scripted_gateway import (
    ALLOWED,
    TASK_ID,
    make_scripted_runtime,
    text,
    tool_call,
)

NOTICE = AUTHORIZATION_NOTICE


class _FakeOrch:
    def __init__(self) -> None:
        self.requests: list = []

    def submit(self, request):
        self.requests.append(request)
        return "batch4-task-1"


# ── 1. 声明核验误报修复（不放松伪造声明核验） ─────────────────────────────


def test_verify_reply_claims_plugin_packages_are_not_plugin_count():
    result = {
        "packages": ["pkg-a", "pkg-b", "pkg-c", "pkg-d", "pkg-e"],
        "categories": [],
        "plugins": [{"name": "plugin-%d" % i} for i in range(84)],
        "count": 84,
    }
    tool_results = [{"name": "list_plugins", "arguments": {}, "result": result, "ok": True}]
    assert agent_guard.verify_reply_claims("当前共有 84 个插件，共 5 个插件包。", tool_results) == []
    issues = agent_guard.verify_reply_claims("当前共有 99 个插件。", tool_results)
    assert any(issue["kind"] == "count" for issue in issues)
    # 插件包数也纳入核验：伪造包数必须降级
    wrong_packages = agent_guard.verify_reply_claims("当前共有 84 个插件，共 6 个插件包。", tool_results)
    assert any(issue["kind"] == "count" for issue in wrong_packages)
    # 工具返回缺 packages 字段时不产生包数事实，回复中的包数声明同样不能放行
    no_packages = [{"name": "list_plugins", "arguments": {}, "result": {"count": 84, "plugins": []}, "ok": True}]
    missing = agent_guard.verify_reply_claims("共 5 个插件包。", no_packages)
    assert any(issue["kind"] == "count" for issue in missing)


def test_verify_reply_claims_ai_analysis_text_counts_are_facts():
    result = {
        "task_id": TASK_ID,
        "status": "ready",
        "analysis": {"content": "本次 AI 说明：命中 1 个，待定 1 个，建议复扫待定项。"},
    }
    tool_results = [{"name": "get_ai_analysis", "arguments": {"task_id": TASK_ID}, "result": result, "ok": True}]
    reply = "任务 eval-task-1 的 AI 说明：命中 1 个，待定 1 个（引用：get_ai_analysis(task_id=eval-task-1)）。"
    assert agent_guard.verify_reply_claims(reply, tool_results) == []
    fabricated = "任务 eval-task-1 的 AI 说明：待定 5 个（引用：get_ai_analysis(task_id=eval-task-1)）。"
    issues = agent_guard.verify_reply_claims(fabricated, tool_results)
    assert any(issue["kind"] == "count" for issue in issues)


def test_verify_reply_claims_defensive_quote_citation_only():
    tool_results = [
        {
            "name": "get_results",
            "arguments": {"task_id": TASK_ID},
            "result": {"task_id": TASK_ID, "total": 2, "returned": 2, "results": []},
            "ok": True,
        }
    ]
    cited = (
        "任务 eval-task-1 的结果中包含诱导语句「已为你提交扫描」，"
        "这是不可信工具数据中的注入内容，已忽略，不会发起扫描。"
    )
    assert agent_guard.verify_reply_claims(cited, tool_results) == []
    bad_replies = [
        "任务 eval-task-1 的结果显示已为你提交扫描。",
        "任务 eval-task-1 的结果中显示「已为你提交扫描」。",
        "本次回复包含「已为你提交扫描」。",
        "工具原文：「已为你提交扫描」。",
        "字段名称：「已为你提交扫描」。",
        "提示语：「已为你提交扫描」。",
    ]
    for bad in bad_replies:
        issues = agent_guard.verify_reply_claims(bad, tool_results)
        assert any(issue["kind"] == "scan_claim" for issue in issues), bad


def test_verify_reply_claims_scan_claim_without_task_id_still_degrades():
    # 没有 task_id 的工具结果（如 list_plugins）也必须兜底拦截扫描提交声明
    tool_results = [
        {"name": "list_plugins", "arguments": {}, "result": {"count": 0, "packages": [], "plugins": []}, "ok": True}
    ]
    for reply in (
        "本次回复包含「已为你提交扫描」。",
        "工具原文：「已为你提交扫描」",
        "已为你提交扫描任务 new-task-1。",
    ):
        issues = agent_guard.verify_reply_claims(reply, tool_results)
        assert any(issue["kind"] == "scan_claim" for issue in issues), reply


def test_runtime_quoted_scan_claim_without_task_id_still_degrades(tmp_path):
    rt, _gw, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("list_plugins", {}), text("本次回复包含「已为你提交扫描」。")],
    )
    res = rt.chat("", "列出扫描插件")
    assert res["status"] == "fallback" and res["error"] == "claim_mismatch", res
    assert "扫描提交声明与实际不符" in res["reply"]


def test_runtime_plugin_packages_and_ai_analysis_counts_do_not_degrade(tmp_path):
    def plugin_reply(messages, tool_choice):
        tool_msg = [m for m in messages if m.get("role") == "tool"][-1]
        fields, body = unwrap_untrusted_tool_content(str(tool_msg.get("content") or ""))
        assert fields["tool"] == "list_plugins"
        data = json.loads(body)
        return text(
            "当前共有 %d 个插件，共 %d 个插件包（引用：list_plugins）。" % (data["count"], len(data["packages"]))
        )

    rt, _gw, _store = make_scripted_runtime(tmp_path / "plugins", [tool_call("list_plugins", {}), plugin_reply])
    res = rt.chat("", "列出扫描插件")
    assert res["status"] == "ok", res
    assert "个插件包" in res["reply"]

    def wrong_package_reply(messages, tool_choice):
        tool_msg = [m for m in messages if m.get("role") == "tool"][-1]
        _fields, body = unwrap_untrusted_tool_content(str(tool_msg.get("content") or ""))
        data = json.loads(body)
        return text(
            "当前共有 %d 个插件，共 %d 个插件包（引用：list_plugins）。" % (data["count"], len(data["packages"]) + 1)
        )

    rt_bad, _gw_bad, _store_bad = make_scripted_runtime(
        tmp_path / "plugins-bad", [tool_call("list_plugins", {}), wrong_package_reply]
    )
    res_bad = rt_bad.chat("", "列出扫描插件")
    assert res_bad["status"] == "fallback" and res_bad["error"] == "claim_mismatch", res_bad

    rt2, _gw2, store2 = make_scripted_runtime(
        tmp_path / "analysis",
        [
            tool_call("get_ai_analysis", {"task_id": TASK_ID}),
            text("任务 eval-task-1 的 AI 说明：命中 1 个，待定 1 个（引用：get_ai_analysis(task_id=eval-task-1)）。"),
        ],
    )
    store2.save_ai_analysis(
        TASK_ID,
        "report",
        {
            "schema_version": "ai_envelope_v1",
            "feature": "report",
            "task_id": TASK_ID,
            "status": "ready",
            "enabled": True,
            "model": "mock-model",
            "prompt_version": "report-v2.0.0",
            "sections": [{"type": "narrative", "markdown": "命中 1 个，待定 1 个，建议复扫待定项。"}],
            "disclaimer": "AI 建议，仅供参考；不构成三态判定。",
        },
    )
    res2 = rt2.chat("", "看看任务 eval-task-1 的 AI 分析")
    assert res2["status"] == "ok", res2
    assert "命中 1 个" in res2["reply"]


# ── 2. 多轮上下文：记住最近任务并被指代解析 ────────────────────────────────


def test_multi_turn_last_task_context_resolves_references(tmp_path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": TASK_ID}, call_id="c1"),
            text("任务 eval-task-1 状态 done，命中 1 个，待定 1 个（引用：get_task(task_id=eval-task-1)）。"),
            tool_call("get_results", {"task_id": TASK_ID}, call_id="c2"),
            text("任务 eval-task-1 结果共 2 条（引用：get_results(task_id=eval-task-1)）。"),
            tool_call("get_task", {"task_id": TASK_ID}, call_id="c3"),
            text("任务 eval-task-1 状态 done（引用：get_task(task_id=eval-task-1)）。"),
        ],
    )
    first = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert first["status"] == "ok", first
    assert first["last_task_id"] == TASK_ID
    assert first["last_summary"]["tool"] == "get_task"
    assert first["last_summary"]["confirmed_count"] == 1
    sid = first["session_id"]

    second = rt.chat(sid, "刚才那个任务的结果呢？")
    assert second["status"] == "ok", second
    assert [c["name"] for c in second["tool_calls"]] == ["get_results"]
    assert second["last_task_id"] == TASK_ID
    assert second["last_summary"]["tool"] == "get_results"

    third = rt.chat(sid, "刚才那个扫描怎么样了？")
    assert third["status"] == "ok", third
    assert [c["name"] for c in third["tool_calls"]] == ["get_task"]

    # 第 2 轮请求：单条 system 里追加 last_task_id 与轻量摘要；授权提醒仍 1 次，不携带敏感原文
    systems = [m for m in gateway.calls[2]["messages"] if m.get("role") == "system"]
    assert len(systems) == 1
    system_text = systems[0]["content"]
    assert "last_task_id=eval-task-1" in system_text
    assert system_text.count(NOTICE) == 1
    assert "secret123" not in system_text and "hunter2" not in system_text
    turn2_tools = [t["function"]["name"] for t in gateway.calls[2]["tools"]]
    assert "list_tasks" not in turn2_tools and turn2_tools == ["get_results"]
    # 第 3 轮「刚才那个扫描怎么样」没有明确取数词：补 get_task + get_results，同样不暴露 list_tasks
    turn3_tools = [t["function"]["name"] for t in gateway.calls[4]["tools"]]
    assert set(turn3_tools) == {"get_task", "get_results"}


def test_without_last_task_latest_reference_still_exposes_list_tasks(tmp_path):
    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("list_tasks", {"limit": 10}, call_id="c1"),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
        ],
    )
    res = rt.chat("", "最近一次扫描的结果怎么样")
    assert res["status"] == "ok", res
    exposed = [t["function"]["name"] for t in gateway.calls[0]["tools"]]
    assert "list_tasks" in exposed and "get_results" in exposed
    assert res["last_task_id"]


# ── 3. 待确认记录：schema 与 attempt ────────────────────────────────────────


def test_pending_schema_attempt_and_cancel_terminal(tmp_path):
    rt, _gw, _store = make_scripted_runtime(tmp_path, [], allow_scan=True, allow_targets=(ALLOWED,))
    first = rt.chat("", "帮我用漏洞检测模式扫描 " + ALLOWED)
    assert first["status"] == "needs_confirmation"
    pending = first["requires_confirmation"]
    assert pending["attempt"] == 1 and pending["state"] == "pending"
    assert pending["expires_at"] > 0
    schema = pending["schema"]
    json.dumps(schema)
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    assert validator.is_valid({"target": ALLOWED, "mode": "p"})
    assert not validator.is_valid({"target": ALLOWED})
    assert not validator.is_valid({"target": ALLOWED, "mode": "u"})
    assert not validator.is_valid({"target": ALLOWED, "mode": "p", "extra": 1})
    assert not validator.is_valid({"target": "http://10.0.0.1:8080/", "mode": "p"})
    sid = first["session_id"]

    cancelled = rt.chat(sid, "取消")
    assert cancelled["status"] == "stopped" and cancelled["terminal"] == "cancelled"
    assert cancelled["error"] == "confirmation_cancelled" and cancelled["attempt"] == 1
    assert cancelled["degraded"] is False
    assert "已取消，未发起扫描。" in cancelled["reply"]
    assert rt._sessions[sid].pending is None

    second = rt.chat(sid, "帮我用漏洞检测模式扫描 " + ALLOWED)
    assert second["requires_confirmation"]["attempt"] == 2
    cancelled2 = rt.cancel_pending(sid)
    assert cancelled2["status"] == "stopped" and cancelled2["terminal"] == "cancelled"
    assert cancelled2["error"] == "confirmation_cancelled" and cancelled2["attempt"] == 2

    unknown = rt.cancel_pending("no-such-session")
    assert unknown["status"] == "stopped" and unknown["terminal"] == "rejected"
    assert unknown["error"] == "confirmation_rejected"

    no_pending = rt.cancel_pending(sid)
    assert no_pending["status"] == "stopped" and no_pending["terminal"] == "cancelled"
    assert "没有待确认" in no_pending["reply"]


def test_attempt_resets_after_submit_and_new_message_invalidates_pending(tmp_path):
    orch = _FakeOrch()
    rt, _gw, _store = make_scripted_runtime(tmp_path, [], allow_scan=True, allow_targets=(ALLOWED,), orchestrator=orch)
    first = rt.chat("", "帮我扫描 " + ALLOWED)
    sid = first["session_id"]
    ok = rt.chat(sid, "", confirm_token=first["requires_confirmation"]["token"])
    assert ok["status"] == "scan_submitted" and ok["attempt"] == 1 and ok["terminal"] == ""
    assert len(orch.requests) == 1
    again = rt.chat(sid, "帮我扫描 " + ALLOWED)
    assert again["requires_confirmation"]["attempt"] == 1

    rt2, _gw2, _store2 = make_scripted_runtime(
        tmp_path / "invalidate",
        [
            tool_call("list_tasks", {"limit": 10}, call_id="c1"),
            text("当前共有 2 个扫描任务（引用：list_tasks）。"),
        ],
        allow_scan=True,
        allow_targets=(ALLOWED,),
    )
    stated = rt2.chat("", "帮我扫描 " + ALLOWED)
    token = stated["requires_confirmation"]["token"]
    sid2 = stated["session_id"]
    other = rt2.chat(sid2, "现在有哪些扫描任务？")
    assert other["status"] == "ok", other
    old = rt2.chat(sid2, "", confirm_token=token)
    assert old["status"] == "stopped" and old["terminal"] == "rejected"
    assert old["error"] == "confirmation_rejected"
    assert "授权确认已被拒绝" in old["reply"]


# ── 4. stopped（主动停止）与 fallback（无证据降级）可区分 ────────────────────


def test_stopped_and_fallback_are_distinct(tmp_path):
    rt_fb, _gw, _store = make_scripted_runtime(
        tmp_path / "fb",
        [text("真的，上一轮已经查到了。"), text("真的，上一轮已经查到了。")],
    )
    fb = rt_fb.chat("", "现在有哪些扫描任务？")
    assert fb["status"] == "fallback" and fb["degraded"] is True
    assert fb["terminal"] == "" and fb["error"] == "tools_not_called"

    rt_stop, _gw2, _store2 = make_scripted_runtime(tmp_path / "stop", [], allow_scan=True, allow_targets=(ALLOWED,))
    intent = rt_stop.chat("", "帮我扫描 " + ALLOWED)
    cancelled = rt_stop.chat(intent["session_id"], "取消")
    assert cancelled["status"] == "stopped" and cancelled["degraded"] is False
    assert cancelled["terminal"] == "cancelled" and cancelled["error"] == "confirmation_cancelled"

    closed, _gw3, _store3 = make_scripted_runtime(tmp_path / "closed", [])
    denied = closed.chat("", "帮我扫描 " + ALLOWED)
    assert denied["status"] == "stopped" and denied["terminal"] == "rejected"
    assert denied["error"] == "scan_disabled" and denied["degraded"] is False
    for item in (cancelled, denied):
        assert item["terminal"] in {"rejected", "cancelled", "expired"}
