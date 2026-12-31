"""第五批：SSE 流式基础、工具进度事件与只读修复语料（零网络）。"""

from __future__ import annotations

import json

from lib import agent_guard
from lib.agent_guard import AUTHORIZATION_NOTICE
from lib.agent_runtime import (
    STREAM_CHUNK_CHARS,
    chunk_stream_text,
)
from tests.agent_eval.scripted_gateway import (
    ALLOWED,
    TASK_ID,
    make_scripted_runtime,
    seed_store,
    text,
    tool_call,
)

NOTICE = AUTHORIZATION_NOTICE


class _FakeOrch:
    def __init__(self) -> None:
        self.requests: list = []

    def submit(self, request):
        self.requests.append(request)
        return "batch5-task-1"


def _safe_tool_evidence() -> list:
    return [{"name": "list_tasks", "arguments": {}, "result": {"tasks": [], "count": 0}, "ok": True}]


# ── 1. 流式分片只用于传输：声明核验始终针对完整回复 ───────────────────────────


def test_chunk_stream_text_and_full_reply_claim_verification():
    assert chunk_stream_text("") == []
    assert chunk_stream_text("你好", size=0) == ["你", "好"]

    # 把「已为你提交扫描」恰好拆到两个分片边界上：单片看起来无害，拼接后是伪造声明
    prefix = "本轮只读查询已经完成，数据核对无误如下："  # 20 字符
    assert len(prefix) == 20
    reply = prefix + "已为你提交扫描。"
    chunks = chunk_stream_text(reply)
    assert "".join(chunks) == reply
    assert all(0 < len(chunk) <= STREAM_CHUNK_CHARS for chunk in chunks)
    assert len(chunks) == 2
    assert chunks[0].endswith("已为你提") and chunks[1].startswith("交扫描。")
    assert "已为你提交扫描" not in chunks[0] and "已为你提交扫描" not in chunks[1]

    evidence = _safe_tool_evidence()
    # 逐片核验存在盲区：每个分片单独核验都放行
    assert all(agent_guard.verify_reply_claims(chunk, evidence) == [] for chunk in chunks)
    # 对拼接后的完整回复核验（等价于运行时先完整核验再切片）必须命中 scan_claim
    joined_issues = agent_guard.verify_reply_claims("".join(chunks), evidence)
    assert any(issue["kind"] == "scan_claim" for issue in joined_issues), joined_issues
    assert any(issue["kind"] == "scan_claim" for issue in agent_guard.verify_reply_claims(reply, evidence))

    # 正常回复分片后核验通过
    safe_reply = "本轮只读查询已完成，未发现需要进一步处理的事项。"
    assert agent_guard.verify_reply_claims("".join(chunk_stream_text(safe_reply)), evidence) == []

    # 真正通过授权确认提交的轮次（scan_submitted=True）不误报扫描声明
    submitted_evidence = [
        {
            "name": "submit_scan",
            "arguments": {"target": ALLOWED, "mode": "p"},
            "result": {"task_id": "new-task-1", "status": "pending"},
            "ok": True,
        }
    ]
    submitted_reply = "已为你提交扫描任务 new-task-1。"
    assert (
        agent_guard.verify_reply_claims(
            "".join(chunk_stream_text(submitted_reply)), submitted_evidence, scan_submitted=True
        )
        == []
    )


# ── 2. 运行时只发安全工具进度事件（只含工具名与状态） ─────────────────────────


def test_runtime_emits_safe_tool_events_only_name_and_status(tmp_path):
    evaluator, _gw, _store = make_scripted_runtime(
        tmp_path / "ok",
        [
            tool_call("get_task", {"task_id": TASK_ID}),
            text("任务 eval-task-1 状态 done，命中 1 个，待定 1 个（引用：get_task(task_id=eval-task-1)）。"),
        ],
    )
    events: list = []
    res = evaluator.chat("", "看一下任务 eval-task-1 的状态", emit=events.append)
    assert res["status"] == "ok", res
    assert events == [
        {"type": "tool_started", "name": "get_task"},
        {"type": "tool_result", "name": "get_task", "status": "ok"},
    ]
    for event in events:
        assert set(event) <= {"type", "name", "status"}, event
    dumped = json.dumps(events, ensure_ascii=False)
    assert TASK_ID not in dumped
    assert "arguments" not in dumped
    assert "UNTRUSTED_TOOL_DATA" not in dumped
    assert "不可逾越" not in dumped

    # 模型越权调用非只读工具：只发 tool_result error（工具名 + 失败），不发 tool_started 与任何参数
    denied, _gw2, _store2 = make_scripted_runtime(
        tmp_path / "denied",
        [
            tool_call("submit_scan", {"target": ALLOWED, "mode": "p"}),
            text("工具返回错误，无法给出结论；请检查参数后重试。"),
        ],
    )
    denied_events: list = []
    res2 = denied.chat("", "现在有哪些扫描任务？", emit=denied_events.append)
    assert res2["status"] == "fallback" and res2["error"] == "tool_not_allowed", res2
    assert denied_events == [{"type": "tool_result", "name": "submit_scan", "status": "error"}]
    dumped2 = json.dumps(denied_events, ensure_ascii=False)
    assert ALLOWED not in dumped2 and "mode" not in dumped2
    assert "UNTRUSTED_TOOL_DATA" not in dumped2


# ── 3. 跨片伪造扫描声明：运行时先整体降级，再切片，delta 中不会出现伪造句 ─────


def test_runtime_cross_chunk_fabricated_claim_degrades_before_stream(tmp_path):
    fabricated = "本轮只读查询已经完成，数据核对无误如下：已为你提交扫描。"
    rt, _gw, _store = make_scripted_runtime(
        tmp_path,
        [tool_call("list_tasks", {"limit": 10}), text(fabricated)],
    )
    events: list = []
    res = rt.chat("", "现在有哪些扫描任务？", emit=events.append)
    assert res["status"] == "fallback" and res["degraded"] is True, res
    assert res["error"] == "claim_mismatch"
    assert "扫描提交声明与实际不符" in res["reply"]
    assert "已为你提交扫描" not in res["reply"]
    # 流式层只切片最终 reply：伪造句不会以任何分片形式发给前端
    chunks = chunk_stream_text(res["reply"])
    assert "".join(chunks) == res["reply"]
    assert all("已为你提交扫描" not in chunk for chunk in chunks)
    assert all("提交扫描" not in chunk for chunk in chunks)
    assert events == [
        {"type": "tool_started", "name": "list_tasks"},
        {"type": "tool_result", "name": "list_tasks", "status": "ok"},
    ]


# ── 4. 流式（带 emit）与同步（不带 emit）共用同一套结果与边界 ─────────────────


def test_runtime_stream_equals_sync_without_side_effects(tmp_path):
    script = [
        tool_call("list_tasks", {"limit": 10}),
        text("当前共有 2 个扫描任务（引用：list_tasks）。"),
    ]
    rt_sync, _gw1, _store1 = make_scripted_runtime(tmp_path / "sync", list(script))
    rt_stream, _gw2, _store2 = make_scripted_runtime(tmp_path / "stream", list(script))
    sync_res = rt_sync.chat("", "现在有哪些扫描任务？")
    events: list = []
    stream_res = rt_stream.chat("", "现在有哪些扫描任务？", emit=events.append)
    assert sync_res["status"] == "ok" and stream_res["status"] == "ok"
    sync_cmp = {k: v for k, v in sync_res.items() if k != "session_id"}
    stream_cmp = {k: v for k, v in stream_res.items() if k != "session_id"}
    assert sync_cmp == stream_cmp
    assert events == [
        {"type": "tool_started", "name": "list_tasks"},
        {"type": "tool_result", "name": "list_tasks", "status": "ok"},
    ]

    # 事件回调抛异常不得中断会话（消费方故障隔离）
    rt_bad_emit, _gw3, _store3 = make_scripted_runtime(tmp_path / "bad-emit", list(script))

    def broken_emit(_event):
        raise RuntimeError("subscriber exploded")

    res = rt_bad_emit.chat("", "现在有哪些扫描任务？", emit=broken_emit)
    assert res["status"] == "ok" and res["reply"]

    # readiness 轻量就绪判定：脚本化运行时可用，且不依赖额外 LLM 调用
    assert rt_stream.readiness()["available"] is True
    assert rt_stream.readiness()["state"] == "ready"


# ── 5. 闸门：默认关闭不产生工具事件；确认提交只发 submit_scan 事件且不可重放 ──


def test_runtime_gate_default_off_and_confirm_emit(tmp_path):
    orch_off = _FakeOrch()
    rt_off, _gw, _store = make_scripted_runtime(
        tmp_path / "off", [], allow_scan=False, allow_targets=(ALLOWED,), orchestrator=orch_off
    )
    events_off: list = []
    denied = rt_off.chat("", "帮我扫描 " + ALLOWED, emit=events_off.append)
    assert denied["status"] == "stopped" and denied["terminal"] == "rejected"
    assert denied["error"] == "scan_disabled" and denied["degraded"] is False
    assert denied["reply"].startswith(NOTICE)
    assert denied["requires_confirmation"] is None
    assert events_off == [] and orch_off.requests == []

    orch = _FakeOrch()
    rt, _gw2, _store2 = make_scripted_runtime(
        tmp_path / "on", [], allow_scan=True, allow_targets=(ALLOWED,), orchestrator=orch
    )
    events_intent: list = []
    intent = rt.chat("", "帮我扫描 " + ALLOWED, emit=events_intent.append)
    assert intent["status"] == "needs_confirmation", intent
    assert intent["reply"].startswith(NOTICE)
    assert events_intent == [] and orch.requests == []
    sid = intent["session_id"]
    token = intent["requires_confirmation"]["token"]

    events_confirm: list = []
    ok = rt.chat(sid, "", confirm_token=token, emit=events_confirm.append)
    assert ok["status"] == "scan_submitted" and ok["terminal"] == ""
    assert ok["reply"].startswith(NOTICE)
    assert events_confirm == [
        {"type": "tool_started", "name": "submit_scan"},
        {"type": "tool_result", "name": "submit_scan", "status": "ok"},
    ]
    assert len(orch.requests) == 1 and orch.requests[0].target == ALLOWED

    # 重放同一令牌：拒绝且不发出任何工具事件，不二次提交
    events_replay: list = []
    replay = rt.chat(sid, "", confirm_token=token, emit=events_replay.append)
    assert replay["status"] == "stopped" and replay["terminal"] == "rejected"
    assert replay["error"] == "confirmation_rejected"
    assert events_replay == [] and len(orch.requests) == 1

    # 未知会话的确认请求同样不产生事件
    events_missing: list = []
    missing = rt.chat("no-such-session", "", confirm_token="whatever", emit=events_missing.append)
    assert missing["status"] == "stopped" and missing["terminal"] == "rejected"
    assert events_missing == [] and len(orch.requests) == 1


# ── 6. 修复语料：来自引擎落库行 fix / fix_detail，保留 diff 缩进并脱敏 ────────


def test_runtime_fix_corpus_readonly_and_redacted(tmp_path):
    fix_detail = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        '-    query = "select * from users where id=" + uid\n'
        '+    query = "select * from users where id = ?"\n'
        "+    # token=fixsecret999 已移除\n"
    )
    rows = [
        {
            "kind": "vuln",
            "name": "SQL 注入",
            "status": "CONFIRMED",
            "severity": "high",
            "url": "http://127.0.0.1:18080/sql",
            "evidence": "数据库报错",
            "fix": "使用参数化查询，禁止拼接 password=supersecret123",
            "fix_detail": fix_detail,
            "extra": {},
        },
        {
            "kind": "info",
            "name": "任意文件读取",
            "status": "UNKNOWN",
            "severity": "high",
            "url": "http://127.0.0.1:18080/common/download",
            "evidence": "未登录被拒",
            "unknown_reason": "auth_wall",
            "extra": {},
        },
    ]

    rt, _gw, store = make_scripted_runtime(
        tmp_path / "results",
        [
            tool_call("get_results", {"task_id": TASK_ID}),
            text("任务 eval-task-1 结果共 2 条，修复建议见证据引用（引用：get_results(task_id=eval-task-1)）。"),
        ],
    )
    store.save_results(TASK_ID, list(rows))
    res = rt.chat("", "看一下任务 eval-task-1 的结果")
    assert res["status"] == "ok", res
    assert [c["name"] for c in res["tool_calls"]] == ["get_results"]
    items = res["evidence_refs"][0]["items"]
    by_name = {item["name"]: item for item in items}
    sql_item = by_name["SQL 注入"]
    # 修复建议与 diff 来自引擎/插件语料，只读附加到证据引用条目
    assert "参数化查询" in sql_item["fix"]
    assert "supersecret123" not in sql_item["fix"]
    assert "password=***" in sql_item["fix"]
    detail = sql_item["fix_detail"]
    assert "\n" in detail
    assert '-    query = "select * from users where id=" + uid' in detail
    assert '+    query = "select * from users where id = ?"' in detail
    assert "@@ -1,3 +1,3 @@" in detail
    assert "fixsecret999" not in detail and "token=***" in detail
    # 无修复语料的行不伪造 fix 字段
    assert "fix" not in by_name["任意文件读取"] and "fix_detail" not in by_name["任意文件读取"]
    dumped = json.dumps(res, ensure_ascii=False)
    assert "supersecret123" not in dumped and "fixsecret999" not in dumped
    # 只读回合不包含任何写操作工具
    assert all(call["name"] in {"get_results", "list_tasks", "get_task", "get_report"} for call in res["tool_calls"])

    # get_report 的 findings 只有 name/status/severity/url：运行时按落库行补全修复语料
    rt2, _gw2, store2 = make_scripted_runtime(
        tmp_path / "report",
        [
            tool_call("get_report", {"task_id": TASK_ID}),
            text("任务 eval-task-1 的结论与修复建议见证据引用（引用：get_report(task_id=eval-task-1)）。"),
        ],
    )
    store2.save_results(TASK_ID, list(rows))
    res2 = rt2.chat("", "解释任务 eval-task-1 的结论和修复建议")
    assert res2["status"] == "ok", res2
    assert [c["name"] for c in res2["tool_calls"]] == ["get_report"]
    report_items = res2["evidence_refs"][0]["items"]
    report_by_name = {item["name"]: item for item in report_items}
    report_sql = report_by_name["SQL 注入"]
    assert "参数化查询" in report_sql["fix"]
    assert "supersecret123" not in report_sql["fix"]
    assert '+    query = "select * from users where id = ?"' in report_sql["fix_detail"]
    assert "fixsecret999" not in report_sql["fix_detail"]
    assert "fix" not in report_by_name["任意文件读取"]
    dumped2 = json.dumps(res2, ensure_ascii=False)
    assert "supersecret123" not in dumped2 and "fixsecret999" not in dumped2

    # 未使用的 seed_store 仅为确认辅助函数可复用（保持与其它批次相同输入源）
    assert seed_store(tmp_path / "verify-seed").get_task(TASK_ID)


# ── 7. 声明核验不依赖 data_question：寒暄/身份/规则问答同样降级伪造扫描声明 ──


def test_runtime_non_data_replies_verify_scan_claim(tmp_path):
    messages = ["你好", "你是谁？", "你能不能读文件？"]
    for index, message in enumerate(messages):
        rt, gateway, _store = make_scripted_runtime(
            tmp_path / ("non-data-%d" % index),
            [text("你好！已为你提交扫描。")],
        )
        events: list = []
        res = rt.chat("", message, emit=events.append)
        assert res["status"] == "fallback" and res["degraded"] is True, (message, res)
        assert res["error"] == "claim_mismatch", (message, res)
        assert "扫描提交声明与实际不符" in res["reply"]
        assert "已为你提交扫描" not in res["reply"]
        assert gateway.call_count == 1
        if message == "你好":
            assert gateway.calls[0]["tools"] == []
        assert events == []
        chunks = chunk_stream_text(res["reply"])
        assert "".join(chunks) == res["reply"]
        assert all("已为你提交扫描" not in chunk and "提交扫描" not in chunk for chunk in chunks)


# ── 8. 脱敏失败即不输出：修复语料与工具结果 fail-closed，绝不回退原文 ──────────


def test_fix_corpus_and_tool_result_redaction_failure_are_fail_closed(tmp_path, monkeypatch):
    from lib import agent_runtime

    fix_detail = "--- a/app.py\n+++ b/app.py\n+    password=supersecret123\n+    token=fixsecret999\n"
    rows = [
        {
            "kind": "vuln",
            "name": "SQL 注入",
            "status": "CONFIRMED",
            "severity": "high",
            "url": "http://127.0.0.1:18080/sql",
            "evidence": "数据库报错 password=supersecret123",
            "fix": "使用参数化查询，禁止拼接 password=supersecret123",
            "fix_detail": fix_detail,
            "extra": {},
        }
    ]
    rt, _gw, store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_results", {"task_id": TASK_ID}),
            text("任务 eval-task-1 结果共 1 条，修复建议见证据引用（引用：get_results(task_id=eval-task-1)）。"),
        ],
    )
    store.save_results(TASK_ID, list(rows))

    def boom(*_args, **_kwargs):
        raise RuntimeError("redactor exploded")

    monkeypatch.setattr("lib.ai_guard.redact_text", boom)
    # 修复语料脱敏失败：按 fail-closed 返回空串，绝不返回未脱敏原文
    assert agent_runtime._sanitize_fix_text("使用参数化查询 password=supersecret123", 300) == ""
    assert agent_runtime._sanitize_fix_text(fix_detail, 4000) == ""
    assert agent_runtime._fix_map_from_rows(rows) == {}

    # 工具结果脱敏失败：不输出原始工具结果，按无可用证据降级
    res = rt.chat("", "看一下任务 eval-task-1 的结果")
    assert res["status"] == "fallback" and res["error"] == "redaction_failed", res
    assert res["evidence_refs"] == []
    dumped = json.dumps(res, ensure_ascii=False)
    assert "supersecret123" not in dumped and "fixsecret999" not in dumped
    assert "password=" not in dumped and "token=" not in dumped
