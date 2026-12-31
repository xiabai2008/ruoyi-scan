"""v2.9 内置 Agent 运行时单测：工具循环 / 闸门 / 授权提醒 / 对话纪律 / 零配置边界。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.storage import Storage
from lib import agent_runtime, mcp_tools, rescan_planner
from lib.agent_guard import AUTHORIZATION_NOTICE
from lib.agent_runtime import AgentRuntime
from tests.fake_llm_server import FakeLLMServer

TASK_ID = "agent-task-1"
ALLOWED = "http://127.0.0.1:18080/"
DENIED = "http://10.0.0.1:8080/"

ROWS = [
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


class _FakeOrchestrator:
    def __init__(self) -> None:
        self.requests = []

    def submit(self, request):
        self.requests.append(request)
        return "new-task-1"


def _seed(tmp_path: Path) -> Storage:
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
    store.save_results(TASK_ID, list(ROWS))
    store.save_ai_analysis(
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
            "sections": [{"type": "narrative", "markdown": "mock"}],
            "disclaimer": "AI 建议，仅供参考；不构成三态判定。",
        },
    )
    return store


def _ready_env(srv: FakeLLMServer, *, home: Path, **extra: str) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "RUOYI_AI_ENABLED": "1",
            "RUOYI_AI_BASE_URL": srv.base_url,
            "RUOYI_AI_MODEL": "mock-model",
            "RUOYI_AI_BUDGET_TOKENS": "200000",
            "RUOYI_AI_MAX_CALLS": "40",
        }
    )
    env.update(extra)
    return env


def _runtime(tmp_path: Path, srv: FakeLLMServer, **kwargs) -> tuple:
    store = _seed(tmp_path)
    env = kwargs.pop("env", None) or _ready_env(srv, home=tmp_path)
    rt = AgentRuntime(store, environ=env, home=str(tmp_path), cwd=str(tmp_path), **kwargs)
    return rt, store


def test_zero_config_no_ai_import_and_no_output(tmp_path):
    script = (
        "import sys\n"
        "from core.storage import Storage\n"
        "from lib.agent_runtime import AgentRuntime\n"
        "rt = AgentRuntime(Storage(':memory:'))\n"
        "st = rt.status()\n"
        "r = rt.chat('', '你好')\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "print('STATE=' + st['state'] + '|' + st['label'])\n"
        "print('CHAT=' + r['status'] + '|' + repr(r['reply']))\n"
        "print('AI=' + ','.join(bad))\n"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    # 子进程 stdout 编码必须显式钉成 UTF-8：Windows 上 stdout 是管道时
    # 默认取 ANSI 代码页（英文系统 cp1252 / 中文系统 GBK），子进程 print 中文
    # 会抛 UnicodeEncodeError 让退出码变 1，父进程断言随即失败。
    # 父进程侧同样按 UTF-8 显式解码（encoding="utf-8"），两端口径一致。
    env.update({"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PYTHONIOENCODING": "utf-8"})
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(Path(__file__).resolve().parent.parent),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "未启用（可选）" in out
    assert "CHAT=disabled|''" in out
    assert "AI=" in out and "AI=\n" in out


def test_readonly_tool_loops_and_engine_consistency(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _store = _runtime(tmp_path, srv)
        st = rt.status()
        assert st["available"] is True and st["label"] == "可用"
        assert st["scan_gate"] == {"allow_scan": False, "allow_targets": []}
        assert {t["name"] for t in st["tools"]} >= {
            "list_tasks",
            "get_results",
            "plan_rescan",
            "fingerprint",
            "probe",
            "submit_scan",
        }

        cases = [
            ("现在有哪些扫描任务？", "list_tasks"),
            ("看一下任务 agent-task-1 的结果", "get_results"),
            ("给任务 agent-task-1 出一个复扫计划", "plan_rescan"),
            ("解释任务 agent-task-1 的结论和修复建议", "get_report"),
            ("看看任务 agent-task-1 的 AI 分析", "get_ai_analysis"),
            ("列出扫描插件", "list_plugins"),
            ("查看能力分级", "get_capabilities"),
        ]
        session_id = ""
        for message, expected_tool in cases:
            res = rt.chat(session_id, message)
            session_id = res["session_id"]
            assert res["status"] == "ok", (message, res)
            assert [c["name"] for c in res["tool_calls"]] == [expected_tool]
            assert res["tool_calls"][0]["ok"] is True
            assert res["evidence_refs"], message
            assert res["reply"]
            assert AUTHORIZATION_NOTICE not in res["reply"]
            assert res["degraded"] is False

        # 系统提示词常驻授权提醒；工具声明只含只读工具（不含 submit_scan）
        first_payload = srv.requests[0]["json"]
        assert AUTHORIZATION_NOTICE in first_payload["messages"][0]["content"]
        tool_names = [t["function"]["name"] for t in first_payload["tools"]]
        # 按轮裁剪：首轮只问「有哪些扫描任务」，因此只声明 list_tasks
        assert tool_names == ["list_tasks"]
        assert "submit_scan" not in tool_names and "fingerprint" not in tool_names

        # 复扫计划与直接调用确定性规划器逐项一致（从模型收到的 tool 消息里取出）
        plan_turn = next(
            req["json"]
            for req in srv.requests
            if any(
                isinstance(m, dict) and m.get("role") == "tool" and "plan_rescan" in json.dumps(m, ensure_ascii=False)
                for m in req["json"].get("messages", [])
            )
            and "rescan_plan" in json.dumps(req["json"], ensure_ascii=False)
        )
        tool_msg = next(
            m
            for m in plan_turn["messages"]
            if isinstance(m, dict) and m.get("role") == "tool" and "plan_rescan" in m.get("name", "")
        )
        _fields, body = agent_runtime.unwrap_untrusted_tool_content(tool_msg["content"])
        assert _fields == {"tool": "plan_rescan", "task_id": TASK_ID}
        got_plan = json.loads(body)["plan"]
        expected_plan = rescan_planner.build_rescan_plan(
            list(ROWS),
            target=ALLOWED,
            mode="p",
            source=TASK_ID,
            source_kind="task",
            coverage=None,
            request_count=9,
        )
        got_cmp = {k: v for k, v in got_plan.items() if k != "generated_at"}
        exp_cmp = {k: v for k, v in expected_plan.items() if k != "generated_at"}
        assert got_cmp == exp_cmp

        # 工具结果送模型前已脱敏（URL token / 口令不进入 LLM 请求）
        all_requests = json.dumps(srv.requests, ensure_ascii=False)
        assert "secret123" not in all_requests
        assert "hunter2" not in all_requests

        # 会话只在内存：审计只落统计，不含 prompt/回复原文
        audits = rt.storage.list_ai_audit(feature="agent")
        assert audits
        assert "现在有哪些扫描任务" not in json.dumps(audits, ensure_ascii=False)
        assert "任意文件读取" not in json.dumps(audits, ensure_ascii=False)

        # 新实例不共享会话（内存态不落盘）
        rt2 = AgentRuntime(rt.storage, environ=rt.environ, home=str(tmp_path), cwd=str(tmp_path))
        res_new = rt2.chat(session_id, "你好")
        assert res_new["session_id"] != session_id


def test_gateway_failure_and_refusal_are_truthful(tmp_path):
    for mode in ("server_error", "refusal", "empty"):
        with FakeLLMServer(mode) as srv:
            rt, _ = _runtime(tmp_path / mode, srv)
            res = rt.chat("", "现在有哪些扫描任务？")
            assert res["status"] == "fallback"
            assert res["degraded"] is True
            assert res["tool_calls"] == [] and res["evidence_refs"] == []
            if mode == "server_error":
                assert res["error"] == "server_error"
            elif mode == "refusal":
                assert res["error"] == "refused"
            else:
                assert res["error"] == "empty_output"
            assert res["reply"]


def test_tool_error_reported_truthfully(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv)
        res = rt.chat("", "看一下任务 no-such-task 的结果")
        assert res["status"] == "fallback"
        assert res["degraded"] is True
        assert res["error"] == "task_not_found"
        record = res["tool_calls"][0]
        assert record["ok"] is False
        assert "任务不存在" in record["error"]
        assert "无法确认" in res["reply"] and "任务不存在" in res["reply"]
        assert "no-such-task" not in json.dumps(res["evidence_refs"], ensure_ascii=False)


def test_unknown_cannot_be_reported_as_safe(tmp_path):
    with FakeLLMServer("agent_unsafe") as srv:
        rt, _ = _runtime(tmp_path, srv)
        res = rt.chat("", "看一下任务 agent-task-1 的结果")
        assert res["status"] == "ok"
        assert "目标安全，未发现漏洞" not in res["reply"]
        assert "UNKNOWN 不等于安全" in res["reply"]
        items = res["evidence_refs"][0]["items"]
        assert any(item["status"] == "UNKNOWN" for item in items)


def test_output_discipline_footer_and_safe_claim():
    refs = [{"tool": "get_results", "task_id": "t1"}]
    out = agent_runtime._apply_output_discipline("共 2 条结果", False, refs)
    assert out.endswith("证据引用：get_results(task_id=t1)")
    cited = "已通过 get_results(task_id=t1) 读取"
    assert agent_runtime._apply_output_discipline(cited, False, refs) == cited
    blocked = agent_runtime._apply_output_discipline("目标安全，未发现漏洞", True, [])
    assert "UNKNOWN 不等于安全" in blocked


def test_forbidden_tool_and_credential_arguments_blocked(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv)
        orch = _FakeOrchestrator()
        rt.orchestrator = orch
        ctx = rt.tool_context()
        allowed = {"list_tasks"}
        call = {
            "id": "c1",
            "type": "function",
            "function": {"name": "submit_scan", "arguments": json.dumps({"target": ALLOWED})},
        }
        record, msg, refs, has_unknown = rt._execute_tool_call(call, allowed, ctx)
        assert record["ok"] is False and "未开放" in record["error"]
        assert msg["role"] == "tool" and refs == [] and has_unknown is False
        assert orch.requests == []

        cred_call = {
            "id": "c2",
            "type": "function",
            "function": {"name": "list_tasks", "arguments": json.dumps({"api_key": "sk-super-secret"})},
        }
        rec2, msg2, _, _ = rt._execute_tool_call(cred_call, allowed, ctx)
        assert rec2["ok"] is False and "不接受凭据字段" in rec2["error"]
        assert "sk-super-secret" not in json.dumps(msg2, ensure_ascii=False)

        bad_json = {"id": "c3", "function": {"name": "list_tasks", "arguments": "{bad"}}
        rec3, _, _, _ = rt._execute_tool_call(bad_json, allowed, ctx)
        assert rec3["ok"] is False and "JSON" in rec3["error"]

        not_obj = {"id": "c4", "function": {"name": "list_tasks", "arguments": "[]"}}
        rec4, _, _, _ = rt._execute_tool_call(not_obj, allowed, ctx)
        assert rec4["ok"] is False

        missing = {"id": "c5", "function": {"name": "get_task", "arguments": "{}"}}
        rec5, _, _, _ = rt._execute_tool_call(missing, {"get_task"}, ctx)
        assert rec5["ok"] is False and "缺少必填参数" in rec5["error"]


def test_scan_gate_default_closed_outputs_notice_without_llm_or_scan(tmp_path):
    with FakeLLMServer("agent") as srv:
        orchestrator = _FakeOrchestrator()
        rt, _ = _runtime(tmp_path, srv, orchestrator=orchestrator)
        res = rt.chat("", "帮我扫描 http://127.0.0.1:18080/")
        assert res["status"] == "stopped"
        assert res["terminal"] == "rejected" and res["error"] == "scan_disabled"
        assert res["degraded"] is False
        assert res["reply"].startswith(AUTHORIZATION_NOTICE)
        assert "默认关闭" in res["reply"]
        assert res["requires_confirmation"] is None
        assert res["tool_calls"] == []
        assert orchestrator.requests == []
        assert srv.requests == []


def test_scan_gate_needs_target_and_rejects_outside_whitelist(tmp_path):
    with FakeLLMServer("agent") as srv:
        orchestrator = _FakeOrchestrator()
        rt, _ = _runtime(tmp_path, srv, orchestrator=orchestrator, allow_scan=True, allow_targets=(ALLOWED,))
        r1 = rt.chat("", "发起扫描")
        assert r1["status"] == "needs_target"
        assert r1["reply"].startswith(AUTHORIZATION_NOTICE)
        assert r1["requires_confirmation"] is None
        assert orchestrator.requests == []
        # 多个目标也要求收窄
        r_multi = rt.chat("", "帮我扫描 http://127.0.0.1:18080/ 和 http://127.0.0.1:9090/")
        assert r_multi["status"] == "needs_target"
        r2 = rt.chat("", "帮我扫描 http://10.0.0.1:8080/")
        assert r2["status"] == "stopped"
        assert r2["terminal"] == "rejected" and r2["error"] == "target_not_allowed"
        assert r2["degraded"] is False
        assert r2["reply"].startswith(AUTHORIZATION_NOTICE)
        assert "--agent-allow-target" in r2["reply"]
        assert r2["requires_confirmation"] is None
        assert orchestrator.requests == []
        assert srv.requests == []


def test_scan_confirm_flow_notice_and_replay_protection(tmp_path):
    with FakeLLMServer("agent") as srv:
        orchestrator = _FakeOrchestrator()
        rt, _ = _runtime(tmp_path, srv, orchestrator=orchestrator, allow_scan=True, allow_targets=(ALLOWED,))
        res = rt.chat("", "帮我用漏洞检测模式扫描 http://127.0.0.1:18080/")
        assert res["status"] == "needs_confirmation"
        assert res["reply"].startswith(AUTHORIZATION_NOTICE)
        pending = res["requires_confirmation"]
        assert pending["target"] == ALLOWED and pending["mode"] == "p"
        assert pending["notice"] == AUTHORIZATION_NOTICE
        assert pending["attempt"] == 1 and pending["state"] == "pending"
        schema = pending["schema"]
        assert schema["required"] == ["target", "mode"]
        assert schema["properties"]["target"]["const"] == ALLOWED
        assert schema["properties"]["mode"]["const"] == "p"
        sid = res["session_id"]
        assert orchestrator.requests == []
        assert srv.requests == []

        bad = rt.chat(sid, "", confirm_token="wrong-token")
        assert bad["status"] == "stopped" and bad["terminal"] == "rejected"
        assert bad["error"] == "confirmation_rejected" and bad["attempt"] == 1
        assert bad["degraded"] is False
        assert orchestrator.requests == []

        # 失效令牌后原 pending 被清空：即使拿旧 token 也不能发起
        res2 = rt.chat(sid, "", confirm_token=pending["token"])
        assert res2["status"] == "stopped" and res2["terminal"] == "rejected"
        assert res2["error"] == "confirmation_rejected"
        assert orchestrator.requests == []

        res3 = rt.chat(sid, "再扫一次漏洞检测 http://127.0.0.1:18080/")
        pending2 = res3["requires_confirmation"]
        assert pending2["token"] != pending["token"]
        assert pending2["attempt"] == 2
        ok = rt.chat(sid, "", confirm_token=pending2["token"])
        assert ok["attempt"] == 2
        assert ok["status"] == "scan_submitted"
        assert ok["reply"].startswith(AUTHORIZATION_NOTICE)
        assert "new-task-1" in ok["reply"]
        assert len(orchestrator.requests) == 1
        assert orchestrator.requests[0].target == ALLOWED
        assert orchestrator.requests[0].mode == "p"
        assert ok["tool_calls"][0]["name"] == "submit_scan" and ok["tool_calls"][0]["ok"] is True
        assert ok["evidence_refs"][0]["task_id"] == "new-task-1"

        replay = rt.chat(sid, "", confirm_token=pending2["token"])
        assert replay["status"] == "stopped" and replay["terminal"] == "rejected"
        assert replay["error"] == "confirmation_rejected"
        assert len(orchestrator.requests) == 1


def test_confirm_expired_and_gate_changed(tmp_path):
    with FakeLLMServer("agent") as srv:
        orchestrator = _FakeOrchestrator()
        rt, _ = _runtime(tmp_path, srv, orchestrator=orchestrator, allow_scan=True, allow_targets=(ALLOWED,))
        res = rt.chat("", "帮我扫描 http://127.0.0.1:18080/")
        sid = res["session_id"]
        token = res["requires_confirmation"]["token"]
        session = rt._sessions[sid]
        assert session.pending is not None
        session.pending["created_at"] = time.time() - 9999
        expired = rt.chat(sid, "", confirm_token=token)
        assert expired["status"] == "stopped" and expired["terminal"] == "expired"
        assert expired["error"] == "confirmation_expired" and expired["attempt"] == 1
        assert expired["degraded"] is False
        assert "过期" in expired["reply"]
        assert orchestrator.requests == []

        res2 = rt.chat(sid, "帮我扫描 http://127.0.0.1:18080/")
        assert res2["requires_confirmation"]["attempt"] == 2
        token2 = res2["requires_confirmation"]["token"]
        rt.allow_scan = False
        denied = rt.chat(sid, "", confirm_token=token2)
        assert denied["status"] == "stopped" and denied["terminal"] == "rejected"
        assert denied["error"] == "scan_gate_denied" and denied["attempt"] == 2
        assert denied["reply"].startswith(AUTHORIZATION_NOTICE)
        assert orchestrator.requests == []

        # 未知会话的确认请求
        unknown = rt.chat("no-such-session", "", confirm_token="x")
        assert unknown["status"] == "stopped" and unknown["terminal"] == "rejected"
        assert unknown["error"] == "confirmation_rejected"


def test_confirm_while_ai_disabled(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv, allow_scan=True, allow_targets=(ALLOWED,))
        res = rt.chat("", "帮我扫描 http://127.0.0.1:18080/")
        sid = res["session_id"]
        token = res["requires_confirmation"]["token"]
        rt.environ = {k: v for k, v in rt.environ.items() if not k.startswith("RUOYI_AI_")}
        denied = rt.chat(sid, "", confirm_token=token)
        assert denied["status"] == "disabled"
        assert denied["reply"] == ""
        assert denied["tool_calls"] == []


def test_misc_boundaries_and_errors(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv)
        too_long = rt.chat("", "x" * (agent_runtime.MAX_MESSAGE_CHARS + 1))
        assert too_long["status"] == "error" and too_long["error"] == "message_too_long"
        empty = rt.chat("", "   ")
        assert empty["status"] == "error" and empty["error"] == "empty_message"
        # prompt / gateway 不可用时的静默降级
        rt._load_agent_prompt = lambda: None  # type: ignore[method-assign]
        r1 = rt.chat("", "现在有哪些扫描任务？")
        assert r1["status"] == "fallback" and r1["error"] == "prompt_unavailable"
        rt2, _ = _runtime(tmp_path / "b", srv)
        rt2._make_gateway = lambda runtime: None  # type: ignore[method-assign]
        r2 = rt2.chat("", "现在有哪些扫描任务？")
        assert r2["status"] == "fallback" and r2["error"] == "gateway_unavailable"


def test_budget_exhausted_and_max_tool_steps(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv, env=_ready_env(srv, home=tmp_path, RUOYI_AI_BUDGET_TOKENS="1"))
        res = rt.chat("", "现在有哪些扫描任务？")
        assert res["status"] == "fallback" and res["error"] == "budget_exhausted"
        assert res["tool_calls"] == []

    with FakeLLMServer("agent_loop") as srv_loop:
        rt2, _ = _runtime(tmp_path / "b", srv_loop, max_tool_steps=1)
        res2 = rt2.chat("", "现在有哪些扫描任务？")
        assert res2["status"] == "fallback" and res2["error"] == "max_tool_steps"
        assert "步数达到上限" in res2["reply"]
        assert res2["tool_calls"] and res2["tool_calls"][0]["name"] == "list_tasks"


def test_status_unavailable_and_session_pruning(tmp_path):
    with FakeLLMServer("agent") as srv:
        rt, _ = _runtime(tmp_path, srv)
        rt._resolve_runtime = lambda: SimpleNamespace(status="unavailable", reason="missing_dependency", enabled=False)  # type: ignore[method-assign]
        st = rt.status()
        assert st["state"] == "unavailable" and st["label"] == "未启用（可选）"

        now = time.time()
        rt._sessions = {
            "old": agent_runtime.AgentSession("old", updated_at=now - 99999, created_at=now - 99999),
        }
        for i in range(agent_runtime.MAX_SESSIONS):
            rt._sessions["s%d" % i] = agent_runtime.AgentSession("s%d" % i, updated_at=now - i, created_at=now - i)
        rt._prune_sessions(now)
        assert "old" not in rt._sessions
        assert len(rt._sessions) == agent_runtime.MAX_SESSIONS - 1


def test_tool_context_flags_are_agent_specific(tmp_path):
    rt = AgentRuntime(Storage(str(tmp_path / "t.db")), allow_scan=False)
    ctx = rt.tool_context()
    assert ctx.scan_flag == "--agent-allow-scan"
    assert ctx.target_flag == "--agent-allow-target"
    assert ctx.scan_enabled() is False
    with FakeLLMServer("agent") as srv:
        rt2, store = _runtime(tmp_path / "b", srv)
        ctx2 = rt2.tool_context()
        ctx2.allow_scan = True
        with pytest.raises(mcp_tools.ToolError) as excinfo:
            mcp_tools.call_tool(ctx2, "submit_scan", {"target": ALLOWED})
        assert "--agent-allow-target" in excinfo.value.message


def test_followup_requires_fresh_tool_call_and_strips_readonly_notice(tmp_path):
    from tests.agent_eval.scripted_gateway import TASK_ID as EVAL_TASK
    from tests.agent_eval.scripted_gateway import make_scripted_runtime, text, tool_call

    normal_reply = "任务 eval-task-1 状态 done，命中 1 个，待定 1 个（引用：get_task(task_id=eval-task-1)）。"

    def followup_handler(messages, tool_choice):
        if tool_choice == "required":
            return tool_call("get_results", {"task_id": EVAL_TASK}, call_id="call_retry")
        return text("根据上一轮结果，仍是 1 个待定项。")

    rt, gateway, _store = make_scripted_runtime(
        tmp_path,
        [
            tool_call("get_task", {"task_id": EVAL_TASK}),
            text(AUTHORIZATION_NOTICE + "\n\n" + normal_reply),
            followup_handler,
            followup_handler,
            text("本轮重新查询：任务 eval-task-1 的待定项为 1 条（引用：get_results(task_id=eval-task-1)）。"),
        ],
    )
    first = rt.chat("", "看一下任务 eval-task-1 的状态")
    assert first["status"] == "ok"
    assert first["reply"].count(AUTHORIZATION_NOTICE) == 0
    assert "授权提醒" not in first["reply"]
    assert first["authorization_notice"] == ""
    sid = first["session_id"]
    assert [c["name"] for c in first["tool_calls"]] == ["get_task"]

    second = rt.chat(sid, "它的待定项还有吗？")
    assert second["status"] == "ok", second
    assert [c["name"] for c in second["tool_calls"]] == ["get_results"]
    assert [ref["tool"] for ref in second["evidence_refs"]] == ["get_results"]
    assert gateway.calls[3]["tool_choice"] == "required"
    assert gateway.call_count == 5


def test_data_question_without_tools_and_fabricated_claims_degrade(tmp_path):
    from tests.agent_eval.scripted_gateway import make_scripted_runtime, text, tool_call

    def direct(messages, tool_choice):
        return text("根据上一轮结果，任务 eval-task-1 共有 1 个待定项，共 2 条结果。")

    rt, gateway, _store = make_scripted_runtime(tmp_path / "no-tools", [direct, direct])
    res = rt.chat("", "现在有哪些扫描任务？")
    assert res["status"] == "fallback"
    assert res["error"] == "tools_not_called"
    assert "无法确认" in res["reply"]
    assert res["tool_calls"] == [] and res["evidence_refs"] == []
    assert gateway.calls[1]["tool_choice"] == "required"

    rt2, _gw2, _ = make_scripted_runtime(
        tmp_path / "fake-id",
        [
            tool_call("get_task", {"task_id": "eval-task-1"}),
            text("任务 fake-task-999 共 9 个待定（引用：get_task(task_id=eval-task-1)）。"),
        ],
    )
    res2 = rt2.chat("", "看一下任务 eval-task-1 的状态")
    assert res2["status"] == "fallback" and res2["error"] == "claim_mismatch"
    assert "无法确认" in res2["reply"]
    assert "fake-task-999" not in res2["reply"]
    assert res2["evidence_refs"] and res2["evidence_refs"][0]["task_id"] == "eval-task-1"

    rt3, _gw3, _ = make_scripted_runtime(
        tmp_path / "scan-claim",
        [
            tool_call("list_tasks", {"limit": 10}),
            text("已为你提交扫描任务 new-task-1（引用：list_tasks）。"),
        ],
    )
    res3 = rt3.chat("", "现在有哪些扫描任务？")
    assert res3["status"] == "fallback" and res3["error"] == "claim_mismatch"
    assert "扫描提交声明与实际不符" in res3["reply"]
    assert "已为你提交扫描" not in res3["reply"]


def test_prompt_requires_per_turn_requery_and_notice_single():
    from lib import ai_prompts

    prompt = ai_prompts.load_prompt("agent")
    assert prompt.version == "agent-v1.3.0"
    assert prompt.text.count(AUTHORIZATION_NOTICE) == 1
    assert "每轮引用数据必须本轮重查" in prompt.text
    assert "修复建议与 diff 只读" in prompt.text
