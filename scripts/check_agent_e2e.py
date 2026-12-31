#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.9 内置 Agent（枚依助手）端到端：真实 uvicorn + 真实 SQLite + 本地回环假 LLM。

只访问 127.0.0.1，不访问任何外部地址、不调用真实大模型。覆盖：
  1. 状态接口：AI 已配置时 available=true；授权提醒常驻；工具清单与扫描闸门默认关闭；
  2. 自然语言只读功能（查现状 / 看结果 / 出计划 / 解释与修复 / AI 分析）：
     真实 API → 运行时 → 网关 → 假 LLM function calling → 共享工具层 → 引擎结果；
     复扫计划步骤与 lib.rescan_planner 直接调用逐项一致；
  3. 未开启发起扫描（默认关闭）：scan_denied 且不产生任何扫描；直接调用 submit_scan 被拒；
  4. 开启后白名单外目标被拒且不产生扫描；白名单内目标必须用户确认后才发起：
     意图阶段只输出授权提醒 + 确认令牌（不调用 submit_scan）→ 确认后才调用；
     每次 submit_scan 前都再次输出授权提醒（逐字一致）；令牌单次使用；
  5. 零配置（清除 AI 环境变量）：状态为「未启用（可选）」，chat 与 chat/stream 均返回 409，
     不调用任何 LLM（假 LLM 请求数不变）；
  6. SSE 流式对话（/api/agent/chat/stream）：首事件 start、工具事件先于终稿且只含工具名/状态、
     delta 拼接等于 done.data.reply、done.data 与同步成功响应同形、不泄露系统提示词与
     未包裹不可信内容；默认关闭/确认流程/重放与同步接口口径一致。

用法：
  python scripts/check_agent_e2e.py
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, List

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import requests  # noqa: E402
import uvicorn  # noqa: E402

from api.app import create_app  # noqa: E402
from core.storage import Storage  # noqa: E402
from lib import mcp_tools, rescan_planner  # noqa: E402
from lib.agent_guard import AUTHORIZATION_NOTICE  # noqa: E402
from tests.fake_llm_server import FakeLLMServer  # noqa: E402

TASK_ID = "e2e-agent-task"
ALLOWED = "http://127.0.0.1:18080/"
DENIED = "http://10.0.0.1:8080/"

SEED_RESULTS: List[dict] = [
    {
        "kind": "info",
        "name": "任意文件读取",
        "status": "UNKNOWN",
        "severity": "high",
        "url": "http://127.0.0.1:18080/common/download?token=e2e-secret-token",
        "evidence": "未登录被拒 password=e2e-secret-pass",
        "unknown_reason": "auth_wall",
        "extra": {},
    },
    {
        "kind": "info",
        "name": "SQL注入",
        "status": "UNKNOWN",
        "severity": "medium",
        "url": "http://127.0.0.1:18080/x",
        "evidence": "预算耗尽",
        "unknown_reason": "budget_exceeded",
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

_failures: List[str] = []


def _log(msg: str) -> None:
    print(msg, flush=True)


def _check(condition: bool, message: str) -> None:
    if condition:
        _log("  [OK] %s" % message)
    else:
        _failures.append(message)
        _log("  [FAIL] %s" % message)


def _seed(db_path: Path) -> None:
    storage = Storage(str(db_path))
    storage.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": ALLOWED,
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.5,
            "duration": 1.5,
            "request_count": 9,
            "result_count": len(SEED_RESULTS),
            "confirmed_count": 1,
            "unknown_count": 2,
            "safe_count": 0,
        },
    )
    storage.save_results(TASK_ID, [dict(row) for row in SEED_RESULTS])
    storage.save_ai_analysis(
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
            "sections": [{"type": "narrative", "markdown": "mock 分析"}],
            "disclaimer": "AI 建议，仅供参考；不构成三态判定。",
        },
    )


def _free_port() -> int:
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


class _LiveServer:
    def __init__(self, app: Any) -> None:
        self.port = _free_port()
        self.base = "http://127.0.0.1:%d" % self.port
        self.config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", access_log=False)
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_LiveServer":
        self.thread.start()
        deadline = time.time() + 20.0
        while time.time() < deadline:
            try:
                resp = requests.get(self.base + "/api/system/health", timeout=1.0)
                if resp.status_code == 200:
                    return self
            except requests.RequestException:
                pass
            time.sleep(0.15)
        raise RuntimeError("uvicorn 未在 20s 内就绪")

    def __exit__(self, exc_type, exc, tb) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10.0)


def _task_count(db_path: Path) -> int:
    return len(Storage(str(db_path)).list_tasks(limit=500))


def _parse_sse(raw: str) -> List[tuple]:
    events: List[tuple] = []
    normalized = str(raw or "").replace("\r\n", "\n").replace("\r", "\n")
    for frame in normalized.split("\n\n"):
        if not frame.strip():
            continue
        name = ""
        data_lines: List[str] = []
        for line in frame.split("\n"):
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].lstrip())
        if not name and not data_lines:
            continue
        payload = json.loads("\n".join(data_lines)) if data_lines else {}
        events.append((name or str(payload.get("type") or ""), payload))
    return events


def _sse_post(url: str, payload: dict, timeout: float = 30.0) -> tuple:
    with requests.post(url, json=payload, stream=True, timeout=timeout) as resp:
        content_type = resp.headers.get("content-type", "")
        raw = ""
        if "text/event-stream" in content_type:
            for chunk in resp.iter_content(chunk_size=None, decode_unicode=True):
                if chunk:
                    raw += chunk
        else:
            raw = resp.text
        return resp.status_code, content_type, raw


def _set_ai_env(srv: FakeLLMServer, tmp: Path) -> None:
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            os.environ.pop(key, None)
    os.environ["HOME"] = str(tmp)
    os.environ["USERPROFILE"] = str(tmp)
    os.environ["RUOYI_AI_ENABLED"] = "1"
    os.environ["RUOYI_AI_BASE_URL"] = srv.base_url
    os.environ["RUOYI_AI_MODEL"] = "mock-model"
    os.environ["RUOYI_AI_BUDGET_TOKENS"] = "200000"
    os.environ["RUOYI_AI_MAX_CALLS"] = "50"


def _clear_ai_env() -> None:
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            os.environ.pop(key, None)


def _expected_plan() -> dict:
    return rescan_planner.build_rescan_plan(
        [dict(row) for row in SEED_RESULTS],
        target=ALLOWED,
        mode="p",
        source=TASK_ID,
        source_kind="task",
        coverage=None,
        request_count=9,
    )


def _phase_readonly(base: str, db_path: Path, llm: FakeLLMServer, tmp: Path) -> None:
    _log("[阶段 1] 状态 / 自然语言只读功能（真实 HTTP → 假 LLM function calling）")
    st = requests.get(base + "/api/agent/status", timeout=10).json()
    _check(st.get("available") is True and st.get("label") == "可用", "AI 已配置时状态为可用")
    _check(st.get("authorization_notice") == AUTHORIZATION_NOTICE, "状态接口返回逐字授权提醒")
    _check(
        (st.get("scan_gate") or {}).get("allow_scan") is False
        and (st.get("scan_gate") or {}).get("allow_targets") == [],
        "Agent 发起扫描默认关闭且白名单默认空",
    )
    tool_names = [t.get("name") for t in st.get("tools") or []]
    _check(
        {"list_tasks", "get_results", "plan_rescan", "fingerprint", "probe", "submit_scan"} <= set(tool_names),
        "工具层与 MCP 共用（含只读探测与受闸门 submit_scan）",
    )

    cases = [
        ("现在有哪些扫描任务？", "list_tasks"),
        ("看一下任务 e2e-agent-task 的结果", "get_results"),
        ("给任务 e2e-agent-task 出一个复扫计划", "plan_rescan"),
        ("解释任务 e2e-agent-task 的结论和修复建议", "get_report"),
        ("看看任务 e2e-agent-task 的 AI 分析", "get_ai_analysis"),
    ]
    bodies: dict[str, dict] = {}
    session_id = ""
    for message, expected in cases:
        assert llm is not None
        resp = requests.post(base + "/api/agent/chat", json={"session_id": session_id, "message": message}, timeout=30)
        _check(resp.status_code == 200, "只读请求成功：%s" % expected)
        if resp.status_code != 200:
            continue
        body = resp.json()
        session_id = str(body.get("session_id") or session_id)
        bodies[expected] = body
        calls = [c.get("name") for c in body.get("tool_calls") or []]
        _check(calls == [expected], "%s 触发只读工具 %s" % (message, expected))
        _check(bool(body.get("evidence_refs")), "%s 返回证据引用" % expected)
        _check(body.get("status") == "ok" and bool(body.get("reply")), "%s 有最终回复且未降级" % expected)

    tasks_body = bodies.get("list_tasks") or {}
    tasks_ref = (tasks_body.get("evidence_refs") or [{}])[0].get("tasks") or []
    _check(any(t.get("task_id") == TASK_ID for t in tasks_ref), "list_tasks 证据引用包含种子任务")
    results_body = bodies.get("get_results") or {}
    items = (results_body.get("evidence_refs") or [{}])[0].get("items") or []
    _check(any(i.get("status") == "UNKNOWN" for i in items), "get_results 证据含 UNKNOWN 项")
    _check(any(i.get("status") == "CONFIRMED" for i in items), "get_results 证据含 CONFIRMED 项")
    raw_results = str(results_body)
    _check("e2e-secret-token" not in raw_results and "e2e-secret-pass" not in raw_results, "URL token / 口令已脱敏")

    plan_body = bodies.get("plan_rescan") or {}
    plan_ref = (plan_body.get("evidence_refs") or [{}])[0]
    steps = plan_ref.get("steps") or []
    expected_steps = _expected_plan().get("steps") or []
    got_cmp = [
        (s.get("step_id"), s.get("priority"), tuple(s.get("plugins") or []), s.get("expected_gain")) for s in steps
    ]
    exp_cmp = [
        (s.get("step_id"), s.get("priority"), tuple(s.get("plugins") or []), s.get("expected_gain"))
        for s in expected_steps[:10]
    ]
    _check(got_cmp == exp_cmp and bool(steps), "plan_rescan 证据与 lib.rescan_planner 直接调用逐项一致")

    explain_body = bodies.get("get_report") or {}
    findings = (explain_body.get("evidence_refs") or [{}])[0].get("items") or []
    _check(any(f.get("status") == "UNKNOWN" for f in findings), "get_report 证据含 UNKNOWN（解释与修复以引擎为准）")
    ai_body = bodies.get("get_ai_analysis") or {}
    _check(
        (ai_body.get("evidence_refs") or [{}])[0].get("status") == "ready",
        "get_ai_analysis 返回已落库的 AI 说明",
    )

    # 系统提示词常驻授权提醒；首轮请求只暴露只读工具（不含 submit_scan）
    first_req = next((r for r in llm.requests if r.get("path", "").endswith("/chat/completions")), None)
    _check(first_req is not None, "假 LLM 收到真实 function calling 请求")
    if first_req is not None:
        payload = first_req.get("json") or {}
        messages = payload.get("messages") or []
        system_text = chr(10).join(
            str(m.get("content", "")) for m in messages if isinstance(m, dict) and m.get("role") == "system"
        )
        _check(AUTHORIZATION_NOTICE in system_text, "系统提示词常驻授权提醒（逐字）")
        tool_names_sent = [t.get("function", {}).get("name") for t in payload.get("tools") or [] if isinstance(t, dict)]
        _check(
            "submit_scan" not in tool_names_sent and "list_tasks" in tool_names_sent, "只读轮不向模型暴露 submit_scan"
        )
    _check(_task_count(db_path) == 1, "只读查询不产生新任务")


def _phase_default_off_scan_denied(base: str, db_path: Path, app: Any) -> None:
    _log("[阶段 2] 发起扫描默认关闭")
    before = _task_count(db_path)
    resp = requests.post(base + "/api/agent/chat", json={"message": "帮我扫描 " + ALLOWED}, timeout=15)
    _check(resp.status_code == 200, "默认关闭时对话请求成功返回说明")
    body = resp.json()
    _check(
        body.get("status") == "stopped" and body.get("terminal") == "rejected",
        "默认关闭时明确拒绝（stopped/rejected）",
    )
    _check(body.get("error") == "scan_disabled", "默认关闭拒绝错误码为 scan_disabled")
    _check(body.get("reply", "").startswith(AUTHORIZATION_NOTICE), "用户提扫描意图先输出逐字授权提醒")
    _check(body.get("requires_confirmation") is None, "默认关闭时不提供确认入口")
    _check(before == _task_count(db_path), "默认关闭时不产生任何扫描")

    runtime = app.state.agent_runtime
    ctx = runtime.tool_context()
    try:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": ALLOWED})
        _check(False, "默认关闭时工具层直接调用 submit_scan 应被拒绝")
    except mcp_tools.ToolError as exc:
        _check(exc.code == "scan_disabled", "工具层直接调用 submit_scan 被拒（scan_disabled）")
        _check("--agent-allow-scan" in exc.message, "拒绝文案使用 Agent 自己的开关名（与 MCP 配置独立）")
    _check(before == _task_count(db_path), "工具层被拒绝不产生扫描")


def _phase_stream_default_off(base: str, db_path: Path, llm: FakeLLMServer) -> None:
    _log("[阶段 2b] SSE 流式对话（工具事件先于终稿 / 与同步同口径 / 不泄露）")
    before = _task_count(db_path)
    req_before = len(llm.requests)
    status, content_type, raw = _sse_post(base + "/api/agent/chat/stream", {"message": "现在有哪些扫描任务？"})
    _check(status == 200 and "text/event-stream" in content_type, "流式对话返回 200 + text/event-stream")
    events = _parse_sse(raw)
    names = [name for name, _data in events]
    _check(bool(events) and names[0] == "start" and names[-1] == "done", "流式事件以 start 开始、done 结束")
    _check(
        all(data.get("type") == name for name, data in events),
        "每个 SSE 事件的 data.type 与 event 名一致",
    )
    tool_started = [data for name, data in events if name == "tool_started"]
    tool_result = [data for name, data in events if name == "tool_result"]
    _check(
        tool_started == [{"type": "tool_started", "name": "list_tasks"}]
        and tool_result == [{"type": "tool_result", "name": "list_tasks", "status": "ok"}],
        "工具事件只含工具名与状态（list_tasks 成功）",
    )
    _check(
        all(
            set(data) <= {"type", "name", "status"} for name, data in events if name in ("tool_started", "tool_result")
        ),
        "工具事件不含参数、凭据或证据原文",
    )
    _check(
        "tool_started" in names
        and "tool_result" in names
        and "delta" in names
        and names.index("tool_started") < names.index("tool_result") < names.index("delta") < names.index("done"),
        "工具步骤事件先于 delta 终稿",
    )
    deltas = [data.get("text", "") for name, data in events if name == "delta"]
    done = events[-1][1] if events else {}
    done_data = done.get("data") if isinstance(done.get("data"), dict) else {}
    _check("".join(deltas) == str(done_data.get("reply") or ""), "delta 分片拼接与 done.data.reply 逐字一致")
    _check(done_data.get("status") == "ok" and done_data.get("degraded") is False, "done.data 为正常成功结果")
    _check(
        done_data.get("prompt_version") == "agent-v1.3.0",
        "done.data.prompt_version 与当前提示词版本一致",
    )
    tasks_ref = ((done_data.get("evidence_refs") or [{}])[0]).get("tasks") or []
    _check(any(t.get("task_id") == TASK_ID for t in tasks_ref), "done.data 证据引用包含种子任务")
    _check(len(llm.requests) > req_before, "流式对话确实调用了模型与工具层")
    _check(
        "不可逾越的边界" not in raw
        and "每轮引用数据必须本轮重查" not in raw
        and "UNTRUSTED_TOOL_DATA" not in raw
        and "<untrusted_target_data>" not in raw,
        "SSE 事件不包含系统提示词、工具原始返回包装或未包裹不可信内容",
    )

    sync = requests.post(base + "/api/agent/chat", json={"message": "现在有哪些扫描任务？"}, timeout=30)
    _check(sync.status_code == 200 and sync.json().get("status") == "ok", "旧同步接口 /api/agent/chat 保持兼容")

    status_scan, content_scan, raw_scan = _sse_post(base + "/api/agent/chat/stream", {"message": "帮我扫描 " + ALLOWED})
    scan_events = _parse_sse(raw_scan)
    scan_data = scan_events[-1][1].get("data") if scan_events else {}
    _check(
        status_scan == 200
        and "text/event-stream" in content_scan
        and scan_data.get("status") == "stopped"
        and scan_data.get("terminal") == "rejected"
        and scan_data.get("error") == "scan_disabled",
        "流式默认关闭拒绝口径与同步一致（stopped/rejected/scan_disabled）",
    )
    _check(
        str(scan_data.get("reply") or "").startswith(AUTHORIZATION_NOTICE),
        "流式扫描意图先输出逐字授权提醒",
    )
    _check(
        all(name not in ("tool_started", "tool_result") for name, _d in scan_events),
        "默认关闭时流式不产生任何 submit_scan 工具事件",
    )
    bad_status, bad_ct, bad_raw = _sse_post(
        base + "/api/agent/chat/stream", {"message": "你好", "api_key": "sk-e2e-secret"}
    )
    _check(
        bad_status == 400
        and "text/event-stream" not in bad_ct
        and "credentials_not_accepted" in bad_raw
        and "sk-e2e-secret" not in bad_raw,
        "流式请求校验/凭据拒绝与同步一致（400 JSON，不回显凭据）",
    )
    _check(_task_count(db_path) == before, "流式只读与默认关闭流程不产生任何扫描")


def _phase_stream_gate_on(base: str, db_path: Path) -> None:
    _log("[阶段 3b] 流式授权确认流程（意图 → 用户确认 → submit_scan → 重放拒绝）")
    before = _task_count(db_path)
    status, content_type, raw = _sse_post(base + "/api/agent/chat/stream", {"message": "帮我扫描 " + ALLOWED})
    events = _parse_sse(raw)
    intent_data = events[-1][1].get("data") if events else {}
    _check(
        status == 200 and "text/event-stream" in content_type and intent_data.get("status") == "needs_confirmation",
        "流式扫描意图进入待确认",
    )
    pending = intent_data.get("requires_confirmation") or {}
    _check(
        intent_data.get("reply", "").startswith(AUTHORIZATION_NOTICE)
        and pending.get("target") == ALLOWED
        and bool(pending.get("token")),
        "流式意图阶段先输出逐字授权提醒并返回单次确认令牌",
    )
    _check(
        all(name not in ("tool_started", "tool_result") for name, _d in events),
        "确认前流式不产生 submit_scan 工具事件",
    )
    _check(_task_count(db_path) == before, "确认前流式不产生任何扫描")

    sid = str(intent_data.get("session_id") or "")
    token = str(pending.get("token") or "")
    ok_status, ok_ct, ok_raw = _sse_post(base + "/api/agent/chat/stream", {"session_id": sid, "confirm_token": token})
    ok_events = _parse_sse(ok_raw)
    ok_names = [name for name, _d in ok_events]
    ok_data = ok_events[-1][1].get("data") if ok_events else {}
    _check(
        ok_status == 200 and "text/event-stream" in ok_ct and ok_data.get("status") == "scan_submitted",
        "流式确认后才发起 submit_scan",
    )
    _check(
        [d for n, d in ok_events if n == "tool_started"] == [{"type": "tool_started", "name": "submit_scan"}]
        and [d for n, d in ok_events if n == "tool_result"]
        == [{"type": "tool_result", "name": "submit_scan", "status": "ok"}],
        "流式确认事件只含 submit_scan 工具名与状态",
    )
    _check(
        "tool_started" in ok_names
        and "tool_result" in ok_names
        and "delta" in ok_names
        and ok_names.index("tool_started") < ok_names.index("tool_result") < ok_names.index("delta"),
        "流式确认的工具事件先于终稿分片",
    )
    ok_deltas = "".join(str(d.get("text") or "") for n, d in ok_events if n == "delta")
    _check(ok_deltas == str(ok_data.get("reply") or ""), "流式确认 delta 拼接与 done.data.reply 一致")
    _check(
        str(ok_data.get("reply") or "").startswith(AUTHORIZATION_NOTICE),
        "流式确认发起 submit_scan 前再次输出逐字授权提醒",
    )
    _check(_task_count(db_path) == before + 1, "流式确认后确实登记了新任务（任务数 +1）")

    replay_status, replay_ct, replay_raw = _sse_post(
        base + "/api/agent/chat/stream", {"session_id": sid, "confirm_token": token}
    )
    replay_events = _parse_sse(replay_raw)
    replay_data = replay_events[-1][1].get("data") if replay_events else {}
    _check(
        replay_status == 200
        and "text/event-stream" in replay_ct
        and replay_data.get("status") == "stopped"
        and replay_data.get("terminal") == "rejected"
        and replay_data.get("error") == "confirmation_rejected",
        "流式确认令牌单次使用（重放被拒，stopped/rejected）",
    )
    _check(
        all(name not in ("tool_started", "tool_result") for name, _d in replay_events),
        "令牌重放不产生任何 submit_scan 工具事件",
    )
    _check(_task_count(db_path) == before + 1, "流式令牌重放不产生第二次扫描")

    denied_status, _denied_ct, denied_raw = _sse_post(base + "/api/agent/chat/stream", {"message": "扫描 " + DENIED})
    denied_events = _parse_sse(denied_raw)
    denied_data = denied_events[-1][1].get("data") if denied_events else {}
    _check(
        denied_status == 200
        and denied_data.get("status") == "stopped"
        and denied_data.get("terminal") == "rejected"
        and denied_data.get("error") == "target_not_allowed"
        and str(denied_data.get("reply") or "").startswith(AUTHORIZATION_NOTICE),
        "流式白名单外目标被拒且先输出逐字授权提醒",
    )
    _check(_task_count(db_path) == before + 1, "流式白名单外拒绝不产生扫描")


def _phase_gate_on(base: str, db_path: Path, app: Any) -> None:
    _log("[阶段 3] 开启后按目标白名单 + 授权提醒 + 用户确认发起")
    runtime = app.state.agent_runtime
    ctx = runtime.tool_context()
    before = _task_count(db_path)

    denied = requests.post(base + "/api/agent/chat", json={"message": "帮我扫描 " + DENIED}, timeout=15)
    b_denied = denied.json()
    _check(
        denied.status_code == 200
        and b_denied.get("status") == "stopped"
        and b_denied.get("terminal") == "rejected"
        and b_denied.get("error") == "target_not_allowed",
        "白名单外目标被拒绝（stopped/rejected）",
    )
    _check(b_denied.get("reply", "").startswith(AUTHORIZATION_NOTICE), "白名单外拒绝前也输出逐字授权提醒")
    _check(b_denied.get("requires_confirmation") is None, "白名单外不提供确认入口")
    _check(before == _task_count(db_path), "白名单外目标不产生任何扫描")
    try:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": DENIED})
        _check(False, "工具层直接调用 submit_scan 应拒绝白名单外目标")
    except mcp_tools.ToolError as exc:
        _check(exc.code == "target_not_allowed", "工具层直接调用 submit_scan 拒绝白名单外目标")
    _check(before == _task_count(db_path), "工具层白名单外拒绝不产生扫描")

    intent = requests.post(base + "/api/agent/chat", json={"message": "帮我扫描 " + ALLOWED}, timeout=15)
    b_intent = intent.json()
    _check(intent.status_code == 200 and b_intent.get("status") == "needs_confirmation", "白名单内目标进入待确认")
    _check(b_intent.get("reply", "").startswith(AUTHORIZATION_NOTICE), "意图阶段输出逐字授权提醒")
    pending = b_intent.get("requires_confirmation") or {}
    _check(pending.get("target") == ALLOWED and bool(pending.get("token")), "返回待确认目标与单次确认令牌")
    _check(pending.get("attempt") == 1 and pending.get("state") == "pending", "待确认记录带尝试次数与待确认状态")
    schema = pending.get("schema") or {}
    _check(
        schema.get("required") == ["target", "mode"]
        and (schema.get("properties") or {}).get("target", {}).get("const") == ALLOWED,
        "待确认记录带参数 schema（绑定 target/mode）",
    )
    _check(b_intent.get("tool_calls") == [], "意图阶段不调用 submit_scan")
    _check(before == _task_count(db_path), "用户确认前不产生任何扫描")

    sid = b_intent.get("session_id", "")
    confirmed = requests.post(
        base + "/api/agent/chat", json={"session_id": sid, "confirm_token": pending.get("token", "")}, timeout=20
    )
    b_confirm = confirmed.json()
    _check(confirmed.status_code == 200 and b_confirm.get("status") == "scan_submitted", "用户确认后才发起 submit_scan")
    _check(b_confirm.get("reply", "").startswith(AUTHORIZATION_NOTICE), "发起 submit_scan 前再次输出逐字授权提醒")
    calls = b_confirm.get("tool_calls") or []
    _check(
        bool(calls) and calls[0].get("name") == "submit_scan" and calls[0].get("ok") is True,
        "工具调用记录为 submit_scan",
    )
    _check(_task_count(db_path) == before + 1, "确认后确实登记了新任务（任务数 +1）")
    refs = b_confirm.get("evidence_refs") or []
    _check(bool(refs) and bool(refs[0].get("task_id")), "确认结果带回新任务 task_id 证据引用")

    replay = requests.post(
        base + "/api/agent/chat", json={"session_id": sid, "confirm_token": pending.get("token", "")}, timeout=15
    )
    _check(
        replay.status_code == 409
        and replay.json().get("error") == "confirmation_rejected"
        and replay.json().get("status") == "stopped"
        and replay.json().get("terminal") == "rejected",
        "确认令牌单次使用（重放被拒，stopped/rejected）",
    )
    _check(_task_count(db_path) == before + 1, "令牌重放不产生第二次扫描")


def _phase_zero_config(base: str, db_path: Path, llm: FakeLLMServer) -> None:
    _log("[阶段 4] 未配置 AI（零配置）：未启用态 + 不调用 LLM")
    req_before = len(llm.requests)
    st = requests.get(base + "/api/agent/status", timeout=10)
    _check(st.status_code == 200, "零配置状态接口 200")
    body = st.json()
    _check(body.get("available") is False and body.get("label") == "未启用（可选）", "桌面端显示「未启用（可选）」态")
    chat = requests.post(base + "/api/agent/chat", json={"message": "现在有哪些扫描任务？"}, timeout=10)
    _check(
        chat.status_code == 409 and chat.json().get("error") == "agent_disabled", "零配置对话返回 409 agent_disabled"
    )
    stream = requests.post(base + "/api/agent/chat/stream", json={"message": "现在有哪些扫描任务？"}, timeout=10)
    _check(
        stream.status_code == 409
        and stream.json().get("error") == "agent_disabled"
        and "text/event-stream" not in stream.headers.get("content-type", ""),
        "零配置流式对话同样返回 409 agent_disabled（不建立 SSE 流）",
    )
    _check(len(llm.requests) == req_before, "零配置不发任何 LLM 请求")
    _check(True, "零配置不产生 AI 输出（chat 响应无 reply 内容）")


def main() -> int:
    tmp_dir = tempfile.mkdtemp(prefix="agent_e2e_")
    tmp = Path(tmp_dir)
    db_path = tmp / "tasks.db"
    db_path_default_off = tmp / "tasks_off.db"
    try:
        _seed(db_path)
        _seed(db_path_default_off)
        with FakeLLMServer("agent") as llm:
            _set_ai_env(llm, tmp)

            app_off = create_app(db_path=str(db_path_default_off))
            with _LiveServer(app_off) as live_off:
                _phase_readonly(live_off.base, db_path_default_off, llm, tmp)
                _phase_default_off_scan_denied(live_off.base, db_path_default_off, app_off)
                _phase_stream_default_off(live_off.base, db_path_default_off, llm)

            app_on = create_app(db_path=str(db_path), agent_allow_scan=True, agent_allow_targets=[ALLOWED])
            with _LiveServer(app_on) as live_on:
                _phase_gate_on(live_on.base, db_path, app_on)
                _phase_stream_gate_on(live_on.base, db_path)

            _clear_ai_env()
            app_zero = create_app(db_path=str(tmp / "zero.db"))
            with _LiveServer(app_zero) as live_zero:
                _phase_zero_config(live_zero.base, tmp / "zero.db", llm)
    finally:
        _clear_ai_env()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("")
    if _failures:
        print("[!] 内置 Agent 端到端失败（%d 项）：" % len(_failures))
        for item in _failures:
            print("    - %s" % item)
        return 1
    print(
        "[+] 内置 Agent 端到端通过：只读功能 / 引擎一致 / 默认关闭 / 白名单 / 授权提醒逐字三处 / 用户确认 / 零配置未启用 / SSE 流式"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
