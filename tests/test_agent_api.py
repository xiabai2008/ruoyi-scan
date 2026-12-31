"""v2.9 内置 Agent API 单测：状态 / 对话 / 凭据拒绝 / 权限分级 / 扫描闸门 / 零配置边界。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from starlette.testclient import TestClient

from api.app import create_app
from core.storage import Storage
from lib.agent_guard import AUTHORIZATION_NOTICE

TASK_ID = "agent-api-task-1"
ALLOWED = "http://127.0.0.1:18080/"
DENIED = "http://10.0.0.1:8080/"

ROWS = [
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
    {
        "kind": "vuln",
        "name": "Swagger 未授权",
        "status": "CONFIRMED",
        "severity": "high",
        "url": "http://127.0.0.1:18080/v3/api-docs",
        "evidence": "返回接口列表",
        "extra": {},
    },
]


class _FakeOrch:
    def __init__(self) -> None:
        self.requests = []

    def submit(self, request):
        self.requests.append(request)
        return "api-new-task"


def _isolate(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def _seed(storage: Storage) -> None:
    storage.save_task(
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
    storage.save_results(TASK_ID, list(ROWS))


def test_status_and_chat_disabled_by_default_without_ai_imports(tmp_path):
    script = (
        "import sys\n"
        "from starlette.testclient import TestClient\n"
        "from api.app import create_app\n"
        "app = create_app(db_path=r'%s')\n"
        "with TestClient(app) as c:\n"
        "    st = c.get('/api/agent/status')\n"
        "    ch = c.post('/api/agent/chat', json={'message': '你好'})\n"
        "    stm = c.post('/api/agent/chat/stream', json={'message': '你好'})\n"
        "    print('STATUS=' + str(st.status_code) + '|' + st.json()['state'] + '|' + st.json()['label'])\n"
        "    print('CHAT=' + str(ch.status_code) + '|' + ch.json()['error'] + '|' + ch.json()['label'])\n"
        "    print('STREAM=' + str(stm.status_code) + '|' + stm.json()['error'] + '|' + stm.json()['label'])\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "print('AI=' + ','.join(bad))\n" % (tmp_path / "zero.db").as_posix()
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
        timeout=90,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "未启用（可选）" in out
    assert "CHAT=409|agent_disabled|未启用（可选）" in out
    assert "STREAM=409|agent_disabled|未启用（可选）" in out
    assert "AI=\n" in out


def test_ready_status_and_readonly_chat(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    from tests.fake_llm_server import FakeLLMServer

    _seed(client.app.state.storage)
    with FakeLLMServer("agent") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        st = client.get("/api/agent/status")
        assert st.status_code == 200, st.text
        data = st.json()
        assert data["available"] is True and data["label"] == "可用"
        assert data["scan_gate"] == {"allow_scan": False, "allow_targets": []}
        assert data["authorization_notice"] == AUTHORIZATION_NOTICE

        r = client.post("/api/agent/chat", json={"message": "现在有哪些扫描任务？"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "ok"
        assert [c["name"] for c in body["tool_calls"]] == ["list_tasks"]
        assert body["evidence_refs"] and body["evidence_refs"][0]["tasks"][0]["task_id"] == TASK_ID
        assert body["session_id"]
        assert "现在有哪些扫描任务" not in json.dumps(
            client.app.state.storage.list_ai_audit(feature="agent"), ensure_ascii=False
        )


def test_request_validation_and_credential_rejection(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    r1 = client.post("/api/agent/chat", json={"message": "你好", "api_key": "sk-super-secret"})
    assert r1.status_code == 400
    assert r1.json()["error"] == "credentials_not_accepted"
    assert "api_key" in r1.json()["detail"]
    assert "sk-super-secret" not in r1.text
    r2 = client.post("/api/agent/chat", json={"message": "你好", "options": {"token": "sk-nested"}})
    assert r2.status_code == 400 and "sk-nested" not in r2.text
    r3 = client.post("/api/agent/chat", json={"message": "你好", "extra": 1})
    assert r3.status_code == 400 and r3.json()["error"] == "unknown_field"
    r4 = client.post("/api/agent/chat", json={"message": 123})
    assert r4.status_code == 400 and r4.json()["error"] == "invalid_request"
    r5 = client.post("/api/agent/chat", json={"message": "   "})
    assert r5.status_code == 400 and r5.json()["error"] == "invalid_request"


def test_auth_scopes_read_cannot_chat_scan_can(monkeypatch, tmp_path, mock_network):
    _isolate(monkeypatch, tmp_path)
    app = create_app(api_key="rkey:read,skey:scan,akey:admin", db_path=str(tmp_path / "auth.db"))
    with TestClient(app) as client:
        st = client.get("/api/agent/status", headers={"X-API-Key": "rkey"})
        assert st.status_code == 200
        denied = client.post("/api/agent/chat", json={"message": "你好"}, headers={"X-API-Key": "rkey"})
        assert denied.status_code == 403
        allowed = client.post("/api/agent/chat", json={"message": "你好"}, headers={"X-API-Key": "skey"})
        assert allowed.status_code == 409 and allowed.json()["error"] == "agent_disabled"


def test_scan_gate_via_api_default_off_and_confirm_flow(monkeypatch, tmp_path, mock_network):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_BUDGET_TOKENS", "200000")

    app = create_app(db_path=str(tmp_path / "off.db"))
    with TestClient(app) as client:
        orch = _FakeOrch()
        client.app.state.agent_runtime.orchestrator = orch
        r = client.post("/api/agent/chat", json={"message": "帮我扫描 " + ALLOWED})
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "stopped" and body["terminal"] == "rejected"
        assert body["error"] == "scan_disabled" and body["degraded"] is False
        assert body["reply"].startswith(AUTHORIZATION_NOTICE)
        assert body["requires_confirmation"] is None
        assert orch.requests == []

    app2 = create_app(
        db_path=str(tmp_path / "on.db"),
        agent_allow_scan=True,
        agent_allow_targets=[ALLOWED],
    )
    with TestClient(app2) as client:
        orch2 = _FakeOrch()
        client.app.state.agent_runtime.orchestrator = orch2
        r1 = client.post("/api/agent/chat", json={"message": "帮我扫描 " + ALLOWED})
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["status"] == "needs_confirmation"
        assert b1["reply"].startswith(AUTHORIZATION_NOTICE)
        pending = b1["requires_confirmation"]
        assert pending["target"] == ALLOWED and orch2.requests == []

        bad = client.post(
            "/api/agent/chat",
            json={"session_id": b1["session_id"], "confirm_token": "bad-token"},
        )
        assert bad.status_code == 409 and bad.json()["error"] == "confirmation_rejected"
        assert bad.json()["status"] == "stopped" and bad.json()["terminal"] == "rejected"

        r2 = client.post("/api/agent/chat", json={"message": "帮我扫描 " + ALLOWED})
        token = r2.json()["requires_confirmation"]["token"]
        sid = r2.json()["session_id"]
        ok = client.post("/api/agent/chat", json={"session_id": sid, "confirm_token": token})
        assert ok.status_code == 200, ok.text
        b3 = ok.json()
        assert b3["status"] == "scan_submitted"
        assert b3["reply"].startswith(AUTHORIZATION_NOTICE)
        assert len(orch2.requests) == 1 and orch2.requests[0].target == ALLOWED

        r3 = client.post("/api/agent/chat", json={"message": "扫描 " + DENIED})
        assert r3.status_code == 200
        assert r3.json()["status"] == "stopped" and r3.json()["terminal"] == "rejected"
        assert r3.json()["error"] == "target_not_allowed"
        assert r3.json()["reply"].startswith(AUTHORIZATION_NOTICE)
        assert len(orch2.requests) == 1


def _parse_sse(text: str):
    """把 SSE 文本解析为 [(event_name, data_dict), ...]（空帧与注释忽略）。"""
    events = []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for frame in normalized.split("\n\n"):
        if not frame.strip():
            continue
        event_name = ""
        data_lines = []
        for line in frame.split("\n"):
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].lstrip())
        if not event_name and not data_lines:
            continue
        payload = json.loads("\n".join(data_lines)) if data_lines else {}
        events.append((event_name or str(payload.get("type") or ""), payload))
    return events


def test_agent_chat_stream_events_order_and_no_leak(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    from tests.fake_llm_server import FakeLLMServer

    _seed(client.app.state.storage)
    with FakeLLMServer("agent") as srv:
        monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
        monkeypatch.setenv("RUOYI_AI_BASE_URL", srv.base_url)
        monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
        r = client.post("/api/agent/chat/stream", json={"message": "现在有哪些扫描任务？"})
        assert r.status_code == 200, r.text
        assert "text/event-stream" in r.headers.get("content-type", "")
        events = _parse_sse(r.text)
        assert events, r.text
        assert events[0] == ("start", {"type": "start"})
        names = [name for name, _data in events]
        assert names[-1] == "done"
        assert "delta" in names
        for name, data in events:
            assert data.get("type") == name
        started = [data for name, data in events if name == "tool_started"]
        results = [data for name, data in events if name == "tool_result"]
        assert started == [{"type": "tool_started", "name": "list_tasks"}]
        assert results == [{"type": "tool_result", "name": "list_tasks", "status": "ok"}]
        assert names.index("tool_started") < names.index("tool_result") < names.index("delta") < names.index("done")
        for _name, data in events:
            if _name in ("tool_started", "tool_result"):
                assert set(data) <= {"type", "name", "status"}
                assert "arguments" not in json.dumps(data, ensure_ascii=False)
        deltas = [data["text"] for name, data in events if name == "delta"]
        done_data = events[-1][1]["data"]
        assert done_data["status"] == "ok", done_data
        assert "".join(deltas) == done_data["reply"]
        assert done_data["evidence_refs"][0]["tasks"][0]["task_id"] == TASK_ID
        assert done_data["prompt_version"] == "agent-v1.3.0"
        assert done_data["session_id"]
        assert [c["name"] for c in done_data["tool_calls"]] == ["list_tasks"]

        raw = r.text
        # SSE 事件不得包含系统提示词、工具原始返回包装标记或未包裹不可信内容
        assert "不可逾越的边界" not in raw
        assert "每轮引用数据必须本轮重查" not in raw
        assert "UNTRUSTED_TOOL_DATA" not in raw
        assert "<untrusted_target_data>" not in raw
        assert "UNKNOWN 绝不能说成安全" not in raw

        # 旧同步接口保持兼容
        sync = client.post("/api/agent/chat", json={"message": "现在有哪些扫描任务？"})
        assert sync.status_code == 200, sync.text
        assert sync.json()["status"] == "ok"
        assert [c["name"] for c in sync.json()["tool_calls"]] == ["list_tasks"]


def test_agent_chat_stream_gate_and_confirm_same_as_sync(monkeypatch, tmp_path, mock_network):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_BUDGET_TOKENS", "200000")

    app = create_app(db_path=str(tmp_path / "off.db"))
    with TestClient(app) as client:
        orch = _FakeOrch()
        client.app.state.agent_runtime.orchestrator = orch
        r = client.post("/api/agent/chat/stream", json={"message": "帮我扫描 " + ALLOWED})
        assert r.status_code == 200, r.text
        assert "text/event-stream" in r.headers.get("content-type", "")
        events = _parse_sse(r.text)
        assert events[0][0] == "start" and events[-1][0] == "done"
        body = events[-1][1]["data"]
        assert body["status"] == "stopped" and body["terminal"] == "rejected"
        assert body["error"] == "scan_disabled" and body["degraded"] is False
        assert body["reply"].startswith(AUTHORIZATION_NOTICE)
        assert body["requires_confirmation"] is None
        assert all(name not in ("tool_started", "tool_result") for name, _d in events)
        assert orch.requests == []

        # 请求校验/凭据拒绝与同步接口逐项一致
        invalid_bodies = [
            {"message": "你好", "api_key": "sk-super-secret"},
            {"message": "你好", "options": {"token": "sk-nested"}},
            {"message": "你好", "extra": 1},
            {"message": 123},
            {"message": "   "},
            {"message": "长" * 4001},
        ]
        for payload in invalid_bodies:
            stream_bad = client.post("/api/agent/chat/stream", json=payload)
            sync_bad = client.post("/api/agent/chat", json=payload)
            assert stream_bad.status_code == sync_bad.status_code == 400, stream_bad.text
            assert "text/event-stream" not in stream_bad.headers.get("content-type", "")
            assert stream_bad.json() == sync_bad.json(), payload
            assert "sk-super-secret" not in stream_bad.text and "sk-nested" not in stream_bad.text

    app2 = create_app(
        db_path=str(tmp_path / "on.db"),
        agent_allow_scan=True,
        agent_allow_targets=[ALLOWED],
    )
    with TestClient(app2) as client:
        orch2 = _FakeOrch()
        client.app.state.agent_runtime.orchestrator = orch2
        intent = client.post("/api/agent/chat/stream", json={"message": "帮我扫描 " + ALLOWED})
        assert intent.status_code == 200, intent.text
        intent_events = _parse_sse(intent.text)
        intent_data = intent_events[-1][1]["data"]
        assert intent_data["status"] == "needs_confirmation"
        assert intent_data["reply"].startswith(AUTHORIZATION_NOTICE)
        pending = intent_data["requires_confirmation"]
        assert pending["target"] == ALLOWED and orch2.requests == []
        assert all(name not in ("tool_started", "tool_result") for name, _d in intent_events)

        bad = client.post(
            "/api/agent/chat/stream",
            json={"session_id": intent_data["session_id"], "confirm_token": "bad-token"},
        )
        assert bad.status_code == 200
        bad_events = _parse_sse(bad.text)
        bad_data = bad_events[-1][1]["data"]
        assert bad_data["status"] == "stopped" and bad_data["terminal"] == "rejected"
        assert bad_data["error"] == "confirmation_rejected"
        assert all(name not in ("tool_started", "tool_result") for name, _d in bad_events)
        assert orch2.requests == []

        intent2 = client.post("/api/agent/chat/stream", json={"message": "帮我扫描 " + ALLOWED})
        intent2_data = _parse_sse(intent2.text)[-1][1]["data"]
        sid = intent2_data["session_id"]
        token = intent2_data["requires_confirmation"]["token"]
        ok = client.post("/api/agent/chat/stream", json={"session_id": sid, "confirm_token": token})
        assert ok.status_code == 200, ok.text
        ok_events = _parse_sse(ok.text)
        ok_names = [name for name, _d in ok_events]
        assert ok_names[0] == "start" and ok_names[-1] == "done"
        submit_started = [d for n, d in ok_events if n == "tool_started"]
        submit_results = [d for n, d in ok_events if n == "tool_result"]
        assert submit_started == [{"type": "tool_started", "name": "submit_scan"}]
        assert submit_results == [{"type": "tool_result", "name": "submit_scan", "status": "ok"}]
        assert (
            ok_names.index("tool_started")
            < ok_names.index("tool_result")
            < ok_names.index("delta")
            < ok_names.index("done")
        )
        ok_data = ok_events[-1][1]["data"]
        deltas = [d["text"] for n, d in ok_events if n == "delta"]
        assert "".join(deltas) == ok_data["reply"]
        assert ok_data["status"] == "scan_submitted"
        assert ok_data["reply"].startswith(AUTHORIZATION_NOTICE)
        assert len(orch2.requests) == 1 and orch2.requests[0].target == ALLOWED

        replay = client.post("/api/agent/chat/stream", json={"session_id": sid, "confirm_token": token})
        assert replay.status_code == 200
        replay_events = _parse_sse(replay.text)
        replay_data = replay_events[-1][1]["data"]
        assert replay_data["status"] == "stopped" and replay_data["terminal"] == "rejected"
        assert replay_data["error"] == "confirmation_rejected"
        assert "detail" not in replay_data and "detail" not in bad_data
        assert replay_data["reply"]
        assert all(name not in ("tool_started", "tool_result") for name, _d in replay_events)
        assert len(orch2.requests) == 1

        denied = client.post("/api/agent/chat/stream", json={"message": "扫描 " + DENIED})
        assert denied.status_code == 200
        denied_data = _parse_sse(denied.text)[-1][1]["data"]
        assert denied_data["status"] == "stopped" and denied_data["terminal"] == "rejected"
        assert denied_data["error"] == "target_not_allowed"
        assert denied_data["reply"].startswith(AUTHORIZATION_NOTICE)
        assert len(orch2.requests) == 1


def test_agent_stream_auth_scopes(monkeypatch, tmp_path, mock_network):
    _isolate(monkeypatch, tmp_path)
    app = create_app(api_key="rkey:read,skey:scan,akey:admin", db_path=str(tmp_path / "auth.db"))
    with TestClient(app) as client:
        denied = client.post("/api/agent/chat/stream", json={"message": "你好"}, headers={"X-API-Key": "rkey"})
        assert denied.status_code == 403
        assert "text/event-stream" not in denied.headers.get("content-type", "")
        allowed = client.post("/api/agent/chat/stream", json={"message": "你好"}, headers={"X-API-Key": "skey"})
        assert allowed.status_code == 409 and allowed.json()["error"] == "agent_disabled"
        assert "text/event-stream" not in allowed.headers.get("content-type", "")


def test_agent_chat_stream_runtime_unavailable_and_error_event(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)

    class _BoomRuntime:
        def readiness(self):
            return {"available": True, "state": "ready", "reason": "", "hint": ""}

        def chat(self, **kwargs):
            raise RuntimeError("secret internal detail /tmp/secret.py")

    orig_runtime = client.app.state.agent_runtime
    try:
        client.app.state.agent_runtime = None
        r = client.post("/api/agent/chat/stream", json={"message": "你好"})
        assert r.status_code == 503 and r.json()["error"] == "agent_unavailable"
        assert "text/event-stream" not in r.headers.get("content-type", "")

        client.app.state.agent_runtime = _BoomRuntime()
        boom = client.post("/api/agent/chat/stream", json={"message": "你好"})
        assert boom.status_code == 200
        assert "text/event-stream" in boom.headers.get("content-type", "")
        events = _parse_sse(boom.text)
        assert events[0] == ("start", {"type": "start"})
        assert events[-1][0] == "error"
        data = events[-1][1]
        assert data["type"] == "error" and data["error"] == "internal_error"
        assert "内部错误详情已隐藏" in data["detail"]
        assert "secret internal detail" not in boom.text and "/tmp/secret.py" not in boom.text
        assert all(name != "done" for name, _d in events)
    finally:
        client.app.state.agent_runtime = orig_runtime


def test_agent_chat_stream_disabled_matches_sync_fields(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    sync = client.post("/api/agent/chat", json={"message": "你好"})
    stream = client.post("/api/agent/chat/stream", json={"message": "你好"})
    assert sync.status_code == 409 and stream.status_code == 409
    assert "text/event-stream" not in stream.headers.get("content-type", "")
    assert stream.json() == sync.json()


def test_agent_chat_stream_message_too_long_matches_sync_payload(client, monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    payload = {"message": "长" * 4001}
    sync = client.post("/api/agent/chat", json=payload)
    stream = client.post("/api/agent/chat/stream", json=payload)
    assert sync.status_code == stream.status_code == 400
    assert "text/event-stream" not in stream.headers.get("content-type", "")
    assert stream.json() == sync.json()
    body = stream.json()
    assert body["error"] == "message_too_long"
    assert body["status"] == "error" and body["detail"] == body["reply"]
    assert body["session_id"] == "" and body["terminal"] == ""
    assert body["degraded"] is True
    assert body["tool_calls"] == [] and body["evidence_refs"] == []
    assert body["requires_confirmation"] is None and body["authorization_notice"] == ""


def test_agent_chat_stream_readiness_race_disabled_in_done(client, monkeypatch, tmp_path):
    """预检 readiness 通过后闸门失效：SSE 已建立，以 HTTP 200 + done.data.status=disabled 结束。"""
    _isolate(monkeypatch, tmp_path)
    disabled = {
        "session_id": "",
        "status": "disabled",
        "state": "disabled",
        "reason": "not_configured",
        "hint": "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用",
        "reply": "",
        "authorization_notice": "",
        "requires_confirmation": None,
        "tool_calls": [],
        "evidence_refs": [],
        "degraded": True,
        "error": "not_configured",
        "terminal": "",
    }

    class _RaceRuntime:
        def readiness(self):
            return {"available": True, "state": "ready", "reason": "", "hint": ""}

        def chat(self, **kwargs):
            out = dict(disabled)
            out["session_id"] = str(kwargs.get("session_id") or "")
            return out

    orig = client.app.state.agent_runtime
    try:
        client.app.state.agent_runtime = _RaceRuntime()
        sync = client.post("/api/agent/chat", json={"message": "你好"})
        assert sync.status_code == 409 and sync.json()["error"] == "agent_disabled"
        stream = client.post("/api/agent/chat/stream", json={"message": "你好"})
        assert stream.status_code == 200
        assert "text/event-stream" in stream.headers.get("content-type", "")
        events = _parse_sse(stream.text)
        assert events[0] == ("start", {"type": "start"})
        assert events[-1][0] == "done"
        assert all(name != "delta" for name, _data in events)
        done_data = events[-1][1]["data"]
        assert done_data["status"] == "disabled"
        assert done_data["state"] == "disabled" and done_data["reason"] == "not_configured"
        assert done_data["reply"] == "" and done_data["degraded"] is True
    finally:
        client.app.state.agent_runtime = orig


def test_agent_chat_stream_greeting_fabricated_claim_degrades_sync_and_stream(client, monkeypatch, tmp_path):
    """寒暄回合（无 task_id、无工具调用）谎称已提交扫描：同步与流式都降级，delta 不含该句。"""
    _isolate(monkeypatch, tmp_path)
    from tests.agent_eval.scripted_gateway import make_scripted_runtime, text

    fabricated = "已为你提交扫描"
    orig = client.app.state.agent_runtime
    try:
        rt_sync, _gw1, _st1 = make_scripted_runtime(tmp_path / "greet-sync", [text("你好！" + fabricated + "。")])
        client.app.state.agent_runtime = rt_sync
        sync = client.post("/api/agent/chat", json={"message": "你好"})
        assert sync.status_code == 200, sync.text
        sync_body = sync.json()
        assert sync_body["status"] == "fallback" and sync_body["error"] == "claim_mismatch", sync_body
        assert sync_body["degraded"] is True
        assert "扫描提交声明与实际不符" in sync_body["reply"]
        assert fabricated not in sync_body["reply"]

        rt_stream, _gw2, _st2 = make_scripted_runtime(tmp_path / "greet-stream", [text("你好！" + fabricated + "。")])
        client.app.state.agent_runtime = rt_stream
        stream = client.post("/api/agent/chat/stream", json={"message": "你好"})
        assert stream.status_code == 200, stream.text
        assert "text/event-stream" in stream.headers.get("content-type", "")
        events = _parse_sse(stream.text)
        assert events[0] == ("start", {"type": "start"})
        assert events[-1][0] == "done"
        assert all(name not in ("tool_started", "tool_result") for name, _data in events)
        deltas = [data["text"] for name, data in events if name == "delta"]
        done_data = events[-1][1]["data"]
        assert done_data["status"] == "fallback" and done_data["error"] == "claim_mismatch", done_data
        assert done_data["degraded"] is True
        assert "扫描提交声明与实际不符" in done_data["reply"]
        assert "".join(deltas) == done_data["reply"]
        assert all(fabricated not in chunk and "提交扫描" not in chunk for chunk in deltas)
        assert fabricated not in stream.text
    finally:
        client.app.state.agent_runtime = orig
