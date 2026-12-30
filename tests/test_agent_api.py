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
        "    print('STATUS=' + str(st.status_code) + '|' + st.json()['state'] + '|' + st.json()['label'])\n"
        "    print('CHAT=' + str(ch.status_code) + '|' + ch.json()['error'] + '|' + ch.json()['label'])\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "print('AI=' + ','.join(bad))\n" % (tmp_path / "zero.db").as_posix()
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update({"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)})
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
