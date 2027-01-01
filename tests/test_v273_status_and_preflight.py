"""v2.7.3 实测补丁：Agent 运行时状态一致性（P2-1）与预检超时缩放（P2-2）回归测试。"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

from core import http as http_mod
from core.http import resolve_preflight_timeout
from core.storage import Storage
from lib.agent_runtime import AgentRuntime
from tests.fake_llm_server import FakeLLMServer

REPO = Path(__file__).resolve().parent.parent


def _clean_ai_env() -> dict:
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("RUOYI_AI_") and k not in ("RUOYI_SCAN_AI_CONFIG", "RUOYI_SCAN_PREFLIGHT_TIMEOUT")
    }


def _ready_env(base_url: str, tmp_path: Path) -> dict:
    env = _clean_ai_env()
    env.update(
        {
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "RUOYI_AI_ENABLED": "1",
            "RUOYI_AI_BASE_URL": base_url,
            "RUOYI_AI_MODEL": "mock-model",
            "RUOYI_AI_API_KEY": "local-test-key",
            "RUOYI_AI_BUDGET_TOKENS": "200000",
            "RUOYI_AI_MAX_CALLS": "40",
        }
    )
    return env


# ── P2-2：预检超时缩放 ─────────────────────────────────────────────


def test_resolve_preflight_timeout_scales_and_honors_env(monkeypatch):
    monkeypatch.delenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", raising=False)
    # 小于 8 保持原 8 秒下限；用户加大 timeout 时不再被 8 秒硬顶截断，上限 30 秒。
    assert resolve_preflight_timeout(3) == 8.0
    assert resolve_preflight_timeout(8) == 8.0
    assert resolve_preflight_timeout(10) == 10.0
    assert resolve_preflight_timeout(30) == 30.0
    assert resolve_preflight_timeout(120) == 30.0
    assert resolve_preflight_timeout(None) == 10.0

    monkeypatch.setenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", "45")
    assert resolve_preflight_timeout(10) == 45.0
    monkeypatch.setenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", "0.5")
    assert resolve_preflight_timeout(10) == 1.0
    monkeypatch.setenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", "999")
    assert resolve_preflight_timeout(10) == 120.0
    monkeypatch.setenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", "not-a-number")
    assert resolve_preflight_timeout(12) == 12.0


def test_cli_preflight_uses_same_scaled_timeout(monkeypatch):
    monkeypatch.delenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", raising=False)
    seen = []

    def fake_tcp(url, timeout=5.0):
        seen.append(("tcp", timeout))
        return True, ""

    def fake_http(url, timeout=5.0):
        seen.append(("http", timeout))
        return True, ""

    monkeypatch.setattr(http_mod, "probe_reachable", fake_tcp)
    monkeypatch.setattr(http_mod, "probe_http_responsive", fake_http)
    from cli.preflight import preflight_target

    args = Namespace(skip_preflight=False, timeout=25)
    assert preflight_target("http://127.0.0.1:18080/", args) is True
    assert seen == [("tcp", 25.0), ("http", 25.0)]
    seen.clear()
    args_small = Namespace(skip_preflight=False, timeout=2)
    assert preflight_target("http://127.0.0.1:18080/", args_small) is True
    assert seen == [("tcp", 8.0), ("http", 8.0)]


def test_orchestrator_passes_scaled_timeout_and_keeps_failed_semantics(client, mock_network, monkeypatch):
    monkeypatch.delenv("RUOYI_SCAN_PREFLIGHT_TIMEOUT", raising=False)
    seen_timeouts = []

    def fake_preflight(url, timeout=5.0):
        seen_timeouts.append(timeout)
        return False, "http", f"{timeout:.0f} 秒内无任何响应"

    monkeypatch.setattr("core.orchestrator.preflight", fake_preflight)

    for payload, expected in (({"timeout": 30}, 30.0), ({}, 10.0)):
        body = {"target": "http://127.0.0.1:19099/", "mode": "u"}
        body.update(payload)
        resp = client.post("/api/scan", json=body)
        assert resp.status_code == 200
        task_id = resp.json()["task_id"]
        deadline = time.monotonic() + 10.0
        task = {}
        while time.monotonic() < deadline:
            task = client.get(f"/api/scan/{task_id}").json()
            if task["status"] in ("done", "failed", "cancelled"):
                break
            time.sleep(0.1)
        # 预检失败语义不变：仍然 failed + 可读原因，绝不产出 SAFE 结论
        assert task["status"] == "failed"
        assert "不可达" in task.get("error", "") or "响应" in task.get("error", "")
        assert seen_timeouts[-1] == expected


# ── P2-1：Agent 页状态与实际运行时错误一致 ─────────────────────────


def test_runtime_status_tracks_gateway_failure_and_recovers(tmp_path):
    with FakeLLMServer("auth_error") as srv:
        env = _ready_env(srv.base_url, tmp_path)
        store = Storage(str(tmp_path / "tasks.db"))
        rt = AgentRuntime(store, environ=env, home=str(tmp_path), cwd=str(tmp_path))

        r1 = rt.chat("", "你可以做什么")
        assert r1["status"] == "fallback" and r1["error"] == "auth_error"
        st1 = rt.status()
        assert st1["state"] == "ready" and st1["available"] is True
        assert st1["runtime_degraded"] is True
        assert st1["last_runtime_error"] == "auth_error"
        assert st1["label"] == "Key 鉴权失败"
        assert "AI 辅助" in st1["hint"]

        # 非鉴权类调用失败显示「调用异常」而不是误报 Key 失效
        rt._record_gateway_result(SimpleNamespace(ok=False, error="timeout"))
        st_to = rt.status()
        assert st_to["label"] == "调用异常"
        assert st_to["last_runtime_error"] == "timeout"

        # 恢复真实模型调用成功后自动回到「可用」
        rt._last_runtime_error = "internal_error"
        srv.mode = "agent"
        r2 = rt.chat("", "你可以做什么")
        assert r2["status"] == "ok"
        st2 = rt.status()
        assert st2["runtime_degraded"] is False
        assert st2["last_runtime_error"] == ""
        assert st2["label"] == "可用"


def test_non_ready_status_does_not_report_runtime_degraded(tmp_path):
    env = _clean_ai_env()
    store = Storage(str(tmp_path / "t.db"))
    rt = AgentRuntime(store, environ=env, home=str(tmp_path), cwd=str(tmp_path))
    rt._last_runtime_error = "auth_error"
    st = rt.status()
    assert st["state"] != "ready"
    assert st["runtime_degraded"] is False
    assert st["last_runtime_error"] == ""
    assert st["label"] == "未启用（可选）"


def test_status_zero_config_still_does_not_import_ai_modules(tmp_path):
    script = (
        "from core.storage import Storage\n"
        "from lib.agent_runtime import AgentRuntime\n"
        "rt = AgentRuntime(Storage(':memory:'), environ={}, home=r'%s', cwd=r'%s')\n"
        "st = rt.status()\n"
        "import sys\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "assert st['runtime_degraded'] is False and st['last_runtime_error'] == ''\n"
        "assert bad == [], bad\n"
        "print('ZERO_CONFIG_OK')\n"
    ) % (str(tmp_path), str(tmp_path))
    env = _clean_ai_env()
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ZERO_CONFIG_OK" in proc.stdout


def test_post_ai_config_resets_stale_runtime_error(client, monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    calls = []
    stub = SimpleNamespace(reset_runtime_error=lambda: calls.append("reset"))
    monkeypatch.setattr(client.app.state, "agent_runtime", stub, raising=False)

    resp = client.post(
        "/api/ai/config",
        json={
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
            "api_format": "openai",
        },
    )
    assert resp.status_code == 200
    assert calls == ["reset"]
