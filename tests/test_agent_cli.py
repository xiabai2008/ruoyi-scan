"""v2.9 内置 Agent CLI 单测：--agent 入口、零配置边界、闸门确认与交互输出。"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from cli import agent_runner
from core.storage import Storage
from lib.agent_guard import AUTHORIZATION_NOTICE
from lib.agent_runtime import AgentRuntime
from main import build_parser
from tests.fake_llm_server import FakeLLMServer

ALLOWED = "http://127.0.0.1:18080/"


class _FakeOrch:
    def __init__(self) -> None:
        self.requests = []

    def submit(self, request):
        self.requests.append(request)
        return "cli-task-1"


def _ready_env(srv: FakeLLMServer, home: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUOYI_AI_") and k != "RUOYI_SCAN_AI_CONFIG"}
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "RUOYI_AI_ENABLED": "1",
            "RUOYI_AI_BASE_URL": srv.base_url,
            "RUOYI_AI_MODEL": "mock-model",
            "RUOYI_AI_BUDGET_TOKENS": "200000",
        }
    )
    return env


def test_parser_has_agent_flags():
    parser = build_parser()
    ns = parser.parse_args(
        [
            "--agent",
            "--agent-allow-scan",
            "--agent-allow-target",
            ALLOWED,
            "--agent-allow-target",
            "http://127.0.0.1:9090/",
        ]
    )
    assert ns.agent is True and ns.agent_allow_scan is True
    assert ns.agent_allow_target == [ALLOWED, "http://127.0.0.1:9090/"]
    default = parser.parse_args([])
    assert default.agent is False and default.agent_allow_scan is False and default.agent_allow_target is None


def test_cli_agent_zero_config_exits_2_without_ai_imports(tmp_path):
    script = (
        "import io, sys, contextlib\n"
        "from main import main\n"
        "buf = io.StringIO()\n"
        "code = 0\n"
        "with contextlib.redirect_stdout(buf):\n"
        "    try:\n"
        "        main(['--agent'])\n"
        "    except SystemExit as e:\n"
        "        code = e.code\n"
        "bad = sorted(m for m in sys.modules if m.startswith('lib.ai_'))\n"
        "print('CODE=' + str(code))\n"
        "print('NOTICE=' + str('未启用（可选）' in buf.getvalue()))\n"
        "print('AI=' + ','.join(bad))\n"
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
    assert "CODE=2" in out
    assert "NOTICE=True" in out
    assert "AI=\n" in out


def test_cli_interactive_readonly_and_status(tmp_path, monkeypatch, capsys):
    store = Storage(str(tmp_path / "tasks.db"))
    store.save_task(
        "cli-task-1",
        {
            "task_id": "cli-task-1",
            "status": "done",
            "target": ALLOWED,
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.0,
        },
    )
    with FakeLLMServer("agent") as srv:
        rt = AgentRuntime(store, environ=_ready_env(srv, tmp_path), home=str(tmp_path), cwd=str(tmp_path))
        monkeypatch.setattr(agent_runner, "_build_runtime", lambda args: rt)
        inputs = iter(["现在有哪些扫描任务？", "/status", "", "/exit"])
        monkeypatch.setattr("builtins.input", lambda prompt="": _next_input(inputs, prompt))
        code = agent_runner.run_agent_mode(SimpleNamespace())
        assert code == 0
        out = capsys.readouterr().out
        assert "枚依助手已就绪" in out
        assert "[工具 OK] list_tasks" in out
        assert "状态：" in out
        assert srv.requests


def _next_input(iterator, prompt=""):
    try:
        return next(iterator)
    except StopIteration:
        raise EOFError


def test_cli_scan_confirm_and_cancel(tmp_path, monkeypatch, capsys):
    with FakeLLMServer("agent") as srv:
        store = Storage(str(tmp_path / "tasks.db"))
        orch = _FakeOrch()
        rt = AgentRuntime(
            store,
            orchestrator=orch,
            allow_scan=True,
            allow_targets=(ALLOWED,),
            environ=_ready_env(srv, tmp_path),
            home=str(tmp_path),
            cwd=str(tmp_path),
        )
        monkeypatch.setattr(agent_runner, "_build_runtime", lambda args: rt)
        inputs = iter(["帮我扫描 " + ALLOWED, "n", "帮我扫描 " + ALLOWED, "y"])
        monkeypatch.setattr("builtins.input", lambda prompt="": _next_input(inputs, prompt))
        assert agent_runner.run_agent_mode(SimpleNamespace()) == 0
        out = capsys.readouterr().out
        assert "已取消，未发起扫描。" in out
        assert out.count("已确认授权并提交扫描") == 1
        assert out.count(AUTHORIZATION_NOTICE) >= 2
        assert len(orch.requests) == 1 and orch.requests[0].target == ALLOWED


def test_cli_dispatch_helpers_and_runtime_build(tmp_path, capsys):
    args = SimpleNamespace(db_path=str(tmp_path / "cli.db"), agent_allow_scan=True, agent_allow_target=[ALLOWED])
    rt = agent_runner._build_runtime(args)
    assert isinstance(rt, AgentRuntime)
    assert rt.allow_scan is True and rt.allow_targets == (ALLOWED,)
    if rt.orchestrator is not None:
        rt.orchestrator.shutdown()

    agent_runner._print_gate_warning(AgentRuntime(Storage(":memory:"), allow_scan=True, allow_targets=()))
    agent_runner._print_gate_warning(AgentRuntime(Storage(":memory:"), allow_scan=False, allow_targets=(ALLOWED,)))
    out = capsys.readouterr().out
    assert "--agent-allow-target" in out and "--agent-allow-scan" in out

    agent_runner._print_result(
        {
            "reply": "hi",
            "tool_calls": [
                {"ok": True, "name": "list_tasks", "summary": "返回 1 个任务"},
                {"ok": False, "name": "get_task", "error": "bad"},
            ],
        }
    )
    out2 = capsys.readouterr().out
    assert "[工具 OK] list_tasks: 返回 1 个任务" in out2 and "[工具 ERR] get_task: bad" in out2

    monkeypatch_inputs = iter([])
    import builtins

    orig = builtins.input
    builtins.input = lambda prompt="": _next_input(monkeypatch_inputs, prompt)
    try:
        assert agent_runner._ask_confirm(ALLOWED) is False
    finally:
        builtins.input = orig
