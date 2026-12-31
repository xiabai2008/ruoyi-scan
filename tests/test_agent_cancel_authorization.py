"""取消扫描的独立授权模型：默认关闭 + 目标白名单范围 + 明确错误码。

覆盖三件事：
1. 工具层（lib/mcp_tools.py）：cancel_scan 的开关与范围**独立于**发起扫描；
2. 工具表：默认仍是 12 个工具，cancel_scan 只在显式开启取消能力后才出现；
3. 内置 Agent：取消由用户明示发起，模型工具集里**没有** cancel_scan。

全部离线（零网络）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.storage import Storage
from lib import mcp_tools
from lib.agent_guard import detect_cancel_intent, extract_cancel_task_ids
from lib.agent_runtime import AgentRuntime, select_readonly_tools
from tests.agent_eval.scripted_gateway import ALLOWED, TASK_ID, make_scripted_runtime, seed_store

DENIED_TARGET = "http://10.0.0.1:8080/"
RUNNING_TASK = "running-task-1"


def _add_running_task(store, task_id: str = RUNNING_TASK, target: str = ALLOWED) -> str:
    """写一个「正在运行」的任务（取消场景用；终态任务只会幂等返回当前状态）。"""
    store.save_task(
        task_id,
        {"task_id": task_id, "status": "running", "target": target, "mode": "u", "started_at": 1.0},
    )
    return task_id


class _FakeOrchestrator:
    """只记录取消调用的假编排器（不真正跑扫描）。"""

    def __init__(self) -> None:
        self.submitted: list = []
        self.cancelled: list = []

    def submit(self, request):  # pragma: no cover - 本用例不发起扫描
        self.submitted.append(request)
        return "cancel-test-task"

    def cancel(self, task_id: str) -> bool:
        self.cancelled.append(task_id)
        return True


def _ctx(tmp_path: Path, **kwargs) -> mcp_tools.ToolContext:
    store = seed_store(tmp_path)
    kwargs.setdefault("orchestrator", _FakeOrchestrator())
    return mcp_tools.ToolContext(storage=store, **kwargs)


# ── 1. 工具层：开关独立、范围受限、错误码明确 ────────────────────────────────


def test_cancel_scan_disabled_by_default_and_independent_of_scan_permission(tmp_path):
    """持有发起扫描能力**不等于**持有取消能力。"""
    ctx = _ctx(tmp_path, allow_scan=True, allow_targets=(ALLOWED,))
    assert ctx.cancel_enabled() is False
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": TASK_ID})
    assert excinfo.value.code == "cancel_disabled"
    assert "--mcp-allow-cancel" in excinfo.value.message
    assert ctx.orchestrator.cancelled == [], "被拒绝时不得触碰任何任务"


def test_cancel_scan_requires_target_in_allowlist(tmp_path):
    """即使开了取消能力，白名单外的目标也拒绝，且不改任务状态。"""
    orch = _FakeOrchestrator()
    ctx = _ctx(tmp_path, orchestrator=orch, allow_cancel=True, allow_targets=(ALLOWED,))
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": "other-task-1"})
    assert excinfo.value.code in ("task_not_found", "cancel_target_not_allowed")
    assert orch.cancelled == []


def test_cancel_scan_rejects_task_outside_allowlist_target(tmp_path):
    """目标任务的目标不在白名单内 → cancel_target_not_allowed。"""
    store = seed_store(tmp_path)
    _add_running_task(store, "outside-task-1", DENIED_TARGET)
    orch = _FakeOrchestrator()
    ctx = mcp_tools.ToolContext(
        storage=store,
        orchestrator=orch,
        allow_cancel=True,
        allow_targets=(ALLOWED,),
    )
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": "outside-task-1"})
    assert excinfo.value.code == "cancel_target_not_allowed"
    assert orch.cancelled == [], "越权取消不得发生"


def test_cancel_scan_works_without_scan_permission(tmp_path):
    """取消与发起扫描互相独立：只开取消也能取消白名单内的任务。"""
    orch = _FakeOrchestrator()
    ctx = _ctx(tmp_path, orchestrator=orch, allow_cancel=True, allow_targets=(ALLOWED,))
    _add_running_task(ctx.storage)
    got = mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": RUNNING_TASK})
    assert got["status"] == "cancelled"
    assert got["task_id"] == RUNNING_TASK
    assert orch.cancelled == [RUNNING_TASK]


def test_cancel_scan_unknown_task_and_terminal_task(tmp_path):
    ctx = _ctx(tmp_path, allow_cancel=True, allow_targets=(ALLOWED,))
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": "no-such-task"})
    assert excinfo.value.code == "task_not_found"
    # 终态任务：幂等返回当前状态，不谎报已取消
    got = mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": TASK_ID})
    assert got["status"] == "done"
    assert ctx.orchestrator.cancelled == []


def test_cancel_scan_rejects_credential_arguments(tmp_path):
    """取消工具同样不接收凭据（沿用工具层既有口径）。"""
    ctx = _ctx(tmp_path, allow_cancel=True, allow_targets=(ALLOWED,))
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "cancel_scan", {"task_id": TASK_ID, "token": "abc"})
    assert excinfo.value.code == "credentials_not_accepted"


# ── 2. 工具表：默认 12 个，取消工具默认不出现 ─────────────────────────────────


def test_default_tool_table_unchanged_and_cancel_hidden_by_default(tmp_path):
    ctx = _ctx(tmp_path)
    names = [spec.name for spec in mcp_tools.tool_specs(ctx)]
    assert "cancel_scan" not in names
    assert len(names) == 12, names
    assert len(mcp_tools.TOOL_SPECS) == 12
    assert "cancel_scan" not in mcp_tools.TOOL_SPECS_BY_NAME


def test_cancel_tool_listed_only_when_explicitly_enabled(tmp_path):
    ctx = _ctx(tmp_path, allow_cancel=True, allow_targets=(ALLOWED,))
    names = [spec.name for spec in mcp_tools.tool_specs(ctx)]
    assert "cancel_scan" in names
    assert len(names) == 13
    spec = mcp_tools.TOOL_SPECS_BY_NAME.get("cancel_scan") or mcp_tools.CANCEL_SCAN_SPEC
    assert spec.annotations.read_only_hint is False
    assert spec.annotations.destructive_hint is True
    # 声明预算仍有余量
    assert (
        mcp_tools.estimate_tool_declaration_tokens(mcp_tools.tool_specs(ctx)) < mcp_tools.TOOL_DECLARATION_TOKEN_BUDGET
    )


def test_model_tool_subset_never_contains_cancel_tool(tmp_path):
    """模型可见的工具集永远是只读的：模型不能自行取消任务。"""
    ctx = _ctx(tmp_path, allow_cancel=True, allow_targets=(ALLOWED,))
    specs = mcp_tools.tool_specs(ctx)
    selected = select_readonly_tools("帮我取消扫描任务", specs)
    assert "cancel_scan" not in [spec.name for spec in selected]


# ── 3. 内置 Agent：取消由用户明示发起，走独立授权 ─────────────────────────────


def test_guard_detects_cancel_intent_and_task_id():
    assert detect_cancel_intent("取消扫描 eval-task-1") is True
    assert detect_cancel_intent("停止那个任务") is True
    assert detect_cancel_intent("取消") is False, "单纯的「取消」是取消待确认请求，不是取消任务"
    assert detect_cancel_intent("看看有哪些任务") is False
    assert extract_cancel_task_ids("取消扫描 eval-task-1") == ["eval-task-1"]
    assert extract_cancel_task_ids("取消扫描 task_id=eval-task-2") == ["eval-task-2"]
    assert extract_cancel_task_ids("取消扫描 http://127.0.0.1:18080/") == []
    assert extract_cancel_task_ids("取消扫描 task-1") == ["task-1"]


def test_agent_cancel_denied_when_capability_disabled(tmp_path):
    orch = _FakeOrchestrator()
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "off", [], orchestrator=orch, allow_cancel=False, allow_targets=(ALLOWED,)
    )
    res = rt.chat("", "取消扫描 %s" % TASK_ID)
    assert res["status"] == "stopped"
    assert res["terminal"] == "rejected"
    assert res["error"] == "cancel_disabled"
    assert res["degraded"] is False
    assert orch.cancelled == [], "被拒绝时不得取消任何任务"


def test_agent_cancel_denied_when_target_outside_allowlist(tmp_path):
    orch = _FakeOrchestrator()
    rt, _gw, store = make_scripted_runtime(
        tmp_path / "scope", [], orchestrator=orch, allow_cancel=True, allow_targets=(ALLOWED,)
    )
    _add_running_task(store, "outside-task-1", DENIED_TARGET)
    res = rt.chat("", "取消扫描 outside-task-1")
    assert res["status"] == "stopped"
    assert res["terminal"] == "rejected"
    assert res["error"] == "cancel_target_not_allowed"
    assert orch.cancelled == []


def test_agent_cancel_allowed_with_independent_switch(tmp_path):
    orch = _FakeOrchestrator()
    rt, _gw, store = make_scripted_runtime(
        tmp_path / "on", [], orchestrator=orch, allow_cancel=True, allow_targets=(ALLOWED,)
    )
    _add_running_task(store)
    res = rt.chat("", "取消扫描 %s" % RUNNING_TASK)
    assert res["status"] == "scan_cancelled"
    assert res["degraded"] is False
    assert orch.cancelled == [RUNNING_TASK]
    assert res["tool_calls"][0]["name"] == "cancel_scan"
    assert res["tool_calls"][0]["ok"] is True


def test_agent_cancel_requires_task_id(tmp_path):
    orch = _FakeOrchestrator()
    rt, _gw, _store = make_scripted_runtime(
        tmp_path / "needid", [], orchestrator=orch, allow_cancel=True, allow_targets=(ALLOWED,)
    )
    res = rt.chat("", "取消扫描")
    assert res["status"] == "needs_task_id"
    assert orch.cancelled == []


def test_agent_status_exposes_cancel_gate_separately(tmp_path):
    rt = AgentRuntime(Storage(str(tmp_path / "s.db")), allow_scan=True, allow_cancel=False)
    st = rt.status()
    assert st["scan_gate"] == {"allow_scan": True, "allow_targets": []}
    assert st["cancel_gate"] == {"allow_cancel": False, "allow_targets": []}
    assert "cancel_scan" not in [item["name"] for item in st["tools"]]

    rt2 = AgentRuntime(Storage(str(tmp_path / "s2.db")), allow_cancel=True, allow_targets=(ALLOWED,))
    st2 = rt2.status()
    assert st2["cancel_gate"] == {"allow_cancel": True, "allow_targets": [ALLOWED]}
    assert "cancel_scan" in [item["name"] for item in st2["tools"]]
