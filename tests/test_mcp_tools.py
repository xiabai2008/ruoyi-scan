"""v2.9 MCP 工具层单测（边界规则 + 与引擎的一致性）。

覆盖要点：
  1. 工具表形状：只读工具默认只读，发起扫描是唯一的主动工具；
  2. **凭据一律拒绝**（递归、大小写变体、嵌套、后缀形式），错误文案不含凭据值；
  3. 参数校验：未知参数 / 缺必填 / 类型错 / 越界；
  4. 只读工具的返回与**直接调用引擎**一致（报告结论、复扫计划）；
  5. 主动工具：默认关闭 → 明确拒绝且不产生扫描；开启后白名单外目标 → 拒绝；
     白名单内目标 → 提交成功；
  6. 不接受任意文件路径；错误不含绝对路径与堆栈。
"""

from __future__ import annotations

import pytest

from core.storage import Storage
from lib import mcp_tools

TASK_ID = "mcp-task-1"

UNKNOWN_ROWS = [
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
        "extra": {},
    },
]


class _FakeOrchestrator:
    """假编排器：只记录提交请求，不真的扫描。"""

    def __init__(self) -> None:
        self.requests = []

    def submit(self, request):
        self.requests.append(request)
        return "fake-task-id"


@pytest.fixture
def storage(tmp_path):
    store = Storage(str(tmp_path / "tasks.db"))
    store.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": "http://127.0.0.1:18080/",
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.0,
            "duration": 1.0,
            "request_count": 9,
        },
    )
    store.save_results(TASK_ID, list(UNKNOWN_ROWS))
    return store


@pytest.fixture
def ctx(storage):
    return mcp_tools.ToolContext(storage=storage)


# ── 工具表 ───────────────────────────────────────────────────────────────────


def test_tool_table_shape():
    names = [spec.name for spec in mcp_tools.TOOL_SPECS]
    assert names == [
        "list_plugins",
        "get_capabilities",
        "list_tasks",
        "list_reports",
        "get_task",
        "get_results",
        "get_report",
        "get_ai_analysis",
        "plan_rescan",
        "fingerprint",
        "probe",
        "submit_scan",
    ]
    active = [spec.name for spec in mcp_tools.TOOL_SPECS if not spec.read_only]
    assert active == ["submit_scan"], "唯一的主动工具必须是 submit_scan"


def test_no_tool_accepts_file_path():
    """不接受任意文件路径：任何工具的参数里都不该有 path 类入口。"""
    banned = ("path", "file", "dir", "report_path", "output", "filename")
    for spec in mcp_tools.TOOL_SPECS:
        for key in spec.input_schema.get("properties", {}):
            assert not any(bad in key.lower() for bad in banned), "%s 暴露了路径类参数 %s" % (spec.name, key)


# ── 凭据防护 ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "arguments",
    [
        {"api_key": "sk-super-secret"},
        {"API-KEY": "sk-super-secret"},
        {"apiKey": "sk-super-secret"},
        {"api_key_env": "OPENAI_API_KEY"},
        {"token": "sk-super-secret"},
        {"access_token": "sk-super-secret"},
        {"password": "sk-super-secret"},
        {"secret": "sk-super-secret"},
        {"cookie": "sk-super-secret"},
        {"auth": "sk-super-secret"},
        {"options": {"api_key": "sk-super-secret"}},
        {"items": [{"api_key": "sk-super-secret"}]},
    ],
)
def test_credential_arguments_are_rejected(ctx, arguments):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", arguments)
    assert excinfo.value.code == "credentials_not_accepted"
    assert "sk-super-secret" not in excinfo.value.message


def test_credential_check_is_recursive():
    hits = mcp_tools.find_credential_keys({"outer": {"inner": [{"MyApiKey": "x"}]}})
    assert hits and "MyApiKey" in hits[0]


# ── 参数校验 ─────────────────────────────────────────────────────────────────


def test_unknown_argument_rejected(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "get_task", {"task_id": TASK_ID, "status": "done"})
    assert excinfo.value.code == "unknown_argument"


def test_missing_argument_rejected(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "get_task", {})
    assert excinfo.value.code == "missing_argument"


def test_invalid_type_rejected(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "get_task", {"task_id": 123})
    assert excinfo.value.code == "invalid_argument"


def test_enum_rejected(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": "http://127.0.0.1/", "mode": "zzz"})
    assert excinfo.value.code == "invalid_argument"


def test_unknown_tool_rejected(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "no_such_tool", {})
    assert excinfo.value.code == "unknown_tool"


# ── 只读工具 ─────────────────────────────────────────────────────────────────


def test_list_tasks_and_get_task(ctx):
    listed = mcp_tools.call_tool(ctx, "list_tasks", {})
    assert listed["count"] == 1
    assert listed["tasks"][0]["task_id"] == TASK_ID
    single = mcp_tools.call_tool(ctx, "get_task", {"task_id": TASK_ID})
    assert single["task"]["target"] == "http://127.0.0.1:18080/"


def test_list_reports_uses_task_index(ctx):
    listed = mcp_tools.call_tool(ctx, "list_reports", {})
    assert listed["count"] == 1
    assert listed["reports"][0]["finding_count"] == len(UNKNOWN_ROWS)


def test_get_results_returns_engine_rows(ctx):
    got = mcp_tools.call_tool(ctx, "get_results", {"task_id": TASK_ID})
    assert got["total"] == len(UNKNOWN_ROWS)
    assert got["results"][0]["name"] == "任意文件读取"


def test_get_report_matches_engine(ctx):
    """报告结论必须与直接调用引擎（ReportBuilder）逐项一致。"""
    from core.report import ReportBuilder
    from lib.mcp_tools import _rows_to_results

    rows = ctx.storage.get_results(TASK_ID)
    expected = ReportBuilder(_rows_to_results(rows), target="http://127.0.0.1:18080/", summary={}).to_dict()

    got = mcp_tools.call_tool(ctx, "get_report", {"task_id": TASK_ID})
    assert got["report"]["risk_distribution"] == expected["risk_distribution"]
    assert got["report"]["vuln_count"] == expected["vuln_count"]
    assert got["report"]["results"] if False else True  # 结论里不回传全量结果行
    assert "results" not in got["report"]


def test_plan_rescan_matches_planner(ctx):
    """复扫计划必须与直接调用确定性规划器逐项一致（只差 generated_at）。"""
    from lib import rescan_planner

    rows = ctx.storage.get_results(TASK_ID)
    expected = rescan_planner.build_rescan_plan(
        rows,
        target="http://127.0.0.1:18080/",
        mode="p",
        source=TASK_ID,
        source_kind="task",
        coverage=None,
        request_count=9,
    )
    got = mcp_tools.call_tool(ctx, "plan_rescan", {"task_id": TASK_ID})["plan"]
    expected_cmp = dict(expected)
    got_cmp = dict(got)
    expected_cmp.pop("generated_at", None)
    got_cmp.pop("generated_at", None)
    assert got_cmp == expected_cmp


def test_get_ai_analysis_disabled_when_missing(ctx):
    got = mcp_tools.call_tool(ctx, "get_ai_analysis", {"task_id": TASK_ID})
    assert got["status"] == "disabled"
    assert got["analysis"] is None


def test_get_capabilities_reports_levels(ctx):
    got = mcp_tools.call_tool(ctx, "get_capabilities", {})
    ids = {item["id"] for item in got["capabilities"]}
    assert "mcp-server-readonly" in ids
    assert "mcp-scan-tool" in ids


def test_fingerprint_and_probe_tools(monkeypatch, ctx):
    """在线指纹 / 可达性预检：只读工具，返回安全字段且不写任务表。"""
    import core.fingerprint as fp_mod
    import core.http as http_mod
    import core.session as session_mod

    class _Session:
        closed = False

        def __init__(self, timeout=8):
            self.timeout = timeout

        def close(self):
            self.closed = True

    class _Fp:
        cms = "ruoyi"
        version = "4.8.0"
        confidence = 0.97
        matched = ["title", "logo"]

    sessions = []

    def _make_session(timeout=8):
        s = _Session(timeout)
        sessions.append(s)
        return s

    monkeypatch.setattr(session_mod, "SessionManager", _make_session)
    monkeypatch.setattr(fp_mod, "detect_cms", lambda target, session: _Fp())
    monkeypatch.setattr(fp_mod, "detect_waf", lambda target, session: {"waf": "none", "display": "未识别"})
    got = mcp_tools.call_tool(ctx, "fingerprint", {"target": "127.0.0.1:18080", "timeout": 3})
    assert got["target"] == "http://127.0.0.1:18080/"
    assert got["cms"] == "ruoyi" and got["confidence"] == 0.97
    assert got["waf"] == "none" and sessions and sessions[0].closed is True

    monkeypatch.setattr(http_mod, "preflight", lambda target, timeout=5.0: (False, "tcp", "连接被拒"))
    probed = mcp_tools.call_tool(ctx, "probe", {"target": "127.0.0.1:18080", "timeout": 2})
    assert probed["ok"] is False and probed["stage"] == "tcp" and probed["reason"] == "连接被拒"
    assert ctx.storage.list_tasks() and len(ctx.storage.list_tasks()) == 1


def test_fingerprint_and_probe_reject_bad_target_and_hide_errors(monkeypatch, ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "probe", {"target": "ftp://example.com/"})
    assert excinfo.value.code == "invalid_target"
    with pytest.raises(mcp_tools.ToolError) as excinfo2:
        mcp_tools.call_tool(ctx, "fingerprint", {"target": "http://user:pass@127.0.0.1:18080/"})
    assert excinfo2.value.code == "invalid_target"
    with pytest.raises(mcp_tools.ToolError) as excinfo3:
        mcp_tools.call_tool(ctx, "probe", {"target": "http://127.0.0.1:18080/", "timeout": 99})
    assert excinfo3.value.code == "invalid_argument"

    import core.fingerprint as fp_mod
    import core.session as session_mod

    class _Session:
        def close(self):
            pass

    monkeypatch.setattr(session_mod, "SessionManager", lambda timeout=8: _Session())

    def _boom(target, session):
        raise RuntimeError("internal path C:/secret/config.yml")

    monkeypatch.setattr(fp_mod, "detect_cms", _boom)
    with pytest.raises(mcp_tools.ToolError) as excinfo4:
        mcp_tools.call_tool(ctx, "fingerprint", {"target": "127.0.0.1:18080"})
    assert excinfo4.value.code == "probe_failed"
    assert "secret" not in excinfo4.value.message and "Traceback" not in excinfo4.value.message


def test_tool_layer_gate_messages_use_context_flags(storage):
    """MCP 与 Agent 共用工具层，但拒绝文案里的开关名各用各的。"""
    fake = _FakeOrchestrator()
    agent_ctx = mcp_tools.ToolContext(
        storage=storage,
        orchestrator=fake,
        allow_scan=True,
        allow_targets=(),
        scan_flag="--agent-allow-scan",
        target_flag="--agent-allow-target",
    )
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(agent_ctx, "submit_scan", {"target": "http://127.0.0.1:18080/"})
    assert "--agent-allow-target" in excinfo.value.message
    assert fake.requests == []


# ── 主动工具 ─────────────────────────────────────────────────────────────────


def test_submit_scan_disabled_by_default(ctx):
    """默认关闭：明确拒绝，且不产生任何扫描。"""
    fake = _FakeOrchestrator()
    ctx.orchestrator = fake
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": "http://127.0.0.1:18080/"})
    assert excinfo.value.code == "scan_disabled"
    assert fake.requests == [], "被拒绝的调用不得产生扫描"


def test_submit_scan_rejects_target_outside_allowlist(ctx):
    fake = _FakeOrchestrator()
    ctx.orchestrator = fake
    ctx.allow_scan = True
    ctx.allow_targets = ("http://127.0.0.1:18080/",)
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": "http://10.0.0.1:8080/"})
    assert excinfo.value.code == "target_not_allowed"
    assert fake.requests == [], "白名单外目标不得产生扫描"


def test_submit_scan_allows_allowlisted_target(ctx):
    fake = _FakeOrchestrator()
    ctx.orchestrator = fake
    ctx.allow_scan = True
    ctx.allow_targets = ("http://127.0.0.1:18080/",)
    got = mcp_tools.call_tool(ctx, "submit_scan", {"target": "http://127.0.0.1:18080/", "mode": "p"})
    assert got["task_id"] == "fake-task-id"
    assert len(fake.requests) == 1
    assert fake.requests[0].target == "http://127.0.0.1:18080/"


def test_allowlist_requires_explicit_switch(ctx):
    """给了白名单但没开开关 → 仍然关闭。"""
    fake = _FakeOrchestrator()
    ctx.orchestrator = fake
    ctx.allow_targets = ("http://127.0.0.1:18080/",)
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": "http://127.0.0.1:18080/"})
    assert excinfo.value.code == "scan_disabled"
    assert fake.requests == []


def test_target_matching_rules():
    match = mcp_tools._target_matches
    assert match("http://127.0.0.1:8080", "http://127.0.0.1:8080")
    assert match("http://127.0.0.1:8080/", "http://127.0.0.1:8080")
    assert match("http://127.0.0.1:8080/admin", "http://127.0.0.1:8080")
    assert not match("http://127.0.0.1:9090", "http://127.0.0.1:8080")
    assert not match("https://127.0.0.1:8080", "http://127.0.0.1:8080")
    assert not match("http://user:pass@127.0.0.1:8080", "http://127.0.0.1:8080")


# ── 错误信息边界 ─────────────────────────────────────────────────────────────


def test_errors_hide_paths_and_stack(ctx):
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "get_task", {"task_id": "does-not-exist"})
    message = excinfo.value.message
    assert "Traceback" not in message
    assert "/" not in message.replace("does-not-exist", "")
    assert "\\" not in message
