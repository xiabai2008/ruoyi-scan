"""v2.9 MCP 传输层单测：真实 MCP 客户端会话（内存内 stdio 等价通道）。

这里走的是**真实协议**：SDK 的 ClientSession 与我们的 Server 之间完成 initialize
握手、tools/list、tools/call 全流程，不是直接调用处理函数。
进程级 stdio（子进程）的端到端取证在 scripts/check_mcp_e2e.py。
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("mcp", reason="MCP SDK 是可选依赖，未安装时跳过")

from core.storage import Storage  # noqa: E402
from lib import mcp_tools  # noqa: E402
from lib.mcp_server import build_server  # noqa: E402

TASK_ID = "mcp-server-task"


def _ctx(tmp_path):
    storage = Storage(str(tmp_path / "tasks.db"))
    storage.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": "http://127.0.0.1:18080/",
            "mode": "p",
            "started_at": 1.0,
        },
    )
    storage.save_results(
        TASK_ID,
        [
            {
                "kind": "vuln",
                "name": "Swagger 未授权",
                "status": "CONFIRMED",
                "severity": "high",
                "url": "http://127.0.0.1:18080/v3/api-docs",
                "evidence": "返回接口列表",
                "extra": {},
            }
        ],
    )
    return mcp_tools.ToolContext(storage=storage)


def _run(coro_fn, ctx):
    import anyio

    async def _main():
        from mcp.shared.memory import create_connected_server_and_client_session

        server = build_server(ctx)
        async with create_connected_server_and_client_session(server) as session:
            await session.initialize()
            return await coro_fn(session)

    return anyio.run(_main)


def test_handshake_and_list_tools(tmp_path):
    async def _check(session):
        tools = await session.list_tools()
        return tools.tools

    tools = _run(_check, _ctx(tmp_path))
    names = [tool.name for tool in tools]
    assert "list_tasks" in names and "submit_scan" in names
    by_name = {tool.name: tool for tool in tools}
    assert by_name["list_tasks"].annotations.readOnlyHint is True
    assert by_name["submit_scan"].annotations.readOnlyHint is False
    assert by_name["submit_scan"].inputSchema["required"] == ["target"]


def test_call_readonly_tool_returns_structured_content(tmp_path):
    async def _check(session):
        return await session.call_tool("get_task", {"task_id": TASK_ID})

    result = _run(_check, _ctx(tmp_path))
    assert result.isError is False
    assert result.structuredContent["task"]["task_id"] == TASK_ID


def test_credential_argument_is_rejected_over_protocol(tmp_path):
    async def _check(session):
        return await session.call_tool("submit_scan", {"target": "http://127.0.0.1/", "api_key": "sk-secret-value"})

    result = _run(_check, _ctx(tmp_path))
    assert result.isError is True
    text = result.content[0].text
    assert "sk-secret-value" not in text
    assert "credentials_not_accepted" in text


def test_submit_scan_denied_by_default_over_protocol(tmp_path):
    async def _check(session):
        return await session.call_tool("submit_scan", {"target": "http://127.0.0.1:18080/"})

    result = _run(_check, _ctx(tmp_path))
    assert result.isError is True
    assert "scan_disabled" in result.content[0].text


# ── v2.9 第二批：tools/list 契约快照 / outputSchema / 错误负载 ─────────────────

# 独立快照：顺序、名称、标题、四项注解、入参必填、输出必填。
# 工具声明发生有意变更时，必须同步更新本表。
TOOLS_LIST_SNAPSHOT = [
    ("list_plugins", "列出扫描插件", (True, False, True, False), (), ("packages", "categories", "plugins", "count")),
    ("get_capabilities", "列出能力分级", (True, False, True, False), (), ("capabilities", "counts")),
    ("list_tasks", "列出扫描任务", (True, False, True, False), (), ("tasks", "count")),
    ("list_reports", "列出可读报告", (True, False, True, False), (), ("reports", "count")),
    ("get_task", "读取任务状态", (True, False, True, False), ("task_id",), ("task",)),
    (
        "get_results",
        "读取扫描结果",
        (True, False, True, False),
        ("task_id",),
        ("task_id", "total", "offset", "returned", "results"),
    ),
    (
        "get_report",
        "读取报告结论",
        (True, False, True, False),
        ("task_id",),
        ("task_id", "report", "findings", "finding_count"),
    ),
    (
        "get_ai_analysis",
        "读取 AI 说明",
        (True, False, True, False),
        ("task_id",),
        ("task_id", "status", "reason", "analysis"),
    ),
    ("plan_rescan", "生成复扫计划", (True, False, True, False), ("task_id",), ("task_id", "plan", "ai")),
    (
        "fingerprint",
        "在线指纹探测",
        (True, False, True, True),
        ("target",),
        ("target", "cms", "version", "confidence", "matched", "waf", "waf_display"),
    ),
    (
        "probe",
        "目标可达性预检",
        (True, False, True, True),
        ("target",),
        ("target", "ok", "stage", "reason", "elapsed_ms"),
    ),
    (
        "submit_scan",
        "发起扫描（默认关闭）",
        (False, False, False, True),
        ("target",),
        ("task_id", "status", "target", "mode", "message"),
    ),
]


def test_tools_list_contract_snapshot(tmp_path):
    ctx = _ctx(tmp_path)

    async def _check(session):
        return await session.list_tools()

    listed = _run(_check, ctx).tools
    actual = [
        (
            tool.name,
            tool.title,
            (
                tool.annotations.readOnlyHint,
                tool.annotations.destructiveHint,
                tool.annotations.idempotentHint,
                tool.annotations.openWorldHint,
            ),
            tuple(tool.inputSchema.get("required") or []),
            tuple((tool.outputSchema or {}).get("required") or []),
        )
        for tool in listed
    ]
    assert actual == TOOLS_LIST_SNAPSHOT

    specs = mcp_tools.tool_specs(ctx)
    assert [tool.name for tool in listed] == [spec.name for spec in specs]
    for tool, spec in zip(listed, specs):
        assert tool.description == spec.description
        assert tool.inputSchema == spec.input_schema
        assert tool.outputSchema == spec.output_schema
        hints = spec.annotations
        assert tool.annotations.readOnlyHint is hints.read_only_hint
        assert tool.annotations.destructiveHint is hints.destructive_hint
        assert tool.annotations.idempotentHint is hints.idempotent_hint
        assert tool.annotations.openWorldHint is hints.open_world_hint


def _protocol_error(result) -> dict:
    assert result.isError is True
    payload = json.loads(result.content[0].text)
    assert set(payload) == {"error"}
    error = payload["error"]
    assert set(error) == {"code", "message", "hint"}
    for key in ("code", "message", "hint"):
        assert isinstance(error[key], str) and error[key].strip(), key
    return error


def test_error_payload_over_protocol_has_hint_and_fixed_shape(tmp_path):
    calls = [
        ("get_task", {}, "missing_argument"),
        ("get_task", {"task_id": "ghost-task"}, "task_not_found"),
        ("no_such_tool", {}, "unknown_tool"),
        ("submit_scan", {"target": "http://127.0.0.1:18080/"}, "scan_disabled"),
        (
            "submit_scan",
            {"target": "http://127.0.0.1:18080/", "api_key": "sk-secret-value"},
            "credentials_not_accepted",
        ),
    ]

    async def _check(session):
        results = []
        for name, arguments, _expected in calls:
            results.append(await session.call_tool(name, arguments))
        return results

    results = _run(_check, _ctx(tmp_path))
    for result, (name, arguments, expected_code) in zip(results, calls):
        error = _protocol_error(result)
        assert error["code"] == expected_code, (name, arguments)
        if "sk-secret-value" in str(arguments):
            assert "sk-secret-value" not in result.content[0].text


def test_internal_error_fallback_over_protocol_hides_details(tmp_path, monkeypatch):
    def _boom(ctx, name, arguments=None):
        raise RuntimeError("C:/secret/config.yml Traceback")

    monkeypatch.setattr(mcp_tools, "call_tool", _boom)

    async def _check(session):
        return await session.call_tool("get_task", {"task_id": TASK_ID})

    result = _run(_check, _ctx(tmp_path))
    error = _protocol_error(result)
    assert error["code"] == "internal_error"
    text = result.content[0].text
    assert "C:/secret" not in text and "Traceback" not in text
