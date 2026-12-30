"""v2.9 MCP 传输层单测：真实 MCP 客户端会话（内存内 stdio 等价通道）。

这里走的是**真实协议**：SDK 的 ClientSession 与我们的 Server 之间完成 initialize
握手、tools/list、tools/call 全流程，不是直接调用处理函数。
进程级 stdio（子进程）的端到端取证在 scripts/check_mcp_e2e.py。
"""

from __future__ import annotations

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
