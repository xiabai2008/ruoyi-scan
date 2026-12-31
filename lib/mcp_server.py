"""v2.9 MCP Server：stdio 传输层（JSON-RPC over stdio）。

传输层只做协议适配
==================
本模块**不包含任何业务逻辑**：MCP 请求 → `lib/mcp_tools` 的工具层 → 结果回传。
判定、排序、去重、覆盖度全部来自引擎（core/report.py、lib/rescan_planner.py），
因此「助手经 MCP 看到的结论」与「直接调用引擎得到的结论」是同一份数据。

为什么用官方 SDK 而不是手写 JSON-RPC
====================================
仓库规划（docs/plan_v2.6_ai/README.md WP-G）原写「标准库实现 JSON-RPC over stdio」，
但那会把协议细节（握手、能力协商、工具 schema、分页、错误码）全部自己维护一遍，
长期成本高于收益。官方 MCP Python SDK 作为**可选组件**引入：

- 核心依赖清单不变（`scripts/check_deps.py` 门禁的核心依赖行不变）；
- 装不装 SDK 都不影响扫描器其余功能（零配置等价）：未安装时启动会明确提示缺依赖；
- 工具层与 SDK 解耦，未来换传输层（HTTP/SSE）或做内置 Agent 都不用重写工具。

依赖：
    pip install "ruoyi-scan[mcp]"

安全边界（与工具层一致，传输层不得放宽）
========================================
- 错误一律由本模块自己构造：SDK 默认会把异常 `str(e)` 回显给客户端，
  那样会漏出绝对路径与堆栈。本模块只回显「错误码 + 一句人话 + 可操作提示（hint）」。
- 工具入参不用 SDK 的 schema 校验（`validate_input=False`）：改用工具层自己的校验，
  这样「参数里含凭据」能**先于** schema 报错被拦下，且错误文案只含键名。
"""

from __future__ import annotations

import json
from io import TextIOWrapper
from typing import Any, Callable, Dict, Optional, cast

from lib import mcp_tools

MCP_SERVER_NAME = "ruoyi-scan"

_INSTRUCTIONS = (
    "若依（RuoYi）专项漏洞扫描器的 MCP 工具集。默认只读：可列出插件与能力分级、"
    "列出扫描任务与报告、按 task_id 读取结果与报告结论、生成 UNKNOWN 复扫计划。"
    "判定与排序由引擎给出，助手不能改写判定。发起扫描的工具默认关闭，"
    "需服务端显式开启且目标在白名单内。"
)


class McpUnavailable(RuntimeError):
    """MCP SDK 未安装（可选依赖缺失）。"""


def _to_tool(spec: mcp_tools.ToolSpec) -> Any:
    """工具声明 → MCP Tool：注解直接取 ToolSpec 显式声明，并输出 outputSchema。"""
    from mcp import types

    hints = spec.annotations
    return types.Tool(
        name=spec.name,
        title=spec.title,
        description=spec.description,
        inputSchema=spec.input_schema,
        outputSchema=spec.output_schema,
        annotations=types.ToolAnnotations(
            readOnlyHint=hints.read_only_hint,
            destructiveHint=hints.destructive_hint,
            idempotentHint=hints.idempotent_hint,
            openWorldHint=hints.open_world_hint,
        ),
    )


def _error_result(payload: Dict[str, Any]) -> Any:
    """错误响应（自建文案，不回显异常细节）。"""
    from mcp import types

    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))],
        isError=True,
    )


def build_server(ctx: mcp_tools.ToolContext) -> Any:
    """构造 MCP Server 实例（只挂协议，工具逻辑在 lib/mcp_tools）。"""
    try:
        from mcp.server.lowlevel import Server
    except ImportError as exc:  # pragma: no cover - 缺可选依赖时给出明确提示
        raise McpUnavailable('MCP SDK 未安装：pip install "ruoyi-scan[mcp]"（可选依赖，不影响扫描器其余功能）') from exc

    from config import settings

    server = Server(name=MCP_SERVER_NAME, version=settings.VERSION, instructions=_INSTRUCTIONS)

    # MCP SDK 不带类型信息（可选依赖；strict 门禁下按 Any 处理）：直接用 SDK 装饰器
    # 会被判「未标注装饰器把被装饰函数降级成未标注」。这里用 cast 给装饰器一个
    # 等价的**有类型**签名——运行期行为完全不变（cast 是运行期空操作，
    # 装饰器还是 SDK 那个），只是让类型检查知道它是 Callable -> Callable 的装饰器。
    _list_tools_decorator = cast(
        "Callable[[Callable[..., Any]], Callable[..., Any]]",
        server.list_tools(),
    )
    _call_tool_decorator = cast(
        "Callable[[Callable[..., Any]], Callable[..., Any]]",
        server.call_tool(validate_input=False),
    )

    @_list_tools_decorator
    async def _list_tools() -> Any:
        return [_to_tool(spec) for spec in mcp_tools.tool_specs(ctx)]

    @_call_tool_decorator
    async def _call_tool(name: str, arguments: Dict[str, Any]) -> Any:
        try:
            return mcp_tools.call_tool(ctx, name, arguments)
        except mcp_tools.ToolError as exc:
            return _error_result(exc.to_payload())
        except Exception:  # noqa: BLE001 - 兜底：内部异常不得把细节泄给外部
            return _error_result(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "工具执行失败（内部错误详情已隐藏）。",
                        "hint": "请如实说明工具执行失败，不要编造数据结论；可稍后重试或改用其他只读工具。",
                    }
                }
            )

    return server


def serve_stdio(ctx: mcp_tools.ToolContext, stdout_buffer: Optional[Any] = None) -> None:
    """在当前进程上运行 MCP stdio 服务（阻塞，直到客户端断开）。

    stdout_buffer：协议输出通道的**二进制**缓冲。传入它是为了在「把 sys.stdout
    改指 stderr（避免任何杂散 print 污染协议流）」之后，仍能把 JSON-RPC 帧写到
    真正的 stdout 上。
    """
    try:
        import anyio
        from mcp.server.stdio import stdio_server
    except ImportError as exc:
        raise McpUnavailable('MCP SDK 未安装：pip install "ruoyi-scan[mcp]"（可选依赖，不影响扫描器其余功能）') from exc

    server = build_server(ctx)

    async def _run() -> None:
        kwargs: Dict[str, Any] = {}
        if stdout_buffer is not None:
            # 与 SDK 默认实现同口径：重新包一层 UTF-8 文本流，避免 Windows 上
            # GBK 编码把中文报错信息写坏。
            kwargs["stdout"] = anyio.wrap_file(TextIOWrapper(stdout_buffer, encoding="utf-8"))
        async with stdio_server(**kwargs) as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    anyio.run(_run)


__all__ = ["MCP_SERVER_NAME", "McpUnavailable", "build_server", "serve_stdio"]
