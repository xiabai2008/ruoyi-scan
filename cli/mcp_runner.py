"""v2.9 CLI：`--mcp` 模式入口（启动 MCP stdio 服务）。

职责边界
========
本模块只做「装配 + 通道隔离」：

- 装配工具层上下文（存储层 / 任务注册表 / 编排器 / 白名单）；
- **把 stdout 独占给协议**：MCP 的 JSON-RPC 帧走 stdout，任何杂散 print 都会
  破坏协议流。这里在启动服务前把 `sys.stdout` 改指 `sys.stderr`，
  并把原始 stdout 的二进制缓冲交给协议层——于是「谁想打印都打不到协议流上」，
  日志与提示统一走 stderr。
- 主动工具的开关与白名单只在这里从命令行参数注入，默认关闭。

零配置等价：不传 `--mcp` 时，本模块完全不被导入（main.py 走正常分发路径）。
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any, List

if TYPE_CHECKING:  # pragma: no cover - 仅供类型检查，运行时保持懒加载
    from lib.mcp_tools import ToolContext


def _build_context(args: Any) -> "ToolContext":
    """装配工具层上下文。"""
    from core.orchestrator import ScanOrchestrator
    from core.storage import DEFAULT_DB_PATH, Storage
    from core.task_registry import TaskRegistry
    from lib.mcp_tools import ToolContext

    db_path = str(getattr(args, "db_path", "") or "") or DEFAULT_DB_PATH
    storage = Storage(db_path)
    registry = TaskRegistry(storage=storage)
    orchestrator = ScanOrchestrator(registry=registry)
    allow_targets = tuple(str(item) for item in (getattr(args, "mcp_allow_target", None) or []))
    ctx = ToolContext(
        storage=storage,
        registry=registry,
        orchestrator=orchestrator,
        allow_scan=bool(getattr(args, "mcp_allow_scan", False)),
        allow_targets=allow_targets,
        allow_cancel=bool(getattr(args, "mcp_allow_cancel", False)),
    )
    return ctx


def _warn(args: Any) -> None:
    """开关组合的提醒（走 stderr，不污染协议流）。"""
    allow_scan = bool(getattr(args, "mcp_allow_scan", False))
    targets: List[str] = [str(item) for item in (getattr(args, "mcp_allow_target", None) or [])]
    if allow_scan and not targets:
        print(
            "[!] 已开启 --mcp-allow-scan，但未给 --mcp-allow-target 白名单：发起扫描工具对任何目标都会被拒绝。",
            file=sys.stderr,
            flush=True,
        )
    if not allow_scan and targets:
        print(
            "[!] 已给 --mcp-allow-target 白名单，但未开启 --mcp-allow-scan："
            "发起扫描工具仍然关闭（默认关闭，需显式开启）。",
            file=sys.stderr,
            flush=True,
        )
    allow_cancel = bool(getattr(args, "mcp_allow_cancel", False))
    if allow_cancel and not targets:
        print(
            "[!] 已开启 --mcp-allow-cancel，但未给 --mcp-allow-target 白名单：取消扫描工具对任何目标都会被拒绝。",
            file=sys.stderr,
            flush=True,
        )
    if allow_cancel and allow_scan:
        print(
            "[i] --mcp-allow-cancel 与 --mcp-allow-scan 是两套独立授权："
            "开了一个不会顺带打开另一个；取消仍只作用于白名单内的目标任务。",
            file=sys.stderr,
            flush=True,
        )


def run_mcp_mode(args: Any) -> int:
    """启动 MCP stdio 服务（阻塞）。返回进程退出码。"""
    from lib import output

    # 静音库内的标准输出（报告/表格打印）：协议流里不能出现任何非协议内容。
    try:
        output.set_quiet(True)
    except Exception:  # noqa: BLE001 - 静音失败不应阻断启动
        pass

    ctx = _build_context(args)
    _warn(args)

    # stdout 独占给协议：保留原始 stdout 对象（防止其被 GC 时关掉底层缓冲），
    # 之后所有 print 都落到 stderr。
    protocol_stdout = sys.stdout
    protocol_buffer = getattr(protocol_stdout, "buffer", None)
    sys.stdout = sys.stderr

    try:
        from lib.mcp_server import McpUnavailable, serve_stdio

        serve_stdio(ctx, protocol_buffer)
    except McpUnavailable as exc:
        print("[!] %s" % exc, file=sys.stderr, flush=True)
        return 2
    except KeyboardInterrupt:
        return 0
    finally:
        sys.stdout = protocol_stdout
    return 0


__all__ = ["run_mcp_mode"]
