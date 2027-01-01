"""v2.9 CLI：`--agent` 内置 Agent 对话入口（枚依助手）。

职责边界
========
- 只做装配与终端交互循环：工具层、闸门、授权提醒、function calling 全部在
  `lib/agent_runtime.py` / `lib/mcp_tools.py` 中实现；
- AI 未启用/未配置时：不 import 任何 `lib.ai_*`、不发请求、不产生 AI 输出，
  打印「未启用（可选）」并返回退出码 2（零配置等价）；
- 发起扫描闸门：Agent 已启用 → 目标命中 `--agent-allow-target` 白名单 → 输出授权提醒
  → 用户在终端显式输入 y 确认 → 调用 submit_scan。与 MCP 的 `--mcp-*` 配置各管各的。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from common.console import force_utf8_stdin, force_utf8_stdio

if TYPE_CHECKING:  # pragma: no cover
    from lib.agent_runtime import AgentRuntime


def _build_runtime(args: Any) -> "AgentRuntime":
    from core.orchestrator import ScanOrchestrator
    from core.storage import DEFAULT_DB_PATH, Storage
    from core.task_registry import TaskRegistry
    from lib.agent_runtime import AgentRuntime

    db_path = str(getattr(args, "db_path", "") or "") or DEFAULT_DB_PATH
    storage = Storage(db_path)
    registry = TaskRegistry(storage=storage)
    orchestrator = ScanOrchestrator(registry=registry)
    allow_targets = tuple(str(item) for item in (getattr(args, "agent_allow_target", None) or []))
    return AgentRuntime(
        storage,
        registry=registry,
        orchestrator=orchestrator,
        allow_scan=bool(getattr(args, "agent_allow_scan", False)),
        allow_targets=allow_targets,
        allow_cancel=bool(getattr(args, "agent_allow_cancel", False)),
        cli_args=args,
    )


def _print_gate_warning(runtime: "AgentRuntime") -> None:
    if runtime.allow_scan and not runtime.allow_targets:
        print("[!] 已开启 --agent-allow-scan，但未给 --agent-allow-target 白名单：发起扫描对任何目标都会被拒绝。")
    if not runtime.allow_scan and runtime.allow_targets:
        print("[!] 已给 --agent-allow-target 白名单，但未开启 --agent-allow-scan：发起扫描仍然关闭（默认关闭）。")
    if runtime.allow_cancel and not runtime.allow_targets:
        print("[!] 已开启 --agent-allow-cancel，但未给 --agent-allow-target 白名单：取消扫描对任何目标都会被拒绝。")
    if runtime.allow_cancel and runtime.allow_scan:
        print(
            "[i] --agent-allow-cancel 与 --agent-allow-scan 是两套独立授权："
            "开了一个不会顺带打开另一个；取消仍只作用于白名单内的目标任务。"
        )


def _print_result(result: dict) -> None:
    reply = str(result.get("reply") or "")
    if reply:
        print(reply)
    for record in result.get("tool_calls") or []:
        if not isinstance(record, dict):
            continue
        mark = "OK" if record.get("ok") else "ERR"
        print("  [工具 %s] %s: %s" % (mark, record.get("name", ""), record.get("summary") or record.get("error") or ""))


def _ask_confirm(target: str, attempt: Any = None) -> bool:
    suffix = "（第 %d 次尝试）" % int(attempt) if isinstance(attempt, int) and not isinstance(attempt, bool) else ""
    try:
        answer = input("确认对 %s 发起扫描%s？输入 y 确认，其他任意输入取消: " % (target, suffix)).strip().lower()
    except EOFError:
        print("")
        return False
    return answer in ("y", "yes", "确认")


def _confirm_flow(runtime: "AgentRuntime", session_id: str, pending: dict) -> str:
    target = str(pending.get("target") or "")
    if not _ask_confirm(target, pending.get("attempt")):
        result = runtime.cancel_pending(session_id)
        _print_result(result)
        return str(result.get("session_id") or session_id)
    result = runtime.chat(session_id=session_id, message="", confirm_token=str(pending.get("token") or ""))
    _print_result(result)
    return str(result.get("session_id") or session_id)


def run_agent_mode(args: Any) -> int:
    """启动内置 Agent 对话（交互循环）。返回进程退出码。"""
    # 进程入口兜底：本入口会直接向 stdout 打印中文（未启用提示 / 授权提醒 /
    # 工具结果）。Windows 控制台默认走 ANSI 代码页（英文系统 cp1252 /
    # 中文系统 GBK），未重配置时 print 抛 UnicodeEncodeError 让进程带
    # 退出码 1 崩掉。此处固定 UTF-8 + errors=replace：最坏情况乱码，
    # 绝不中断程序。
    force_utf8_stdio()
    force_utf8_stdin()
    runtime = _build_runtime(args)
    status = runtime.status()
    if not status.get("available"):
        print("[!] 枚依助手未启用（可选）：%s" % (status.get("hint") or status.get("reason") or "AI 未启用或未配置"))
        return 2
    print("枚依助手已就绪（模型：%s）。输入 /exit 退出，/status 查看状态。" % (status.get("model") or "未命名"))
    _print_gate_warning(runtime)
    session_id = ""
    try:
        while True:
            try:
                line = input("你> ").strip()
            except EOFError:
                print("")
                break
            except KeyboardInterrupt:
                print("")
                break
            if not line:
                continue
            if line in ("/exit", "/quit", "exit", "quit"):
                break
            if line == "/status":
                st = runtime.status()
                print(
                    "状态：%s；扫描闸门：%s；白名单目标数：%d"
                    % (
                        st.get("hint", ""),
                        "已开启" if (st.get("scan_gate") or {}).get("allow_scan") else "关闭（默认）",
                        len((st.get("scan_gate") or {}).get("allow_targets") or []),
                    )
                )
                continue
            result = runtime.chat(session_id=session_id, message=line)
            session_id = str(result.get("session_id") or session_id)
            if result.get("status") == "disabled":
                print("[!] %s" % (result.get("hint") or "枚依助手未启用（可选）"))
                continue
            _print_result(result)
            pending = result.get("requires_confirmation")
            if isinstance(pending, dict) and pending.get("token"):
                session_id = _confirm_flow(runtime, session_id, pending)
    except KeyboardInterrupt:
        return 0
    return 0


__all__ = ["run_agent_mode"]
