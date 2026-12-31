#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.9 MCP 端到端：真实 MCP 客户端 → 真实 stdio 子进程 → 真实 SQLite。

只访问 127.0.0.1（回环），不访问任何外部地址、不调用任何大模型。

覆盖：
  1. **握手**：真实 MCP 客户端与 stdio 子进程完成 initialize 协商；
  2. **列工具**：工具清单齐全，且只读/主动标注正确；
  3. **逐个调用只读工具**：list_plugins / get_capabilities / list_tasks / list_reports /
     get_task / get_results / get_report / get_ai_analysis / plan_rescan；
  4. **与引擎一致**：plan_rescan 的步骤顺序/插件集合/预期收益与直接调用
     `lib/rescan_planner.build_rescan_plan` 逐项一致；get_report 的结论与直接调用
     `core.report.ReportBuilder` 一致；
  5. **默认关闭**：未开 `--mcp-allow-scan` 时 submit_scan 被明确拒绝，且**不产生任何扫描**
     （任务数不变）；
  6. **白名单**：开启 `--mcp-allow-scan --mcp-allow-target` 后，白名单外目标仍被拒绝
     且不产生扫描；白名单内目标提交成功（可查到 task_id）。

用法：
  python scripts/check_mcp_e2e.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    print('[!] 未安装 MCP SDK：pip install "ruoyi-scan[mcp]"（或 pip install -r requirements-dev.txt）')
    raise SystemExit(2)

TASK_ID = "e2e-mcp-task"
ALLOWED_TARGET = "http://127.0.0.1:18080/"
DENIED_TARGET = "http://10.0.0.1:8080/"

SEED_RESULTS: List[Dict[str, Any]] = [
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


def _readonly_calls(probe_target: str) -> List[Tuple[str, Dict[str, Any]]]:
    return [
        ("list_plugins", {}),
        ("get_capabilities", {}),
        ("list_tasks", {}),
        ("list_reports", {}),
        ("get_task", {"task_id": TASK_ID}),
        ("get_results", {"task_id": TASK_ID}),
        ("get_report", {"task_id": TASK_ID}),
        ("get_ai_analysis", {"task_id": TASK_ID}),
        ("plan_rescan", {"task_id": TASK_ID}),
        ("fingerprint", {"target": probe_target, "timeout": 2}),
        ("probe", {"target": probe_target, "timeout": 2}),
    ]


class _FingerprintHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        body = b"<html><head><title>RuoYi</title></head><body>RuoYi</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_failures: List[str] = []


def _log(msg: str) -> None:
    print(msg, flush=True)


def _check(condition: bool, message: str) -> None:
    if condition:
        _log("  [OK] %s" % message)
    else:
        _failures.append(message)
        _log("  [FAIL] %s" % message)


def _seed(db_path: Path) -> None:
    """写入种子任务与结果（真实 SQLite）。"""
    from core.storage import Storage

    storage = Storage(str(db_path))
    storage.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": ALLOWED_TARGET,
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.0,
            "duration": 1.0,
            "request_count": 9,
        },
    )
    storage.save_results(TASK_ID, list(SEED_RESULTS))


def _server_args(db_path: Path, extra: List[str]) -> List[str]:
    return ["main.py", "--mcp", "--db-path", str(db_path)] + extra


async def _session(args: List[str], body):
    """起一个真实 stdio 子进程并完成握手，随后执行 body(session, init)。"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONIOENCODING"] = "utf-8"
    # 清掉可能影响零配置语义的 AI 环境变量（本用例要求「不依赖 AI 也能用」）
    for key in list(env):
        if key.startswith("RUOYI_AI_"):
            env.pop(key)
    params = StdioServerParameters(command=sys.executable, args=args, cwd=str(REPO), env=env)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            return await body(session, init)


def _run_session(args: List[str], body):
    import anyio

    return anyio.run(lambda: _session(args, body))


def _expected_plan() -> Dict[str, Any]:
    from lib import rescan_planner

    return rescan_planner.build_rescan_plan(
        list(SEED_RESULTS),
        target=ALLOWED_TARGET,
        mode="p",
        source=TASK_ID,
        source_kind="task",
        coverage=None,
        request_count=9,
    )


def _expected_report() -> Dict[str, Any]:
    from core.report import ReportBuilder
    from lib.mcp_tools import _rows_to_results

    builder = ReportBuilder(_rows_to_results(list(SEED_RESULTS)), target=ALLOWED_TARGET, summary={})
    return builder.to_dict()


def _phase_readonly(db_path: Path, probe_target: str) -> Dict[str, Any]:
    """阶段一：握手 + 列工具 + 逐个调用只读工具 + 与引擎对拍。"""

    async def body(session, init):
        _log(
            "  握手完成：server=%s version=%s protocol=%s"
            % (init.serverInfo.name, init.serverInfo.version, init.protocolVersion)
        )
        listed = await session.list_tools()
        tools = {tool.name: tool for tool in listed.tools}
        _log("  tools/list 返回 %d 个工具：%s" % (len(tools), ", ".join(sorted(tools))))

        payload: Dict[str, Any] = {"tools": sorted(tools), "results": {}}
        for name, arguments in _readonly_calls(probe_target):
            result = await session.call_tool(name, arguments)
            payload["results"][name] = result
        payload["task_count"] = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        return payload

    payload = _run_session(_server_args(db_path, []), body)

    _log("[阶段 1] 握手 / 列工具 / 只读工具")
    _check(len(payload["tools"]) == 12, "工具清单齐全（12 个）")
    _check(
        {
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
        }
        == set(payload["tools"]),
        "工具名与设计一致（只读 11 + 受闸门 submit_scan）",
    )
    for name in [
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
    ]:
        result = payload["results"][name]
        _check(result.isError is False, "%s 调用成功" % name)
    probe_got = payload["results"]["probe"].structuredContent or {}
    _check(probe_got.get("ok") is True, "probe 对本地回环目标判定可达")
    fp_got = payload["results"]["fingerprint"].structuredContent or {}
    _check(fp_got.get("cms") == "ruoyi", "fingerprint 识别本地回环伪造页面为 ruoyi")

    # 与直接调用引擎逐项一致
    plan_got = payload["results"]["plan_rescan"].structuredContent["plan"]
    plan_expected = _expected_plan()
    plan_got_cmp = {k: v for k, v in plan_got.items() if k != "generated_at"}
    plan_expected_cmp = {k: v for k, v in plan_expected.items() if k != "generated_at"}
    _check(plan_got_cmp == plan_expected_cmp, "plan_rescan 与 lib.rescan_planner 直接调用逐项一致")

    report_got = payload["results"]["get_report"].structuredContent["report"]
    report_expected = _expected_report()
    _check(
        report_got["risk_distribution"] == report_expected["risk_distribution"]
        and report_got["vuln_count"] == report_expected["vuln_count"],
        "get_report 结论与 core.report.ReportBuilder 一致",
    )
    results_got = payload["results"]["get_results"].structuredContent
    _check(results_got["total"] == len(SEED_RESULTS), "get_results 返回落库的原始结果行")
    caps = payload["results"]["get_capabilities"].structuredContent
    _check(
        {"mcp-server-readonly", "mcp-scan-tool", "agent-assistant", "agent-scan-tool"}
        <= {item["id"] for item in caps["capabilities"]},
        "get_capabilities 含 MCP 与内置 Agent 能力分级",
    )
    return payload


def _phase_scan_denied(db_path: Path) -> None:
    """阶段二：主动工具默认关闭 → 明确拒绝且不产生扫描。"""

    async def body(session, init):
        before = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        denied = await session.call_tool("submit_scan", {"target": ALLOWED_TARGET})
        after = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        return before, denied, after

    before, denied, after = _run_session(_server_args(db_path, []), body)

    _log("[阶段 2] 主动工具默认关闭")
    _check(denied.isError is True, "submit_scan 被拒绝（isError=True）")
    _check("scan_disabled" in denied.content[0].text, "拒绝原因明确：scan_disabled")
    _check(before == after == 1, "被拒绝的调用没有产生任何扫描（任务数不变）")


def _phase_scan_allowlist(db_path: Path) -> None:
    """阶段三：显式开启后，白名单外目标仍被拒；白名单内目标放行。"""

    extra = ["--mcp-allow-scan", "--mcp-allow-target", ALLOWED_TARGET]

    async def body(session, init):
        before = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        denied = await session.call_tool("submit_scan", {"target": DENIED_TARGET})
        mid = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        allowed = await session.call_tool("submit_scan", {"target": ALLOWED_TARGET})
        after = len((await session.call_tool("list_tasks", {})).structuredContent["tasks"])
        return before, denied, mid, allowed, after

    before, denied, mid, allowed, after = _run_session(_server_args(db_path, extra), body)

    _log("[阶段 3] 开启后按目标白名单收口")
    _check(denied.isError is True, "白名单外目标被拒绝")
    _check("target_not_allowed" in denied.content[0].text, "拒绝原因明确：target_not_allowed")
    _check(before == mid == 1, "白名单外目标不产生任何扫描（任务数不变）")
    _check(allowed.isError is False, "白名单内目标放行")
    task_id = (allowed.structuredContent or {}).get("task_id") if allowed.structuredContent else None
    _check(bool(task_id), "放行后返回 task_id：%s" % task_id)
    _check(after == before + 1, "放行的调用确实登记了新任务（任务数 +1）")


def _phase_cancel_authorization(db_path: Path) -> None:
    """阶段四：取消扫描的独立授权——默认关闭（不进工具表、调用被拒），开启后仍受白名单限制。"""

    from core.storage import Storage

    outside_id = "e2e-outside-task-1"
    storage = Storage(str(db_path))
    storage.save_task(
        outside_id,
        {
            "task_id": outside_id,
            "status": "running",
            "target": DENIED_TARGET,
            "mode": "u",
            "started_at": 1.0,
        },
    )

    async def default_body(session, init):
        listed = await session.list_tools()
        denied = await session.call_tool("cancel_scan", {"task_id": TASK_ID})
        return {tool.name for tool in listed.tools}, denied

    names, denied = _run_session(_server_args(db_path, []), default_body)

    _log("[阶段 4] 取消扫描的独立授权")
    _check("cancel_scan" not in names, "默认工具表不含取消工具（破坏性工具默认不可见）")
    _check(denied.isError is True, "直接调用 cancel_scan 被拒绝（isError=True）")
    _check("cancel_disabled" in denied.content[0].text, "拒绝原因明确：cancel_disabled")

    extra = ["--mcp-allow-cancel", "--mcp-allow-target", ALLOWED_TARGET]

    async def enabled_body(session, init):
        listed = await session.list_tools()
        outside = await session.call_tool("cancel_scan", {"task_id": outside_id})
        inside = await session.call_tool("cancel_scan", {"task_id": TASK_ID})
        return {tool.name for tool in listed.tools}, outside, inside

    names2, outside, inside = _run_session(_server_args(db_path, extra), enabled_body)

    _check("cancel_scan" in names2, "开启取消能力后取消工具才出现在工具清单里")
    _check(outside.isError is True, "白名单外任务被拒绝")
    _check(
        "cancel_target_not_allowed" in outside.content[0].text,
        "拒绝原因明确：cancel_target_not_allowed",
    )
    _check(inside.isError is False, "白名单内任务放行")
    inside_got = inside.structuredContent or {}
    _check(inside_got.get("task_id") == TASK_ID, "放行后返回原任务 ID")
    _check(
        inside_got.get("status") == "done",
        "终态任务幂等返回当前状态（不谎报已取消）：%s" % inside_got.get("status"),
    )


def main() -> int:
    tmp_dir = tempfile.mkdtemp(prefix="mcp_e2e_")
    db_path = Path(tmp_dir) / "tasks.db"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FingerprintHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    probe_target = "http://127.0.0.1:%d/" % httpd.server_address[1]
    try:
        _seed(db_path)
        _phase_readonly(db_path, probe_target)
        _phase_scan_denied(db_path)
        _phase_scan_allowlist(db_path)
        _phase_cancel_authorization(db_path)
    finally:
        httpd.shutdown()
        httpd.server_close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("")
    if _failures:
        print("[!] MCP 端到端失败（%d 项）：" % len(_failures))
        for item in _failures:
            print("    - %s" % item)
        return 1
    print("[+] MCP 端到端通过：握手 / 列工具 / 只读工具与引擎一致 / 默认关闭拒绝 / 白名单收口 / 取消扫描独立授权")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
