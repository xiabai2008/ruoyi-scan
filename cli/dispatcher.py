"""CLI 分发器：把解析后的 Namespace 分派到各模式执行器。

层：控制层（cli）｜上游：main.py｜下游：cli/*_runner
先读：docs/READING_PATH.md
"""

from __future__ import annotations

import sys
from argparse import Namespace

from cli.chain_runner import run_chain_mode
from cli.passive_runner import run_passive_mode
from cli.plugin_runner import (
    run_plugin_check_mode,
    run_plugin_export_mode,
    run_plugin_init_mode,
    run_plugin_list_mode,
    run_plugin_manifest_mode,
    run_plugin_update_mode,
)
from cli.preflight import EXIT_UNREACHABLE, preflight_target
from cli.runner import final_prompt, run_mode, run_mode_batch
from cli.serve_runner import run_serve_mode
from cli.tool_runner import (
    run_ci_init_mode,
    run_diff_only_mode,
    run_nuclei_validate_mode,
    run_template_list_mode,
    run_update_mode,
    run_wiki_mode,
)

# 标准扫描的模式参数：裸开关（不带 target）时值为 "__flag__"（见 main.py nargs="?" const）
_MODE_ARGS = ("u", "m", "p", "l")


def _has_scan_target(args: Namespace) -> bool:
    """是否携带真实扫描目标（忽略只作开关用的 "__flag__" 占位符）"""
    return any(getattr(args, k, None) not in (None, "__flag__") for k in _MODE_ARGS)


def _dispatch_ai_admin(args: Namespace) -> bool:
    """--ai-setup/--ai-status/--ai-doctor/--ai-providers 分发（懒加载 lib.ai_setup）。"""
    if getattr(args, "ai_providers", False):
        try:
            from lib.ai_setup import run_ai_providers_mode
        except ImportError:
            print("[!]AI 模块不可用（missing_dependency）")
            return True
        code = run_ai_providers_mode(args)
        if code:
            sys.exit(code)
        return True
    if getattr(args, "ai_setup", False):
        try:
            from lib.ai_setup import run_ai_setup_mode
        except ImportError:
            from lib.colors import RESET, YELLOW

            print(f"{YELLOW}[!]AI 模块不可用（missing_dependency），未修改配置{RESET}")
            return True
        code = run_ai_setup_mode(args)
        if code:
            sys.exit(code)
        return True
    if getattr(args, "ai_status", False):
        try:
            from lib.ai_setup import run_ai_status_mode
        except ImportError:
            print("AI：未启用（零配置默认）")
            return True
        run_ai_status_mode(args)
        return True
    if getattr(args, "ai_doctor", False):
        try:
            from lib.ai_setup import run_ai_doctor_mode
        except ImportError:
            print("[!]AI 模块不可用（missing_dependency）")
            sys.exit(1)
        code = run_ai_doctor_mode(args)
        if code:
            sys.exit(code)
        return True
    return False


def _dispatch_pure_tools(args: Namespace) -> bool:
    """纯工具模式（不涉及扫描）：命中任一分支执行后返回 True。"""
    if getattr(args, "ai_rescan_plan", None):
        from cli.plan_runner import run_rescan_plan_mode

        code = run_rescan_plan_mode(args)
        if code:
            sys.exit(code)
        return True
    if args.diff_only:
        run_diff_only_mode(args.diff_only[0], args.diff_only[1])
        return True
    if args.template_list:
        run_template_list_mode()
        return True
    if args.plugin_init:
        run_plugin_init_mode(args)
        return True
    if args.plugin_check:
        run_plugin_check_mode(args)
        return True
    if args.plugin_list:
        run_plugin_list_mode()
        return True
    if args.ci_init:
        run_ci_init_mode(args)
        return True
    if args.wiki:
        run_wiki_mode(args)
        return True
    if args.oast_server:
        from lib.oast import run_oast_mode

        run_oast_mode(args)
        return True
    if args.cve_sync or args.cve_id or getattr(args, "cve_offline", None) is not None:
        from lib.cve_sync import run_cve_sync_mode

        run_cve_sync_mode(args)
        return True
    return False


def _dispatch_mcp(args: Namespace) -> bool:
    """v2.9 WP-G：MCP Server（stdio）分发。

    单独成函数有两个原因：一是 dispatch() 已登记在超长函数棘轮里（只许缩小）；
    二是 stdio 模式独占 stdout，必须排在所有其它分支之前——不能有任何其它模式的
    print 混进协议流。
    """
    if not getattr(args, "mcp", False):
        return False
    from cli.mcp_runner import run_mcp_mode

    code = run_mcp_mode(args)
    if code:
        sys.exit(code)
    return True


def _dispatch_agent(args: Namespace) -> bool:
    """v2.9 内置 Agent（枚依助手）交互对话分发。"""
    if not getattr(args, "agent", False):
        return False
    from cli.agent_runner import run_agent_mode

    code = run_agent_mode(args)
    if code:
        sys.exit(code)
    return True


def dispatch(args: Namespace) -> None:
    """根据 CLI args 分发到对应模式执行器

    Args:
        args: argparse 解析后的 Namespace
    """
    if _dispatch_mcp(args):
        return
    if _dispatch_ai_admin(args):
        return
    if _dispatch_agent(args):
        return
    # ── 纯工具模式（不涉及扫描）──
    if _dispatch_pure_tools(args):
        return
    # E4：nuclei 模板校验（不扫描）
    if args.nuclei_validate:
        run_nuclei_validate_mode(args.nuclei_validate)
        return
    # F1：在线更新（不扫描，必须在目标校验之前）
    if getattr(args, "check_update", False) or getattr(args, "self_update", False):
        code = run_update_mode(args)
        if code:
            sys.exit(code)
        return
    # E5：插件模板仓库（导出/清单/更新）
    if args.plugin_export:
        run_plugin_export_mode(args.plugin_export)
        return
    if args.plugin_manifest:
        run_plugin_manifest_mode(args.plugin_manifest)
        return
    if args.plugin_update:
        run_plugin_update_mode(args.plugin_update)
        return
    # G3：生成即验证——对已有插件独立验证（--ai-validate <path>）
    if args.ai_validate is not None and args.ai_validate is not True:
        from lib.ai_validate import run_ai_validate_mode

        sys.exit(run_ai_validate_mode(args))
    # G3：--ai-triage 仅在扫描模式中联动处理（runner 内），独立调用无意义。
    # 用 _has_scan_target 而非真值判断：裸 -u 的值为 "__flag__"，不构成可执行的扫描目标
    if (args.ai_triage or getattr(args, "ai_triage_llm", False)) and not _has_scan_target(args) and not args.file:
        from lib.colors import RED, RESET

        print(f"{RED}[!]--ai-triage 需配合扫描模式使用（如 -u <url> --ai-triage）{RESET}")
        return
    # G5：--remediation 是扫描后的报告后处理，没有目标时此前会一路落到 banner 后 exit 0，
    # 用户以为复测跑过了。这里显式报错（与 argparse 参数错误同码）。
    if getattr(args, "remediation", None) and not _has_scan_target(args) and not args.file:
        from lib.colors import RED, RESET, YELLOW

        print(f"{RED}[!]--remediation 需配合扫描目标使用（如 -p <url> --remediation baseline.json）{RESET}")
        print(f"{YELLOW}[*]该参数只对本次扫描结果做基线对比，单独调用不会产生报告{RESET}")
        sys.exit(2)
    # E7：AI POC 生成器（--ai）
    if args.ai:
        from lib.ai_generator import run_ai_generate_mode

        run_ai_generate_mode(args)
        return

    # ── 服务/链/代理模式（独立进程）──
    if args.serve:
        run_serve_mode(args)
        return
    # --chain-list 与 --chain list 两种写法等价，均进入链列表模式
    if args.chain_list or (args.chain == "list"):
        run_chain_mode("list", args)
        return
    if args.chain:
        run_chain_mode(args.chain, args)
        return
    if args.passive:
        run_passive_mode(args)
        return

    # D36：分布式扫描（master 分发 / worker 执行 / standalone 本机分发）
    # 必须排在标准扫描之前：master 与 standalone 同样接受 -f + 模式开关，
    # 落到下面的批量分支会把任务当成单机批量扫描，分布式参数全部失效。
    if getattr(args, "distributed", None):
        from cli.distributed_runner import run_distributed_mode

        code = run_distributed_mode(args)
        if code:
            sys.exit(code)
        return

    # ── 标准扫描模式 ──
    # 分别收集"真实目标值"与"纯开关标记"：值为 __flag__ 时仅标记模式，无实际目标
    target_for = {}
    flag_for = {}
    for k in _MODE_ARGS:
        val = getattr(args, k, None)
        if val is not None:
            if val == "__flag__":
                flag_for[k] = True
            else:
                target_for[k] = val

    # 目标未带协议（如 127.0.0.1:8080）：在入口补 http://。
    # 否则 requests 抛 InvalidSchema，插件只看到"请求异常"，可能写出 SAFE，
    # 违反"网络异常绝不冒充 SAFE"。
    if target_for:
        from core.http import ensure_scheme
        from lib.colors import RESET, YELLOW

        for _k in list(target_for):
            _fixed, _added = ensure_scheme(target_for[_k])
            if _added:
                print(f"{YELLOW}[*]目标未带协议，按 {_fixed} 处理{RESET}")
            target_for[_k] = _fixed

    # 批量模式：-f 需配合 -u/-m/-p/-l 开关指定扫描类型，开关位的值本身无意义
    if args.file:
        mode = None
        for k in _MODE_ARGS:
            if k in flag_for:
                mode = k
                break
        if not mode:
            from lib.colors import RED, RESET  # 与上方 --ai-triage 分支一致的延迟导入

            print(f"{RED}[!]-f 批量扫描需配合 -u/-m/-p/-l 指定扫描模式，如：main.py -f targets.txt -p{RESET}")
            # 参数错误 → 退出码 2（与 argparse 行为一致）；此前 return 会留下退出码 0，
            # 脚本里 -f 不带模式会被误判为「批量扫描完成」
            sys.exit(2)
        run_mode_batch(args.file, mode, args)
    # 单目标模式：-m -u URL 这类组合里，u 携带目标、m 是裸开关。
    # 此时应进入裸开关指定的模式，而不是按 u→m→p→l 顺序被 u 吞掉。
    elif target_for:
        mode = next(iter(flag_for)) if flag_for else next(iter(target_for))
        target = next(iter(target_for.values()))
        if not preflight_target(target, args):
            sys.exit(EXIT_UNREACHABLE)
        run_mode(mode, target, args)
    # 只给了模式开关（如裸 -p）却没有目标：明确报错并返回非 0 退出码。
    # 此前这种调用会走完全部分支、只留一个 banner 后 exit 0，使用者以为扫过了。
    elif flag_for:
        from lib.colors import RED, RESET, YELLOW  # 与其余分支一致的延迟导入

        modes = "/".join(f"-{k}" for k in _MODE_ARGS if k in flag_for)
        first_mode = next(k for k in _MODE_ARGS if k in flag_for)
        print(f"{RED}[!]{modes} 缺少扫描目标{RESET}")
        print(f"{YELLOW}[*]单目标: main.py -{first_mode} http://target:8080{RESET}")
        print(f"{YELLOW}[*]批量:   main.py -f targets.txt {modes}{RESET}")
        sys.exit(2)  # 与 argparse 参数错误一致的退出码

    final_prompt(no_pause=getattr(args, "no_pause", False) or getattr(args, "ci", False))
