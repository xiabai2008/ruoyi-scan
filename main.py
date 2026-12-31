# Ruoyi-Scan CLI 入口（-h/-u/-m/-p/-l 向后兼容 + 新长参数）
"""Ruoyi-Scan — 若依专项漏洞扫描工具 CLI 入口

P0 重构：main.py 仅保留 CLI 参数解析与模式分发，业务编排逻辑全部迁移至 cli/runner.py。
"""

import argparse
import os
import sys

# ── 顶层包名冲突检测（必须在任何项目内部导入之前执行）──────────────────────
# 本项目以非 src-layout 分发，site-packages 下会出现 core / common / lib / cli
# 等顶层名。若用户项目里存在同名包且排在 sys.path 前面，扫描器内部的
# `from core.http import join_url` 会导入到**用户的**模块 —— 轻则调用时报
# 难以定位的 TypeError，重则静默调用到错误实现。
#
# 检测必须早于 `from common.console import ...` 等内部导入，否则等到 import
# 发生时冲突早已生效；而检测代码本身又不能依赖 lib/ 可导入（lib 可能已被劫持），
# 所以按文件路径独立加载。详见 lib/namespace_guard.py。
# 任何异常都不得影响主流程 —— 检测是提示，不是拦截。
try:
    _guard_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib", "namespace_guard.py")
    if os.path.isfile(_guard_path) and not getattr(sys, "frozen", False):
        import importlib.util as _ilu

        _spec = _ilu.spec_from_file_location("_ruoyi_scan_ns_guard", _guard_path)
        if _spec is not None and _spec.loader is not None:
            _guard = _ilu.module_from_spec(_spec)
            _spec.loader.exec_module(_guard)
            _guard.check_early()
except Exception:  # noqa: BLE001 — 检测失败绝不阻断 CLI
    pass

from common.console import force_utf8_stdio
from common.logger import setup_logging
from config import settings
from config.ai_providers import PROVIDERS
from config.ai_settings import PRESETS
from lib.colors import GREEN, RED, RESET, SEPARATOR, YELLOW


def print_banner():
    """打印 banner（沿用现有 ASCII Art + 绿(art)/黄(信息) 配色）"""
    print(f"""{GREEN}
  ____                            _     ____
 |  _ \\   _   _    ___    _   _  (_)   / ___|    ___    __ _   _ __
 | |_) | | | | |  / _ \\  | | | | | |   \\___ \\   / __|  / _` | | '_ \\
 |  _ <  | |_| | | (_) | | |_| | | |    ___) | | (__  | (_| | | | | |
 |_| \\_\\  \\__,_|  \\___/   \\__, | |_|   |____/   \\___|  \\__,_| |_| |_|
                          |___/

---Ruoyi-Scan&Version:{settings.VERSION}{YELLOW}
[*]By.{settings.AUTHOR}
[*]一款用于针对Ruoyi系统框架的综合漏洞扫描工具
[*]Github:{settings.GITHUB}
[*]联系方式:{settings.CONTACT}{RESET}""")


def _known_categories():
    """已安装的插件类别（供 --cms 的 choices 用）。

    从 plugins/ 下的包发现派生，而不是写死 ["ruoyi", "spring"]——
    写死的版本会让 `--cms jeecgboot` 被 argparse 直接拒绝（v1.6 WP-R 修的债）。

    发现失败时退回内置的最小集合：argparse 的 choices 必须是可迭代且非空的，
    抛异常会让整个 CLI 无法启动。
    """
    try:
        from core.loader import known_categories

        cats = known_categories()
        return cats if cats else ["ruoyi", "spring"]
    except Exception:
        return ["ruoyi", "spring"]


def _add_guard_flags(group) -> None:
    """通用防护类开关：预检 / TLS 校验 / 能力分级确认。

    单独成函数是为了不再把 build_parser 撑大——它是登记在
    tests/test_architecture.py 的超长函数棘轮里的存量项（只许缩小不许增长）。
    """
    group.add_argument(
        "--skip-preflight",
        action="store_true",
        default=False,
        help="跳过扫描前的目标可达性预检（不可达目标默认直接中止）",
    )
    group.add_argument(
        "--verify-tls",
        action="store_true",
        default=False,
        help="校验目标 TLS 证书（默认不校验，内网自签名证书目标可用）",
    )
    # v2.1 A6：实验性/弃用能力的确认开关。刻意只关提示、不关功能——
    # v2.1 不含破坏性变更，加硬门禁会让升级者突然跑不动（方案 §B2「运行时行为不变」）。
    group.add_argument(
        "--experimental",
        dest="experimental_ack",
        action="store_true",
        default=False,
        help="确认使用实验性/已弃用能力：关闭启动时的能力分级提示（不改变行为，见 docs/capability-levels.md）",
    )


def _add_report_schema_flag(group) -> None:
    """v2.5 WP-2：报告 JSON/HTML 形状版本（独立函数以保持 build_parser 棘轮不增长）。"""
    group.add_argument(
        "--report-schema",
        choices=["v1", "v2"],
        default="v2",
        metavar="SCHEMA",
        help="报告形状：v2=含 coverage/evidence_v2 新字段（默认）；v1=省略新字段（兼容旧消费者）",
    )


def _add_retry_unknown_flag(group) -> None:
    """v2.5 WP-3 复扫入口 + v2.7 WP-D 复扫计划联动（独立函数以保持 build_parser 棘轮不增长）。"""
    group.add_argument(
        "--retry-unknown",
        default=None,
        metavar="REPORT_JSON|TASK_ID",
        help="[实验性]UNKNOWN 复扫：只重跑来源中 actionability=auto 的 UNKNOWN 插件（报告 JSON 或任务 id）",
    )
    group.add_argument(
        "--ai-rescan-plan",
        dest="ai_rescan_plan",
        default=None,
        metavar="REPORT_JSON|TASK_ID",
        help="[实验性]UNKNOWN 复扫规划：从报告/任务生成按预期收益排序的复扫计划（只出计划不扫描；未配置 AI 时纯规则）",
    )
    group.add_argument(
        "--with-ai-plan",
        dest="with_ai_plan",
        action="store_true",
        default=False,
        help="[实验性]配合 --retry-unknown：先打印按预期收益排序的复扫计划，再按显式参数执行复扫（不自动添加凭据/绕过参数）",
    )
    group.add_argument(
        "--plan-step",
        dest="plan_step",
        default=None,
        metavar="N|STEP_ID",
        help="[实验性]配合 --retry-unknown：只复扫复扫计划第 N 步（或 step_id）的插件；凭据/绕过参数仍需显式提供",
    )


def _add_surface_profile_flag(group) -> None:
    """v2.5 WP-4：低权账号 profile（JSON）。显式 --surface-account 优先。"""
    group.add_argument(
        "--surface-profile",
        default=None,
        metavar="FILE",
        help="低权账号 profile JSON（accounts/targets）；显式 --surface-account 优先",
    )


def _add_ai_optional_flags(parser) -> None:
    """v2.6 WP-I：AI 增强（可选）配置/开关/引导旗标。独立函数保持 build_parser 棘轮不增长。"""
    group = parser.add_argument_group("E7 AI 插件生成 [实验性]")
    group.add_argument("--ai", default=None, metavar="DESC", help="AI 生成插件（漏洞描述）")
    group.add_argument(
        "--ai-triage",
        action="store_true",
        default=False,
        help="UNKNOWN 分流 v2：默认仅确定性规则映射（不调用模型）；显式 --ai-triage-llm 才启用 LLM 细分",
    )
    group.add_argument(
        "--ai-triage-llm",
        action="store_true",
        default=False,
        help="[实验性]配合 --ai-triage 显式开启 LLM 分流细分（默认关闭；产物标注「AI 建议，仅供参考」）",
    )
    group.add_argument(
        "--ai-validate",
        nargs="?",
        const=True,
        default=None,
        metavar="PLUGIN.py",
        help="G3 生成即验证：无参=生成后自动靶场验证；带路径=对已有插件独立验证",
    )
    group.add_argument("--ai-name", default=None, metavar="NAME", help="AI 插件名称（默认取描述）")
    group.add_argument(
        "--ai-api-key",
        default=None,
        metavar="KEY",
        help="LLM API Key（不推荐：推荐环境变量 RUOYI_AI_API_KEY 或 --ai-setup 写入 0600 密钥文件）",
    )
    group.add_argument(
        "--ai-model",
        "--model",
        dest="ai_model",
        default=None,
        metavar="MODEL",
        help="LLM 模型名（--ai / --ai-setup 预设使用）",
    )
    group.add_argument("--ai-retries", type=int, default=3, help="AI 自验证最大重试轮数")

    group = parser.add_argument_group("E8 AI 报告解读 [实验性]")
    group.add_argument(
        "--ai-report", default=None, nargs="?", const="zh", metavar="zh|en", help="AI 生成漏洞分析摘要（报告生成后）"
    )
    group = parser.add_argument_group("AI 增强（可选，未配置时使用规则/模板）")
    group.add_argument(
        "--ai-setup",
        action="store_true",
        default=False,
        help="[实验性]一键引导配置 AI（交互向导 / --preset 非交互；写入 ~/.ruoyi-scan/ai.json）",
    )
    group.add_argument(
        "--ai-status", action="store_true", default=False, help="[实验性]查看 AI 生效配置与来源（不联网）"
    )
    group.add_argument(
        "--ai-doctor",
        action="store_true",
        default=False,
        help="[实验性]诊断 AI 配置/连通性（唯一会主动联网的诊断命令）",
    )
    group.add_argument("--ai-config", default=None, metavar="PATH", help="[实验性]显式配置文件（替换用户/项目配置层）")
    group.add_argument(
        "--ai-provider-profile",
        choices=["local", "fast", "strong"],
        default=None,
        metavar="PROFILE",
        help="[实验性]模型档位预设：local/fast/strong（默认 local）",
    )
    group.add_argument(
        "--ai-data-level",
        choices=["metadata", "redacted", "full"],
        default=None,
        metavar="LEVEL",
        help="[实验性]发往 LLM 的数据级别（默认 redacted；full 仅本地回环且显式）",
    )
    group.add_argument(
        "--ai-budget-tokens", type=int, default=None, metavar="N", help="[实验性]单次运行 token 预算上限"
    )
    group.add_argument("--ai-max-calls", type=int, default=None, metavar="N", help="[实验性]单次运行最大 LLM 调用数")
    group.add_argument("--ai-timeout", type=float, default=None, metavar="SEC", help="[实验性]LLM 单请求超时秒数")
    group.add_argument("--ai-cache-dir", default=None, metavar="DIR", help="[实验性]AI 缓存目录（同输入零成本复用）")
    group.add_argument(
        "--ai-audit-log", default=None, metavar="PATH", help="[实验性]AI 审计 JSONL 路径（默认 data/ai_audit.jsonl）"
    )
    group.add_argument(
        "--ai-base-url",
        "--base-url",
        dest="ai_base_url",
        default=None,
        metavar="URL",
        help="[实验性]覆盖当前 profile 的 LLM base_url（OpenAI 兼容 /v1）",
    )
    group.add_argument(
        "--ai-disabled",
        "--no-ai",
        dest="ai_disabled",
        action="store_true",
        default=False,
        help="[实验性]强制关闭 AI（kill switch，优先于一切配置与功能旗标）",
    )
    group.add_argument(
        "--ai-verbose", action="store_true", default=False, help="[实验性]显式 AI 请求时额外打印一行回退原因"
    )
    group.add_argument(
        "--ai-strict",
        action="store_true",
        default=False,
        help="[实验性]CI 用：显式 AI 请求降级且无可用内容时返回非零退出码",
    )
    group.add_argument(
        "--ai-embed",
        "--embed",
        dest="ai_embed",
        action="store_true",
        default=False,
        help="[实验性]显式生成独立增强版报告 report.ai.html/pdf（不覆盖基础报告）",
    )
    group.add_argument(
        "--preset",
        dest="ai_preset",
        choices=sorted(set(PRESETS) | set(PROVIDERS)),
        default=None,
        metavar="NAME",
        help=(
            "[实验性]--ai-setup 非交互预设：ollama/lmstudio/vllm/openai-compatible，"
            "以及常用厂商预设（deepseek/kimi/zhipu/minimax/dashscope/...，见 --ai-status 的供应商清单）"
        ),
    )
    group.add_argument(
        "--non-interactive",
        dest="ai_non_interactive",
        action="store_true",
        default=False,
        help="[实验性]--ai-setup 非交互模式（CI/管道不挂起）",
    )
    group.add_argument(
        "--from-env",
        dest="ai_from_env",
        action="store_true",
        default=False,
        help="[实验性]--ai-setup：写入 api_key_env 引用而不是复制密钥",
    )
    group.add_argument(
        "--disable",
        dest="ai_setup_disable",
        action="store_true",
        default=False,
        help="[实验性]--ai-setup --disable：持久化关闭 AI（保留配置）",
    )


def _add_mcp_flags(parser) -> None:
    """v2.9 WP-G：MCP Server（stdio）。独立函数以保持 build_parser 棘轮不增长。

    两个组刻意分开：只读工具组是「已验证」能力（CI 有真实 MCP 客户端的端到端证据），
    发起扫描组是「实验性」（默认关闭，且写路径暂无端到端证据）。
    """
    group = parser.add_argument_group("E10 MCP Server（只读工具）")
    group.add_argument(
        "--mcp",
        action="store_true",
        default=False,
        help="启动 MCP Server（stdio；外部 AI 助手可调用只读工具；不监听任何网络端口）",
    )
    group = parser.add_argument_group("E11 MCP 发起扫描 [实验性]")
    group.add_argument(
        "--mcp-allow-scan",
        action="store_true",
        default=False,
        help="[实验性]显式允许 MCP 助手发起扫描（默认关闭；仍受 --mcp-allow-target 白名单限制）",
    )
    group.add_argument(
        "--mcp-allow-target",
        action="append",
        default=None,
        metavar="URL",
        help="[实验性]允许 MCP 发起扫描的目标白名单（可多次指定；scheme+host+port 必须一致）",
    )
    group = parser.add_argument_group("E11b MCP 取消扫描 [实验性]")
    group.add_argument(
        "--mcp-allow-cancel",
        action="store_true",
        default=False,
        help="[实验性]显式允许 MCP 助手取消扫描（默认关闭；与 --mcp-allow-scan 互相独立，仍受目标白名单限制）",
    )


def _add_agent_flags(parser) -> None:
    """v2.9 内置 Agent（枚依助手）：对话入口 + 独立的扫描闸门配置。

    与 MCP 的 --mcp-allow-scan / --mcp-allow-target 同口径但配置各管各的：
    Agent 面向本机用户，MCP 面向外部助手。
    """
    group = parser.add_argument_group("E12 枚依助手（内置 Agent）[实验性]")
    group.add_argument(
        "--agent",
        action="store_true",
        default=False,
        help="[实验性]启动内置 Agent 对话（枚依助手；需 AI 已启用且已配置，未启用时显示「未启用（可选）」）",
    )
    group = parser.add_argument_group("E13 枚依助手发起扫描 [实验性]")
    group.add_argument(
        "--agent-allow-scan",
        action="store_true",
        default=False,
        help="[实验性]显式允许内置 Agent 发起扫描（默认关闭；仍受 --agent-allow-target 白名单限制；与 MCP 配置独立）",
    )
    group.add_argument(
        "--agent-allow-target",
        action="append",
        default=None,
        metavar="URL",
        help="[实验性]允许内置 Agent 发起扫描的目标白名单（可多次指定；scheme+host+port 必须一致）",
    )
    group = parser.add_argument_group("E13b 枚依助手取消扫描 [实验性]")
    group.add_argument(
        "--agent-allow-cancel",
        action="store_true",
        default=False,
        help="[实验性]显式允许内置 Agent 取消扫描（默认关闭；与 --agent-allow-scan 互相独立，仍受目标白名单限制）",
    )
    group = parser.add_argument_group("E14 AI 供应商清单 [实验性]")
    group.add_argument(
        "--ai-providers",
        action="store_true",
        default=False,
        help="[实验性]列出引擎真实支持的 AI 供应商（厂商/协议/端点/模型），与桌面端设置页同一份清单",
    )


def build_parser():
    """构建参数解析（-h/-u/-m/-p/-l 向后兼容，新增能力用长参数）"""
    # 禁用 argparse 内置 -h：自建 dest="help" 参数，帮助输出对齐原脚本（print_help）。
    # action="store_true"：值从不读取，且避免 nargs="?" 把 `-h <token>` 之后的 token 静默吞掉
    parser = argparse.ArgumentParser(add_help=False)
    group = parser.add_argument_group("核心参数（向后兼容）")
    # --help 是陌生用户的第一条命令，必须与 -h 等价（此前只注册 -h，argparse 报
    # "unrecognized arguments: --help"，首用直接失败）
    group.add_argument("-h", "--help", dest="help", action="store_true", help="帮助")
    group.add_argument("-u", metavar="target", nargs="?", const="__flag__", default=None, help="综合扫描")
    group.add_argument("-m", metavar="target", nargs="?", const="__flag__", default=None, help="目录扫描")
    group.add_argument("-p", metavar="target", nargs="?", const="__flag__", default=None, help="漏洞检测")
    group.add_argument("-l", metavar="target", nargs="?", const="__flag__", default=None, help="登录爆破")
    group.add_argument("-f", metavar="file", dest="file", default=None, help="批量扫描：从文件读取目标列表")

    group = parser.add_argument_group("通用参数")
    group.add_argument("--proxy", default=None, metavar="URL", help="代理地址（如 http://127.0.0.1:8080）")
    group.add_argument("--proxy-file", default=None, metavar="FILE", help="代理池文件（每行一个代理 URL）")
    group.add_argument(
        "--proxy-rotate",
        choices=["round-robin", "random", "least-fail"],
        default="round-robin",
        metavar="STRATEGY",
        help="代理轮换策略",
    )
    group.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"ruoyi-scan {settings.VERSION}",
        help="显示版本号并退出",
    )
    group.add_argument("--threads", type=int, default=settings.THREADS, metavar="N", help="并发线程数")
    group.add_argument(
        "--rate",
        type=int,
        default=settings.RATE,
        help="每秒请求数（默认 --rate-scope request）；plugin 模式下为每秒插件数",
    )
    group.add_argument(
        "--rate-scope",
        choices=["request", "plugin"],
        default=settings.RATE_SCOPE,
        help="限速作用域：request=逐 HTTP 请求（真实 QPS）；plugin=逐插件启动（v1.7.1 旧行为）",
    )
    group.add_argument("--report", default=None, metavar="DIR", help="报告输出目录")
    group.add_argument("--debug", action="store_true", default=False, help="调试模式")
    group.add_argument(
        "--timeout", type=int, default=settings.TIMEOUT, help=f"请求超时秒数（默认 {settings.TIMEOUT}s）"
    )
    group.add_argument(
        "--time-budget",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="单目标扫描时间预算；超出后剩余插件标记为 UNKNOWN（默认 0 = 不限制）",
    )
    group.add_argument(
        "--time-based",
        action="store_true",
        default=False,
        help="启用时序盲注检测（每端点约 20-25 秒，默认关闭）",
    )
    # 类别从已安装的插件包派生，新增框架时无需改这里（v1.6 WP-R）。
    # 曾经写死 ["ruoyi", "spring"]，导致 --cms jeecgboot 被 argparse 直接拒绝。
    group.add_argument(
        "--cms", default=None, choices=_known_categories(), metavar="CMS", help="手动指定 CMS（默认自动识别）"
    )
    group.add_argument(
        "--pass-level",
        default="top100",
        choices=["top100", "top1000", "full"],
        metavar="LEVEL",
        help="口令字典级别（默认 top100；full 需显式开启）",
    )
    group.add_argument("--no-cta", action="store_true", default=False, help="关闭扫描结尾的仓库引导提示")
    group.add_argument(
        "--no-pause",
        action="store_true",
        default=False,
        help="扫描结束不等待回车（非交互终端与 CI 环境已自动跳过）",
    )
    _add_guard_flags(group)

    group = parser.add_argument_group("扫描模式")
    _add_retry_unknown_flag(group)
    group.add_argument(
        "--redis-port",
        type=int,
        default=None,
        metavar="PORT",
        help="Redis 未授权检测的目标端口（默认 6379；现场常用非默认端口）",
    )
    group.add_argument(
        "--base-path",
        action="append",
        default=None,
        metavar="PREFIX",
        help="显式指定 API 前缀（如 /portal，可多次）。默认自动探测，自定义 context-path 探测不出时用它兜底",
    )
    group.add_argument("--portscan", action="store_true", default=False, help="端口扫描")
    group.add_argument("--ports", default=None, help="自定义端口（逗号分隔）")
    group.add_argument("--passive", action="store_true", default=False, help="被动代理模式")
    group.add_argument("--passive-host", default="127.0.0.1", help="代理监听地址")
    group.add_argument("--passive-port", type=int, default=8080, help="代理监听端口")
    # E2：组件版本检测（fastjson/SpringBoot/Shiro/Nacos/Log4j）
    group.add_argument(
        "--components",
        action="store_true",
        default=False,
        help="[实验性]组件版本检测（fastjson/SpringBoot/Shiro/Nacos/Log4j）",
    )
    # E4：nuclei YAML 模板兼容层
    group.add_argument(
        "--nuclei", action="append", default=None, metavar="DIR/FILE", help="加载 nuclei YAML 模板（可多次指定）"
    )
    group.add_argument("--nuclei-tags", default=None, metavar="a,b", help="仅加载含指定 tag 的模板")
    group.add_argument("--nuclei-severity", default=None, metavar="high,medium", help="仅加载指定严重度模板")
    group.add_argument("--nuclei-exclude-tags", default=None, metavar="a,b", help="排除含指定 tag 的模板")
    group.add_argument("--nuclei-validate", default=None, metavar="DIR/FILE", help="校验 nuclei 模板（不扫描）")

    group = parser.add_argument_group("报告")
    group.add_argument("--report-format", default="all", help="报告格式 html/json/csv/pdf/docx/xlsx/sarif")
    group.add_argument(
        "--remediation",
        default=None,
        metavar="BASELINE_JSON",
        help="整改复测：与基线对比出整改验证报告（复测扫描后执行）",
    )
    group.add_argument(
        "--report-template",
        default=None,
        metavar="PATH",
        help="docx 合规报告模板（{{target}}/{{total}}/{{vuln_table}} 等占位符，G5）",
    )
    group.add_argument("--no-dedup", action="store_true", default=False, help="关闭结果去重")
    _add_report_schema_flag(group)

    group = parser.add_argument_group("D6 利用链 [实验性]")
    group.add_argument("--chain", default=None, metavar="NAME", help="执行漏洞利用链")
    group.add_argument("--chain-list", action="store_true", default=False, help="列出可用链")
    group.add_argument(
        "--exploit",
        action="store_true",
        default=False,
        help=(
            "[实验性]仅用于已授权目标：对 Spring4Shell 做真实利用验证（会写入一个无害 JSP）。\n"
            "默认关闭；非回环/内网目标自动拒绝。"
        ),
    )

    group = parser.add_argument_group("D7 WAF 绕过")
    group.add_argument("--bypass-waf", choices=["auto", "on", "off"], default="auto", help="WAF 绕过策略")
    group.add_argument(
        "--adversarial-transport",
        action="store_true",
        default=False,
        help="[实验性]启用对抗型传输层（Scrapling 指纹/隐身浏览器）兜底绕过 CF/JS 挑战，需 pip install 'ruoyi-scan[adversarial]'",
    )

    group = parser.add_argument_group("D9 Web API 服务")
    group.add_argument("--serve", action="store_true", default=False, help="启动 Web API 服务")
    # 安全收口：默认仅绑定本机回环，避免 Web API 暴露到整个网段（与 lab/ 靶场同一策略）。
    # 需要对外提供服务时显式指定 --host 0.0.0.0，或用 RUOYI_SCAN_HOST 环境变量覆盖
    # （容器 / 反向代理 / 局域网共享场景）。
    group.add_argument(
        "--host",
        default=os.environ.get("RUOYI_SCAN_HOST", "127.0.0.1"),
        help="API 监听地址（默认 127.0.0.1，仅本机可访问；对外监听需显式指定 --host 0.0.0.0）",
    )
    group.add_argument("--port", type=int, default=8000, help="API 监听端口")

    group = parser.add_argument_group("D11 API 鉴权")
    group.add_argument(
        "--api-key", default=None, help="API Key 鉴权（支持 key1:read,key2:scan,key3:admin 多 Key 分级）"
    )
    group.add_argument("--cors-origins", default=None, help="CORS 源（逗号分隔）")
    group.add_argument("--db-path", default=None, help="SQLite 数据库路径")

    group = parser.add_argument_group("E9 定时扫描 [实验性]")
    group.add_argument("--schedule", default=None, metavar="CRON", help="定时扫描表达式（cron 5 段式 或 every:<秒>）")
    group.add_argument("--schedule-target", default=None, metavar="URL", help="定时扫描目标 URL")

    group = parser.add_argument_group("D14 信息收集 [实验性]")
    group.add_argument("--crawl", action="store_true", default=False, help="主动爬虫")
    group.add_argument("--crawl-depth", type=int, default=2, help="爬虫深度")
    group.add_argument("--crawl-max-pages", type=int, default=50, help="爬虫最大页面数")
    group.add_argument("--subdomain", action="store_true", default=False, help="子域名枚举")
    group.add_argument("--js-extract", action="store_true", default=False, help="JS 端点提取")

    group = parser.add_argument_group("D19 扫描模板 [实验性]")
    group.add_argument("--template", default=None, choices=["quick", "deep", "compliance", "dengbao"], help="扫描模板")
    group.add_argument("--template-list", action="store_true", default=False, help="列出模板")

    group = parser.add_argument_group("D27 YAML 配置 [实验性]")
    group.add_argument("--config", default=None, metavar="PATH", help="YAML 配置文件")

    group = parser.add_argument_group("D20 差异对比")
    group.add_argument("--diff", default=None, metavar="OLD_REPORT", help="与历史报告对比")
    group.add_argument("--diff-only", nargs=2, metavar=("OLD", "NEW"), help="仅对比两个 JSON 报告")
    group.add_argument("--save-baseline", action="store_true", default=False, help="保存基线")

    group = parser.add_argument_group("D21 通知")
    group.add_argument("--notify", action="append", default=None, metavar="TYPE=TARGET", help="扫描完成通知")

    group = parser.add_argument_group("D26 认证扫描")
    group.add_argument("--auth", action="append", default=None, metavar="TYPE=VALUE", help="认证信息注入")
    group.add_argument("--auth-file", default=None, metavar="PATH", help="从文件加载认证")
    group.add_argument("--auth-login", default=None, metavar="USER:PASS", help="自动登录")

    group = parser.add_argument_group("D25 插件 SDK")
    group.add_argument("--plugin-init", default=None, metavar="NAME", help="生成插件模板")
    group.add_argument("--plugin-check", default=None, metavar="PATH", help="验证插件")
    group.add_argument("--plugin-list", action="store_true", default=False, help="列出插件")
    group.add_argument(
        "--plugin-path",
        action="append",
        default=None,
        metavar="DIR/FILE",
        help="加载外部插件（目录或 .py 文件，可多次指定）",
    )
    # v1.6 起插件类别由 plugins/ 目录派生；写死三元组会拒绝 jeecgboot/yudao。
    # --category 为兼容别名（旧文档/旧脚本），规范名是 --framework。
    group.add_argument(
        "--framework",
        "--category",
        dest="framework",
        default="common",
        choices=_known_categories(),
        metavar="FRAMEWORK",
        help="插件所属框架（从 plugins/ 派生；--category 为兼容别名）",
    )

    group = parser.add_argument_group("E5 插件模板仓库 [仅代码]")
    group.add_argument("--plugin-export", default=None, metavar="DIR", help="导出插件源码与元信息到目录（模板仓库）")
    group.add_argument("--plugin-manifest", default=None, metavar="DIR", help="生成/校验 manifest.json（Ed25519 签名）")
    group.add_argument(
        "--plugin-update",
        default=None,
        nargs="?",
        const="default",
        metavar="URL",
        help="从模板仓库更新插件（默认官方仓库；强制 Ed25519 验签，需 cryptography + 可信公钥）",
    )

    group = parser.add_argument_group("F1 在线更新 [仅代码]")
    group.add_argument("--check-update", action="store_true", default=False, help="检查是否有新版本（不安装）")
    group.add_argument(
        "--self-update",
        action="store_true",
        default=False,
        help="检查并升级到最新版本（pip 版走 pip，单文件 exe 自动替换并重启）",
    )
    group.add_argument(
        "--update-url",
        default=None,
        metavar="URL",
        help="覆盖更新清单地址（默认 GitHub Release latest/version.json）",
    )

    group = parser.add_argument_group("D28 CI/CD 集成 [实验性]")
    group.add_argument("--ci", action="store_true", default=False, help="CI 模式")
    group.add_argument("--severity-threshold", default="high", choices=["low", "medium", "high"], help="CI 阈值")
    group.add_argument(
        "--ci-init", default=None, metavar="PLATFORM", choices=["github", "gitlab", "jenkins"], help="生成 CI 配置"
    )

    group = parser.add_argument_group("D29 漏洞知识库 [实验性]")
    group.add_argument("--wiki", action="store_true", default=False, help="生成漏洞知识库")
    group.add_argument("--wiki-output", default=None, metavar="PATH", help="知识库输出路径")

    group = parser.add_argument_group("D30 OAST 带外验证")
    group.add_argument(
        "--oast",
        action="store_true",
        default=False,
        help="扫描时启用 OAST 带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE）",
    )
    group.add_argument("--oast-server", action="store_true", default=False, help="独立 OAST 回调服务器")
    group.add_argument(
        "--oast-host",
        default="127.0.0.1",
        metavar="ADDR",
        help="写进 payload、目标可达的回调地址（远程目标需填本机公网/内网地址）",
    )
    group.add_argument(
        "--oast-bind",
        default=None,
        metavar="ADDR",
        help="回调监听地址（默认同 --oast-host；远程目标常需 0.0.0.0）",
    )
    group.add_argument(
        "--oast-port",
        type=int,
        default=None,
        metavar="PORT",
        help="回调 HTTP 监听端口（0/不填=自动分配；--oast-server 默认 5555）",
    )
    group.add_argument(
        "--oast-tcp-port",
        type=int,
        default=0,
        metavar="PORT",
        help="Log4j JNDI TCP 回调端口（0=自动；远程目标需固定端口并放行）",
    )
    group.add_argument(
        "--oast-timeout",
        type=float,
        default=8.0,
        metavar="SEC",
        help="单次带外回调等待秒数（默认 8）",
    )

    group = parser.add_argument_group("D31 业务逻辑检测 [实验性]")
    group.add_argument("--logic-scan", action="store_true", default=False, help="业务逻辑漏洞检测")
    group.add_argument("--logic-endpoints", default=None, metavar="FILE", help="端点列表文件")
    group.add_argument("--logic-concurrency", type=int, default=10, help="竞争条件并发数")

    group = parser.add_argument_group("G1 认证后深度扫描")
    group.add_argument(
        "--auth-surface",
        action="store_true",
        default=False,
        help="登录态接口资产盘点 + 越权矩阵（需 --auth-login 提供高权凭证）",
    )
    group.add_argument(
        "--surface-account",
        action="append",
        default=None,
        metavar="USER:PASS",
        help="低权账号（垂直越权对比，可多次指定，取第一个登录成功者）",
    )
    group.add_argument("--surface-output", default=None, metavar="PATH", help="资产清单 JSON 输出路径")
    _add_surface_profile_flag(group)

    group = parser.add_argument_group("D32 CVE 同步 [实验性]")
    group.add_argument("--cve-sync", action="store_true", default=False, help="同步 NVD CVE")
    group.add_argument("--cve-id", default=None, metavar="CVE-ID", help="查询 CVE 信息")
    group.add_argument(
        "--cve-offline",
        default=None,
        metavar="COMPONENT",
        help="按组件查离线 CVE 库（内网模式，空串=全部）",
    )
    group.add_argument("--nvd-api-key", default=None, help="NVD API Key")

    group = parser.add_argument_group("D33 SIEM 集成 [实验性] [已弃用 v3.0]")
    group.add_argument("--siem-export", default=None, metavar="FORMAT", help="SIEM 格式导出")
    group.add_argument("--siem-output", default=None, metavar="PATH", help="SIEM 输出路径")
    group.add_argument("--siem-syslog", default=None, metavar="HOST[:PORT]", help="Syslog 服务器")
    group.add_argument("--siem-protocol", default="udp", choices=["udp", "tcp"], help="Syslog 协议")

    group = parser.add_argument_group("D34 异步引擎 [实验性]")
    group.add_argument("--async", dest="async_mode", action="store_true", default=False, help="批量并发（仅 -f 生效）")
    group.add_argument("--async-workers", type=int, default=10, help="异步线程数")

    group = parser.add_argument_group("D36 分布式扫描 [实验性] [已弃用 v3.0]")
    group.add_argument(
        "--distributed", default=None, metavar="MODE", choices=["master", "worker", "standalone"], help="分布式模式"
    )
    group.add_argument("--redis-url", default="redis://127.0.0.1:6379", help="Redis URL")
    group.add_argument("--distributed-rate", type=int, default=0, help="P3: 分布式全局限速（每秒请求数，0 不限速）")
    group.add_argument("--worker-max-tasks", type=int, default=0, help="Worker 最大任务数")
    group.add_argument("--distributed-timeout", type=int, default=600, help="分布式超时")
    _add_ai_optional_flags(parser)
    _add_mcp_flags(parser)
    _add_agent_flags(parser)

    return parser


def _option_label(action) -> str:
    """把 argparse action 还原成帮助表里的 --flag <meta> 形式。"""
    long_opts = [o for o in action.option_strings if o.startswith("--")]
    if not long_opts:
        return ""
    label = long_opts[0]
    if action.nargs == 0:
        return label
    meta = action.metavar or "<%s>" % action.dest.replace("_", "-")
    return "%s %s" % (label, meta)


def _print_grouped_options() -> None:
    """参数表由 build_parser() 派生（唯一事实源）。

    历史：print_help() 曾维护一张 100+ 行手写参数表，与 build_parser() 靠人工同步
    （v1.8 清理时发现过 --time-budget 漏登）。现在帮助文本直接取 action.help。
    """
    parser = build_parser()
    rows = []
    for group in parser._action_groups:
        items = []
        for action in group._group_actions:
            if action.dest in ("help", "version") or not action.help:
                continue
            label = _option_label(action)
            if not label:
                continue
            items.append((label, " ".join(str(action.help).split())))
        if items:
            rows.append((group.title or "", items))

    width = max((len(label) for _, items in rows for label, _ in items), default=24)
    width = min(max(width, 24), 34)
    for title, items in rows:
        if title:
            print("[%s]" % title)
        for label, desc in items:
            print("  %-*s %s" % (width, label, desc))


def print_help():
    """打印帮助（对齐原 -h 输出）"""
    print(SEPARATOR)
    print("-u : 综合扫描")
    print("-m : 目录扫描")
    print("-p : 漏洞检测")
    print("-l : 登录爆破")
    print("-f : 批量扫描（从文件读取目标列表）")
    print("-V/--version : 显示版本号并退出")
    print(SEPARATOR)
    _print_grouped_options()
    print(SEPARATOR)
    # v3.0 预告（v2.1 B1）：三处一致由 tests/test_capability_levels.py 锁定。
    print("[v3.0 预告] Python 下限将提到 3.10（3.8 / 3.9 用户停留在 2.x）")
    print("            --siem-export / --distributed 将删除，见 docs/capability-levels.md")
    print(SEPARATOR)


def _announce_capability_levels(args, parser, explicit_keys) -> None:
    """v2.1 A6：用了非「已验证」能力时给一行提示（只提示，不改行为）。

    分级事实源是 config/capability_levels.py，同一份数据决定 docs、--help 与桌面端
    设置页，三处由 scripts/export_capability_levels.py --check 绑定。

    「是否使用」只看两件事，不看参数默认值——`--ai-retries`、`--async-workers` 这类
    带默认值的参数若按「值非空」判断，`--help` 都会被误判成在用 AI（实测踩到）。
    """
    from config.capability_levels import CAPABILITIES, LEVEL_LABEL, LEVEL_VERIFIED

    if getattr(args, "experimental_ack", False):
        return
    hits = []
    for cap in CAPABILITIES:
        if cap["level"] == LEVEL_VERIFIED and not cap.get("deprecated"):
            continue
        used = []
        for dest in cap.get("flags") or []:
            if dest in explicit_keys or getattr(args, dest, None) != parser.get_default(dest):
                used.append(dest)
        if used:
            hits.append((cap, used))
    if not hits:
        return

    print(f"{YELLOW}[能力分级] 本次使用了 {len(hits)} 项非「已验证」能力（v2.1 只做标注，行为不变）：{RESET}")
    for cap, used in hits:
        level = LEVEL_LABEL[str(cap["level"])]
        dep = "，v%s 删除" % cap["deprecated"] if cap.get("deprecated") else ""
        flags = " ".join("--" + d.replace("_", "-") for d in used)
        print(f"{YELLOW}  · {cap['name']}（{level}{dep}）{flags}{RESET}")
    print(f"{YELLOW}  依据与证据见 docs/capability-levels.md；加 --experimental 可关闭本提示。{RESET}")


def _validate_rescan_plan_args(args) -> None:
    """v2.7 WP-D：复扫计划参数互斥/依赖校验（独立函数以保持 main 棘轮不增长）。"""
    ai_rescan_plan = getattr(args, "ai_rescan_plan", None)
    with_ai_plan = bool(getattr(args, "with_ai_plan", False))
    plan_step = getattr(args, "plan_step", None)
    has_scan_target = bool(getattr(args, "file", None)) or any(
        getattr(args, k, None) not in (None, "__flag__") for k in ("u", "m", "p", "l")
    )
    if ai_rescan_plan:
        if getattr(args, "retry_unknown", None) or with_ai_plan or plan_step:
            print(f"{RED}[!]--ai-rescan-plan 不能与 --retry-unknown/--with-ai-plan/--plan-step 同用{RESET}")
            sys.exit(2)
        if has_scan_target:
            print(
                f"{RED}[!]--ai-rescan-plan 只生成复扫计划、不发起扫描，请单独使用（配合 --report 指定输出目录）{RESET}"
            )
            sys.exit(2)
    if (with_ai_plan or plan_step) and not getattr(args, "retry_unknown", None):
        print(f"{RED}[!]--with-ai-plan / --plan-step 需配合 --retry-unknown 使用{RESET}")
        sys.exit(2)


# ── 主入口 ──
def main(argv=None):
    """CLI 入口：解析参数 → 加载 YAML 配置/扫描模板 → 校验模式 → 分发到 cli.dispatcher。

    @param argv: 可选参数列表（默认取 sys.argv），便于单元测试直调。
    未指定任何模式或显式 -h 时打印帮助并返回，不发起扫描。
    """
    force_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "ai_triage_llm", False):
        args.ai_triage = True

    # 这里解析一次「用户显式指定了哪些参数」，往下传给配置文件/模板合并逻辑。
    # 不要在那边自己扫 sys.argv：pytest 等宿主塞进来的参数会被误认成用户指定
    # （实测 --timeout=30 会让配置文件值失效，见 lib/config_loader.explicit_keys_from_argv）。
    from lib.config_loader import explicit_keys_from_argv

    explicit_keys = explicit_keys_from_argv(argv)

    # 初始化日志（--debug 启用 DEBUG 级别，默认 WARNING 静默）
    setup_logging(debug=getattr(args, "debug", False))

    # TLS 策略：写入全局 settings，供 core/session.py 与可达性预检共同读取
    # （与会话层同一事实来源，避免两处策略漂移）
    if getattr(args, "verify_tls", False):
        settings.VERIFY_TLS = True

    # v2.9 WP-G：MCP 模式（stdio）独占 stdout，必须早于 banner / 能力分级提示 /
    # 扫描参数校验分流——否则任何一行 print 都会污染 JSON-RPC 协议流。
    if getattr(args, "mcp", False):
        from cli.dispatcher import dispatch

        dispatch(args)
        return

    print_banner()

    # D27：加载 YAML 配置文件
    config_data = {}
    raw_config_data = {}
    if getattr(args, "config", None):
        from lib.config_loader import apply_config_to_args, load_yaml_config, normalize_config_keys

        try:
            raw_config_data = load_yaml_config(args.config)
            config_data = normalize_config_keys(raw_config_data)
            args, _overridden = apply_config_to_args(args, args.config, verbose=True, explicit_keys=explicit_keys)
        except FileNotFoundError as e:
            print(f"{RED}[!]{e}{RESET}")
            return
        except ValueError as e:
            print(f"{RED}[!]配置文件解析失败: {e}{RESET}")
            return
        cli_has_mode = any([args.u, args.m, args.p, args.l])
        # 仅当命令行未显式指定模式时，才用 YAML 的 mode/target 回填，避免覆盖 -u/-m/-p/-l
        if not cli_has_mode:
            # 归一化会丢弃 mode（"mode": None），此处必须从原始配置读取
            cfg_mode = raw_config_data.get("mode", "u")
            cfg_target = config_data.get("target", config_data.get("u", ""))
            if cfg_target and cfg_target != "__flag__":
                if cfg_mode in ("u", "m", "p", "l"):
                    setattr(args, cfg_mode, cfg_target)
                else:
                    args.u = cfg_target

    # D19：应用扫描模板
    if getattr(args, "template", None):
        from lib.scan_profiles import apply_template

        print(f"{YELLOW}[*]应用扫描模板: {args.template}{RESET}")
        apply_template(args, args.template, verbose=True, explicit_keys=explicit_keys)

    # Redis 端口覆盖：必须在 YAML 配置/模板回填**之后**应用，否则配置文件里的
    # redis_port 会被覆盖或漏读（顺序敏感项一律放在参数定型之后）。
    # 非法值静默忽略（沿用 _parse_port_override 的容错策略），保持默认 6379。
    if getattr(args, "redis_port", None) is not None:
        parsed_port = settings._parse_port_override(args.redis_port)
        if parsed_port is None:
            print(f"{YELLOW}[!]忽略非法 --redis-port 值：{args.redis_port}（应为 1-65535）{RESET}")
        else:
            settings.REDIS_PORT = parsed_port

    # v2.7 WP-D：复扫计划参数边界（只出计划不扫描 / 计划联动必须配合 --retry-unknown）
    _validate_rescan_plan_args(args)

    # v2.5 WP-3：--retry-unknown 来源解析（未显式给目标时从报告/任务读取）
    if getattr(args, "retry_unknown", None):
        from cli.retry_runner import apply_retry_target

        apply_retry_target(args)

    # 检查是否有任何模式被指定
    has_mode = any(
        [
            args.u,
            args.m,
            args.p,
            args.l,
            args.file,
            args.passive,
            args.chain,
            args.chain_list,
            args.serve,
            args.template_list,
            args.diff_only,
            args.plugin_init,
            args.plugin_check,
            args.plugin_list,
            args.plugin_export,
            args.plugin_manifest,
            args.plugin_update,
            args.ai,
            args.ai_validate is not None,
            args.ai_triage,
            getattr(args, "ai_rescan_plan", None),
            args.ai_setup or args.ai_status or args.ai_doctor,
            getattr(args, "ai_providers", False),
            args.ci_init,
            args.wiki,
            args.oast_server,
            args.check_update,
            args.self_update,
            args.cve_sync,
            args.cve_id,
            args.cve_offline is not None,
            args.remediation,
            args.distributed,
            args.nuclei_validate,
            getattr(args, "agent", False),
        ]
    )
    # 显式 -h 或未指定任何可执行模式 → 打印帮助并退出
    # （-h 现为 store_true，args.help 是 bool：真值判断即可，勿写成 is not None）
    if args.help or not has_mode:
        print_help()
        return

    # v2.1 A6：参数定型后再判能力分级（YAML/模板可能把实验性能力打开）；
    # 放在帮助分支之后，否则 --help 也会被当成「正在使用实验性能力」。
    _announce_capability_levels(args, parser, explicit_keys)

    # P1：模式分发委托给 cli/dispatcher.py
    from cli.dispatcher import dispatch

    dispatch(args)


if __name__ == "__main__":
    main()
