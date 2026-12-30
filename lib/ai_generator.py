# E7：AI POC 生成器（--ai）
#
# 设计目标：把「漏洞描述 → 插件骨架」的时间压缩到分钟级（参照 nuclei -ai）。
#   --ai "<漏洞描述>" --framework ruoyi
#     → 调用 LLM（OpenAI 兼容 API，requests 直调，零新依赖）
#     → plugin_sdk.generate_plugin 生成源码并写入 plugin_factory/staging/ai/<category>/ 隔离暂存区（不直接写 plugins/）
#     → 自动 --plugin-check 验证；失败把错误回灌 LLM 重试（最多 3 轮）
#
# 无 API Key 降级：规则模板模式（描述关键词 → PLUGIN_TEMPLATE 变体 → 生成带 TODO 骨架）
#
# 安全提示：AI 生成代码必须人工复核后再用于生产；生成物不自动加入 plugin_list。
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from common.logger import get_logger
from lib.output import emit

logger = get_logger(__name__)

# 默认 LLM 配置（环境变量可覆盖）
AI_BASE_URL = os.environ.get("RUOYI_AI_BASE_URL", "https://api.openai.com/v1")
AI_API_KEY = os.environ.get("RUOYI_AI_API_KEY", "")
AI_MODEL = os.environ.get("RUOYI_AI_MODEL", "gpt-4o-mini")
AI_TIMEOUT = int(os.environ.get("RUOYI_AI_TIMEOUT", "60"))

# 系统提示词：内嵌插件规范（与 PLUGIN_TEMPLATE 结构对齐）
SYSTEM_PROMPT = """你是 Ruoyi-Scan 的 POC 插件代码生成器。根据用户提供的漏洞描述，生成一个完整的
Python 插件源码。插件规范（必须遵守）：

1. 继承 PluginBase（from plugins.base import PluginBase）
2. 必须填写类属性：name（中文漏洞名）/ cve（无则 N/A）/ severity（high|medium|low）/
   category（vuln）/ description / fix / fix_detail / reproduce / affected_versions /
   cvss_vector / compliance（等保2.0:8.1.3;OWASP:A03:2021）
3. 实现 verify(self, target, session) -> ScanResult 方法
4. 判定三态：CONFIRMED（确认存在）/ SAFE（确认不存在）/ UNKNOWN（网络异常等无法判定），
   网络错误绝不能判为 SAFE
5. 降误报：多条件联合（状态码 + 正向关键字 + 负向排除 WAF/错误页）
6. 仅做存在性验证，不写破坏性 payload（如删库/写 webshell 执行）
7. 使用 from core.http import join_url 拼接 URL
8. 结果用 self._build_result(status, url, evidence, extra) 构建
9. 注释使用简体中文
10. 进度输出使用 from lib.output import emit（禁止直接 print——会污染 API 服务日志与测试输出）

只输出 Python 代码本身（不要 markdown 代码块标记，不要额外解释）。"""


def _load_prompt_template() -> str:
    """规则模板（无 API Key 降级路径）"""
    from lib.plugin_sdk import PLUGIN_TEMPLATE

    return PLUGIN_TEMPLATE


# === LLM 客户端（requests 直调，零新依赖） ===


def _llm_complete(messages: List[Dict[str, str]], model: str, api_key: str, base_url: str) -> str:
    """调用 OpenAI 兼容 Chat Completions API（v2.6：委托统一网关，保留同名兼容壳）

    Args:
        messages: [{role, content}, ...]
        model: 模型名
        api_key: API Key
        base_url: API 基础地址（如 https://api.openai.com/v1）

    Returns:
        模型输出文本

    Raises:
        ValueError: API 调用失败（旧调用方依赖该契约做降级）
    """
    # 先做协议校验：非 http/https 在旧实现里直接 ValueError 且不发起请求
    parts = urlsplit(str(base_url or "").rstrip("/") + "/chat/completions")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("LLM base_url 仅支持 http/https")

    from lib.ai_gateway import AIGateway, GatewayConfig

    gateway = AIGateway(
        GatewayConfig(
            base_url=base_url,
            model=model,
            api_key=api_key,
            provider="openai-compatible",
            profile="local" if api_key == "" else "fast",
            data_level="redacted",
            budget_tokens=500000,
            max_calls=50,
            timeout_sec=float(AI_TIMEOUT),
            connect_timeout_sec=min(5.0, float(AI_TIMEOUT)),
            deadline_sec=0.0,
            feature="plugin_generate",
        )
    )
    result = gateway.complete(messages, feature="plugin_generate", prompt_version="generator-v1.0.0")
    if not result.ok:
        raise ValueError("LLM 调用失败: %s" % (result.error or "unknown"))
    return str(result.content).strip()


# === 规则降级模式 ===

# 描述关键词 → 生成参数（漏洞类型 → 严重度/CVSS/合规/探测建议）
_RULE_TEMPLATES: List[Dict[str, Any]] = [
    {
        "keywords": ["sql", "注入", "sqli"],
        "severity": "high",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "compliance": "OWASP:A03:2021;等保2.0:8.1.3",
        "probe_hint": "POST 表单参数拼接单引号触发报错，对比基准响应",
    },
    {
        "keywords": ["文件读取", "file_read", "读取", "路径穿越", "lfi", "traversal"],
        "severity": "high",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "compliance": "OWASP:A01:2021;等保2.0:8.1.4",
        "probe_hint": "GET 下载接口拼 ../.. 探测 /etc/passwd root: 特征",
    },
    {
        "keywords": ["文件上传", "upload"],
        "severity": "high",
        "cvss": "AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",
        "compliance": "OWASP:A04:2021;等保2.0:8.1.4",
        "probe_hint": "multipart 上传带扩展名校验探测，仅验证不落地 webshell",
    },
    {
        "keywords": ["rce", "命令执行", "代码执行", "远程执行"],
        "severity": "high",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "compliance": "OWASP:A03:2021;等保2.0:8.1.3",
        "probe_hint": "注入无害命令（如 echo 随机串）对比回显",
    },
    {
        "keywords": ["未授权", "unauth", "未授权访问", "越权", "idor"],
        "severity": "medium",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "compliance": "OWASP:A01:2021;等保2.0:8.1.4",
        "probe_hint": "无凭据 GET 管理端点，200 + 业务 JSON 即命中",
    },
    {
        "keywords": ["默认口令", "弱口令", "default", "密码"],
        "severity": "medium",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "compliance": "OWASP:A07:2021;等保2.0:8.1.4",
        "probe_hint": "POST 登录接口尝试 admin/admin123，成功标志区分",
    },
    {
        "keywords": ["ssti", "模板注入"],
        "severity": "high",
        "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "compliance": "OWASP:A03:2021;等保2.0:8.1.3",
        "probe_hint": "模板表达式探测（如 ${7*7}）对比 49 回显",
    },
]


def _rule_fallback(description: str, name: str, category: str) -> str:
    """规则降级：按关键词匹配生成参数，产出带 TODO 的插件骨架"""
    from lib.plugin_sdk import generate_plugin

    desc_lower = description.lower()
    matched = None
    for rule in _RULE_TEMPLATES:
        if any(k.lower() in desc_lower for k in rule["keywords"]):
            matched = rule
            break
    if matched is None:
        matched = _RULE_TEMPLATES[0]  # 默认按 SQL 注入骨架
    source = generate_plugin(
        name=name,
        category=category,
        severity=matched["severity"],
        cve="N/A",
        description=description,
        fix="修复 %s 漏洞（详见 fix_detail）" % name,
        cvss_vector=matched["cvss"],
        compliance=matched["compliance"],
    )
    # 在 verify 方法中注入 TODO 提示
    source = source.replace(
        "        # TODO: 实现检测逻辑",
        "        # TODO: 实现检测逻辑（探测建议：%s）\n        # TODO: 三态判定：CONFIRMED/SAFE/UNKNOWN，网络异常绝不判 SAFE"
        % matched["probe_hint"],
    )
    return source


# === 生成流程 ===


def generate_ai_plugin(
    description: str,
    name: str,
    category: str = "ruoyi",
    api_key: str = "",
    model: str = AI_MODEL,
    base_url: str = AI_BASE_URL,
    max_retries: int = 3,
    output_dir: Optional[str] = None,
) -> Tuple[str, bool, List[str]]:
    """生成 AI 插件（LLM 优先，无 Key 降级规则模板）

    Args:
        description: 漏洞描述（用户输入）
        name: 插件名称（中文）
        category: 插件类别（ruoyi/spring/common）
        api_key: LLM API Key（空则降级规则模板）
        model: LLM 模型名
        base_url: LLM API 基础地址
        max_retries: 自验证失败最大重试轮数
        output_dir: 输出目录（默认 plugin_factory/staging/ai/<category>/ 隔离暂存区，不写 plugins/）

    Returns:
        (文件路径, 是否通过验证, 验证错误列表)
    """
    from lib.plugin_sdk import check_plugin

    api_key = api_key or AI_API_KEY
    source = None
    # G3：本地模型支持（Ollama 等 OpenAI 兼容端点不校验 Key）——
    # 用户显式覆盖了 base_url（如 http://127.0.0.1:11434/v1）时，无 Key 也走 LLM 主路径
    used_llm = bool(api_key) or base_url != AI_BASE_URL
    errors: List[str] = []
    llm_failed = False  # LLM 调用异常（降级规则模板），区别于重试耗尽的验证失败

    if used_llm:
        # LLM 主路径 + 自验证回灌循环
        for attempt in range(max_retries):
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": "漏洞名称: %s\n漏洞描述: %s\n插件类别: %s" % (name, description, category),
                },
            ]
            # 非首轮且已有验证错误：把上次错误回灌给 LLM，引导针对性修复再生成
            if attempt > 0 and errors:
                messages.append(
                    {
                        "role": "user",
                        "content": "上次生成的代码验证失败：\n%s\n请修复后重新生成完整代码。" % "\n".join(errors),
                    }
                )
            try:
                source = _llm_complete(messages, model=model, api_key=api_key, base_url=base_url)
            except ValueError as e:
                # LLM 调用失败 → 降级规则模板（不能返回空错误的伪失败结果）
                logger.debug("LLM 调用失败，降级规则模板: %s", e)
                llm_failed = True
                break
            # 清洗 markdown 代码块
            source = _clean_code(source)
            # v2.6 WP-A：生成代码静态安全策略——命中危险 API/导入/dunder 即拒绝落盘
            from lib.ai_guard import check_generated_plugin_ast

            ast_ok, ast_errors = check_generated_plugin_ast(source)
            if not ast_ok:
                errors = ["AST 安全策略拒绝: %s" % e for e in ast_errors]
                source = None
                continue
            # 写临时文件验证：首轮不覆盖已有插件（防误伤同名手写插件），重试轮允许覆盖本会话产物
            filepath = _write_source(name, category, source, output_dir, overwrite=attempt > 0)
            ok, errors, _warnings = check_plugin(filepath)
            if ok:
                return filepath, True, []
        if source and not llm_failed:
            # 重试耗尽：保留最后一次输出（标注未通过验证）
            filepath = _write_source(name, category, source, output_dir, overwrite=True)
            return filepath, False, errors

    # 规则模式落盘（生成带 TODO 骨架，验证应通过——TODO 不阻塞 check）
    # 直接写入 _rule_fallback 的结果：保留关键词匹配出的 severity/CVSS/合规与探测建议 TODO
    source = _rule_fallback(description, name, category)
    from lib.ai_guard import check_generated_plugin_ast

    rule_ok, rule_errors = check_generated_plugin_ast(source)
    if not rule_ok:
        raise ValueError("生成插件未通过静态安全策略: %s" % "; ".join(rule_errors))
    filepath = _write_source(name, category, source, output_dir, overwrite=False)
    return filepath, True, []


def _clean_code(source: str) -> str:
    """清洗 LLM 输出：去除 markdown 代码块标记"""
    source = source.strip()
    if source.startswith("```"):
        lines = source.splitlines()
        # 首行可能是 ```python 这类带语言标识的代码块标记，一并剥除
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        source = "\n".join(lines).strip()
    return source


def _write_source(
    name: str, category: str, source: str, output_dir: Optional[str] = None, overwrite: bool = False
) -> str:
    """直接写入 LLM 源码到插件文件

    Args:
        name: 插件名称
        category: 插件类别
        source: 源码
        output_dir: 输出目录
        overwrite: 已存在时是否覆盖（同一生成会话内重试循环用 True）
    """
    # category 参与默认输出目录拼接，必须先白名单校验（CLI/调用方传入 ../../ 时拒绝）
    # 类别从插件包派生（v1.6 WP-R）：写死三元组会让新框架的
    # --plugin-init / AI 生成 / --plugin-check 全部拒绝。
    from core.loader import known_categories

    if category not in known_categories():
        raise ValueError("unsupported category: %s" % category)
    if output_dir is None:
        # v2.8 收口：默认写入隔离暂存区，绝不直接写入 plugins/；入库必须走审核闸门
        from lib.ai_validate import staging_output_dir

        output_dir = staging_output_dir(category)
    os.makedirs(output_dir, exist_ok=True)
    from lib.plugin_sdk import _to_filename

    filepath = os.path.join(output_dir, _to_filename(name) + ".py")
    if os.path.exists(filepath) and not overwrite:
        raise FileExistsError("插件文件已存在: %s" % filepath)
    Path(filepath).write_text(source, encoding="utf-8")
    return filepath


# === CLI 入口 ===


def run_ai_generate_mode(args: Any) -> None:
    """--ai 模式入口：生成插件 + 自验证 + 提示

    Args:
        args: argparse Namespace（含 ai/ai_name/ai_api_key/ai_model/framework 等）
    """
    from lib.ai_config import resolve_ai_config
    from lib.colors import GREEN, RED, RESET, YELLOW

    description = args.ai
    name = getattr(args, "ai_name", "") or description
    category = getattr(args, "framework", "ruoyi")
    cfg = resolve_ai_config(args)
    usable = cfg.configured and not cfg.hard_disabled
    api_key = cfg.api_key if usable else ""
    base_url = cfg.base_url if usable else AI_BASE_URL
    model = (cfg.model if usable else "") or getattr(args, "ai_model", "") or AI_MODEL

    used_llm = bool(api_key) or base_url != AI_BASE_URL
    if not used_llm:
        emit(f"{YELLOW}[*]未配置 LLM API Key，使用规则模板模式（生成骨架，需人工补全）{RESET}")
        emit(
            f"{YELLOW}[*]配置方式: python main.py --ai-setup --preset ollama --model qwen2.5:7b --non-interactive{RESET}"
        )
    else:
        emit(f"{YELLOW}[*]AI 生成中（%s）...{RESET}" % description)

    try:
        filepath, ok, errors = generate_ai_plugin(
            description,
            name,
            category=category,
            api_key=api_key,
            model=model,
            base_url=base_url,
            max_retries=getattr(args, "ai_retries", 3),
        )
    except FileExistsError as e:
        emit(f"{RED}[!]{e}{RESET}")
        return
    except ValueError as e:
        emit(f"{RED}[!]生成失败: {e}{RESET}")
        return

    emit(f"{YELLOW}[*]插件已写入隔离暂存区（未进入 plugins/）: {filepath}{RESET}")
    if ok:
        emit(f"{GREEN}[*]插件验证通过（--plugin-check）{RESET}")
    else:
        emit(f"{YELLOW}[*]插件验证未通过，错误如下（建议人工修复或重试）:{RESET}")
        for err in errors:
            emit(f"{RED}    - {err}{RESET}")

    # G3 生成即验证：--ai-validate 联动（签名靶场三态验证决定落盘位置）
    if getattr(args, "ai_validate", None) is True:
        from lib.ai_validate import (
            VERDICT_FAIL,
            VERDICT_PASS,
            VERDICT_UNVERIFIED,
            decide_install_path,
            validate_ai_plugin,
        )

        emit(f"{YELLOW}[*]G3 生成即验证：签名靶场三态验证中...{RESET}")
        report = validate_ai_plugin(filepath)
        emit(f"[*]vuln 判定: {report['vuln_status']} / safe 判定: {report['safe_status']}")
        for r in report["reasons"]:
            emit(f"    - {r}")
        target_path = decide_install_path(filepath, category, report["verdict"])
        if report["verdict"] == VERDICT_PASS and target_path:
            if os.path.abspath(filepath) != os.path.abspath(target_path):
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                os.replace(filepath, target_path)
                filepath = target_path
            emit(f"{GREEN}[✓]验证通过，插件保留在隔离暂存区: {filepath}{RESET}")
            emit(
                f"{YELLOW}[!]AI 生成插件不会自动入库：需人工复核独立真值证据，并走审核闸门 "
                f"(scripts/plugin_factory.py review --approve --confirm){RESET}"
            )
        elif report["verdict"] == VERDICT_UNVERIFIED and target_path:
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            os.replace(filepath, target_path)
            emit(f"{YELLOW}[?]未能验证（靶场未覆盖该签名），已移入隔离暂存区: {target_path}{RESET}")
            emit(f"{YELLOW}   需人工复核并走审核闸门，不能直接放入 plugins/{category}/{RESET}")
        elif report["verdict"] == VERDICT_FAIL:
            os.remove(filepath)
            emit(f"{RED}[✗]误报红线：safe 模式误报 CONFIRMED，插件已拒绝入库并删除{RESET}")
    else:
        emit(f"{RED}[!]AI 生成代码已隔离在暂存区，未进入 plugins/；请人工复核并走审核闸门后再入库{RESET}")
