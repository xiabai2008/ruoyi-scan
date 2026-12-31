"""v2.1 A6：非插件能力的唯一分级事实源。

为什么要有这个文件
==================
v2.0 把能力铺到了 63 个插件之外（SIEM 导出、分布式、AI 生成/解读/降噪、利用链、
passive/crawl、通知集成……），但对外口径只有「插件数」，这些能力的可信度从未被
声明过：`--help` 里它们与已验证能力平铺，README 不说，桌面端也不标。用户无法判
断「这个功能能不能在真实项目上用」。

这里按**证据类型**分三级，规则固定、可机械校验：

  已验证（verified）
      有 CI 常驻的端到端证据：真实靶场对拍（lab-* 签名靶场 / nightly acceptance）、
      真实协议交互（进程内 loopback 回调）、或专门的 CI job。attest 到具体 job。
  实验性（experimental）
      只有单元测试（mock 掉外部依赖），没有端到端证据；或需要外部服务/凭证/可选
      依赖才能工作，默认关闭。
  仅代码（code-only）
      仓库里没有任何自动化测试引用它（连 mock 单测都没有）。

三级不是「质量评级」，是「证据强度」声明。升级靠补证据，不靠补文档。

维护约定
========
- 新增非插件能力时必须在此登记；漏登记由 `scripts/export_capability_levels.py --check`
  抓（它会比对 build_parser() 的 group 标题与这里的 help_group）。
- `deprecated` 字段只能新增不能删除，删除能力要在 v3.0 按 MIGRATION 流程做。
- 本文件是 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts` 的唯一
  来源，两处都由脚本生成，禁止手改。
"""

from __future__ import annotations

from typing import Any, Dict, List

LEVEL_VERIFIED = "verified"
LEVEL_EXPERIMENTAL = "experimental"
LEVEL_CODE_ONLY = "code-only"

LEVEL_LABEL = {
    LEVEL_VERIFIED: "已验证",
    LEVEL_EXPERIMENTAL: "实验性",
    LEVEL_CODE_ONLY: "仅代码",
}

LEVEL_RULE = {
    LEVEL_VERIFIED: "有 CI 常驻的端到端证据（真实靶场对拍 / 真实协议交互 / 专用 job）",
    LEVEL_EXPERIMENTAL: "只有单元测试（外部依赖被 mock），或需外部服务/凭证/可选依赖，默认关闭",
    LEVEL_CODE_ONLY: "仓库内无任何自动化测试引用，只有实现与入口",
}

MARKER = {
    LEVEL_VERIFIED: "",
    LEVEL_EXPERIMENTAL: "[实验性]",
    LEVEL_CODE_ONLY: "[仅代码]",
}

DEPRECATED_MARKER = "[已弃用 v3.0]"

# flags：argparse 的 dest 名（用于运行时检测「用户是否用了该能力」）。
# help_group：build_parser() 里的 group 标题；标题带标记即视为整组已标注。
# help_flags_self_marked：组内混有已验证能力时，改为逐条 flag 的 help 自带标记。
CAPABILITIES: List[Dict[str, Any]] = [
    {
        "id": "scan-core",
        "name": "扫描引擎（综合 / 目录 / 漏洞 / 批量模式 + 63 插件）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Signature Labs E2E` + nightly `lab/run_acceptance.py`（vuln 漏报门禁 / safe 误报门禁）",
        "note": "插件级别的验证深度见 docs/verification-matrix.md（L1/L2/L3）",
        "flags": [],
    },
    {
        "id": "report-core",
        "name": "报告 HTML / JSON / CSV",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `D8 Report Formats`（7 格式冒烟）+ tests/test_cli_reports.py",
        "note": "",
        "flags": [],
    },
    {
        "id": "report-office",
        "name": "报告 PDF / Word / Excel",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `D8 Report Formats`（render_all formats=all → 7 文件）+ 三个格式单测",
        "note": "依赖 reportlab / python-docx / openpyxl（[report] extra），未装时显式降级",
        "flags": [],
    },
    {
        "id": "report-sarif",
        "name": "SARIF 导出",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `SARIF Schema Gate (official 2.1.0)`：真实靶场扫描 → OASIS SARIF 2.1.0 官方 schema 校验 + 跨运行指纹公式不变",
        "note": "schema 随仓库分发于 schemas/sarif-schema-2.1.0.json；校验脚本 scripts/check_sarif_schema.py",
        "flags": [],
    },
    {
        "id": "evidence-v2",
        "name": "结构化证据 v2 与覆盖度报告块",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Plugin Contract Gate (evidence_v2 + coverage)`：真实靶场报告契约（CONFIRMED/SAFE 缺 evidence_v2 即失败）+ tests/test_evidence_*.py",
        "note": "additive 字段；--report-schema=v1 可省略新键；摘要只存 sha256，不含凭据",
        "flags": ["report_schema"],
    },
    {
        "id": "coverage-metrics",
        "name": "判定覆盖率（有效判定率 / coverage 块）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `GT v1.2 Gate (effective rate / G3 / Wilson)`：30 站复跑（anon 85.84% / primary 90.56% / auth 90.91%）+ 口径与 Wilson 区间校验；CI `Plugin Contract Gate` 报告 coverage 可复算",
        "note": "effective_rate = (CONFIRMED+SAFE) / 候选判定项（GT 可判定、插件实际加载）；GT v1.2 见 docs/verdict_experiment_v2.5.md",
        "flags": [],
    },
    {
        "id": "web-api",
        "name": "Web API 服务（FastAPI + WebSocket + 任务编排）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `D9 Web API`（orchestrator + API + WebSocket + 报告下载）",
        "note": "桌面端即消费者的真实用法",
        "flags": ["serve"],
    },
    {
        "id": "desktop",
        "name": "桌面端（React + Tauri）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Desktop Lint`（vitest 157 用例）+ `Desktop UI Smoke`（CDP 真点击 + 控制台错误即失败）",
        "note": "",
        "flags": [],
    },
    {
        "id": "waf-bypass",
        "name": "WAF 绕过（策略库 / 引擎 / 成功率统计）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `D7 WAF Bypass`（tamper + bypass + origin + engine + acceptance + stats 全量）",
        "note": "",
        "flags": ["bypass_waf"],
        "help_group": "D7 WAF 绕过",
    },
    {
        "id": "adversarial-transport",
        "name": "对抗型传输层（指纹伪装 / 隐身浏览器）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "仅 tests/test_auth_endpoint.py 中的可达性断言；无真实 CF/JS 挑战对拍",
        "note": "需 pip install 'ruoyi-scan[adversarial]'（拉 playwright/patchright，约 150MB+），刻意不并入 all",
        "flags": ["adversarial_transport"],
        "help_flags_self_marked": True,
    },
    {
        "id": "nuclei-templates",
        "name": "nuclei 模板包",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Nuclei Template Pack`（模板校验 + vuln 模式 ≥3 命中 + safe 模式 0 误报）",
        "note": "nuclei 二进制版本在 CI 内 pin 并校验 SHA256",
        "flags": ["nuclei", "nuclei_tags", "nuclei_severity"],
    },
    {
        "id": "oast",
        "name": "OAST 带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE）",
        "level": LEVEL_VERIFIED,
        "evidence": "tests/test_oast_scan.py 用进程内真实 HTTP/TCP 回调对拍：有回调=CONFIRMED、无回调=UNKNOWN",
        "note": "回调服务与扫描器同进程，属真实协议交互，非 mock",
        "flags": ["oast", "oast_server"],
        "help_group": "D30 OAST 带外验证",
    },
    {
        "id": "auth-scan",
        "name": "认证扫描（--auth-login / --auth-surface / 越权矩阵）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Auth E2E (real login chain + low-priv)`：签名靶场真实登录链（admin:admin123）+ 低权账号（user:user123），--auth-surface 越权矩阵与 requires_auth 插件确定率断言；`desktop-release` 归档校验 ddddocr 默认模型（冻结引擎/CLI exe 可 OCR 登录）",
        "note": "--auth > --auth-file > --auth-login 优先级固定；SessionHealth 在分组边界心跳，重登走隔离会话",
        "flags": ["auth", "auth_file", "auth_login", "auth_surface", "surface_account", "surface_profile"],
        "help_group": "G1 认证后深度扫描",
    },
    {
        "id": "chain-engine",
        "name": "利用链引擎（3 条链 / DAG 编排）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_chain*.py 覆盖注册表与引擎；3 条链的步骤类只有 L1 签名靶场验证",
        "note": "CI 未对靶场跑过 --chain 端到端",
        "flags": ["chain", "chain_list"],
        "help_group": "D6 利用链",
    },
    {
        "id": "exploit",
        "name": "真实利用验证（Spring4Shell --exploit）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "仅 tests/test_spring4shell_exploit.py 单测",
        "note": "默认关闭；非回环/内网目标自动拒绝；会写入一个无害 JSP",
        "flags": ["exploit"],
    },
    {
        "id": "recon",
        "name": "信息收集（主动爬虫 / 被动代理 / 子域名 / JS 端点提取）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "仅有单测（被动模式只断言 run_passive_mode 可调用，未跑真实代理流量）",
        "note": "爬虫与 JS 提取的结果会影响攻击面盘点，但没有对靶场的端到端断言",
        "flags": ["crawl", "passive", "subdomain", "js_extract"],
        "help_group": "D14 信息收集",
    },
    {
        "id": "scan-templates",
        "name": "扫描模板（--template / --template-list）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_scan_profiles_config.py 单测",
        "note": "",
        "flags": ["template", "template_list"],
        "help_group": "D19 扫描模板",
    },
    {
        "id": "yaml-config",
        "name": "YAML 配置合并",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_scan_profiles_config.py 单测；需 [yaml] extra",
        "note": "优先级链（CLI > 模板 > YAML > 默认）有测试，但无端到端场景",
        "flags": ["config"],
        "help_group": "D27 YAML 配置",
    },
    {
        "id": "report-diff",
        "name": "差异对比 / 基线保存",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Workflow E2E Gate (diff / remediation / notify)`：真实签名靶场两次扫描（vuln→safe）用 --save-baseline / --diff / --diff-only 产出 diff_report.json+html，断言 fixed=基线 CONFIRMED / new=0 / persisted=0",
        "note": "指纹按 name+非易变 URL；仅 CONFIRMED 参与差异（SAFE/UNKNOWN 不计入）",
        "flags": ["diff", "diff_only", "save_baseline"],
        "help_group": "D20 差异对比",
    },
    {
        "id": "remediation",
        "name": "整改复测（--remediation）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Workflow E2E Gate (diff / remediation / notify)`：真实签名靶场基线（vuln）→ 同端口整改复测（safe），断言 remediation.json closed=基线 CONFIRMED/open=0/new=0/整改率 100% 并生成 remediation.docx",
        "note": "复测需对同一目标先后扫两次（基线→整改后）；输出 remediation.json 与 docx（未装 python-docx 时仅 JSON）",
        "flags": ["remediation"],
    },
    {
        "id": "notify",
        "name": "扫描完成通知集成",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `Workflow E2E Gate (diff / remediation / notify)`：真实扫描触发本地回环 webhook/钉钉/企业微信/飞书 HTTP 接收器 + 本地 STARTTLS/AUTH SMTP，5 渠道均真实投递并校验消息内容/收件人/认证用户",
        "note": "Webhook 默认拒绝 localhost/内网字面量，内网端点需 RUOYI_SCAN_ALLOW_PRIVATE_WEBHOOKS=1 显式放开（CI 对回环接收器显式开启）；邮件需 SMTP_HOST/SMTP_USER/SMTP_PASS 环境变量",
        "flags": ["notify"],
        "help_group": "D21 通知",
    },
    {
        "id": "schedule",
        "name": "定时扫描（cron / every）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_schedule_api.py 覆盖 API 与表达式解析；CI 未真的等一次定时触发",
        "note": "未装 apscheduler 时降级为每 5 分钟，UI/API 会提示",
        "flags": ["schedule", "schedule_target"],
        "help_group": "E9 定时扫描",
    },
    {
        "id": "plugin-sdk",
        "name": "插件 SDK（init / check / list / path / export / manifest）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `插件清单与插件源码一致`、`框架注册完整性`、`SSOT` 三道门禁 + tests/test_plugin_sdk_ci_wiki.py",
        "note": "框架接入漏登记会直接卡 CI（v1.6 教训固化）",
        "flags": ["plugin_init", "plugin_check", "plugin_list", "plugin_path", "plugin_export"],
        "help_group": "D25 插件 SDK",
    },
    {
        "id": "plugin-update",
        "name": "插件模板仓库更新（Ed25519 验签）",
        "level": LEVEL_CODE_ONLY,
        "evidence": "仓库内无任何测试引用 --plugin-update / verify_signature",
        "note": "强制验签需要 cryptography 与可信公钥，从未端到端跑通",
        "flags": ["plugin_update"],
        "help_group": "E5 插件模板仓库",
    },
    {
        "id": "self-update",
        "name": "在线更新（--check-update / --self-update）",
        "level": LEVEL_CODE_ONLY,
        "evidence": "仓库内无任何测试引用 update 流程",
        "note": "依赖 GitHub Release 清单与 pip/单文件 exe 分支，未验证",
        "flags": ["check_update", "self_update", "update_url"],
        "help_group": "F1 在线更新",
    },
    {
        "id": "ai-generate",
        "name": "AI 插件生成 / 生成即验证",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_ai_g3.py 用 mock LLM 覆盖生成、重试与验证分支",
        "note": "需 LLM API Key（RUOYI_AI_API_KEY）；真实模型输出质量未评估",
        "flags": ["ai", "ai_validate", "ai_name", "ai_model", "ai_retries"],
        "help_group": "E7 AI 插件生成",
    },
    {
        "id": "ai-triage",
        "name": "AI 降噪（UNKNOWN 分流 v2：7 类标签 + 证据引用）",
        "level": LEVEL_VERIFIED,
        "evidence": "tests/test_ai_triage_v2.py + tests/test_ai_artifacts.py + scripts/eval_ai.py --suite triage --mock --check + CI ai-contract-gate（127.0.0.1 假 LLM E2E）",
        "note": "可选增强：原因码确定性映射优先，仅 evidence_insufficient 组调用 LLM 细分；未配置/失败静默回退规则；不写三态判定",
        "flags": ["ai_triage"],
    },
    {
        "id": "ai-report",
        "name": "AI 报告解读（v2 事实包 + 引用校验 + 增强导出）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_ai_report_v2.py + tests/test_ai_report.py + scripts/eval_ai.py --suite report --mock --check + CI ai-contract-gate",
        "note": "可选增强；未配置时规则/模板回退并输出 report.ai.json(not_configured)；增强版独立文件不覆盖基础报告；真实模型质量待 nightly 评测",
        "flags": ["ai_report", "ai_embed"],
        "help_group": "E8 AI 报告解读",
    },
    {
        "id": "ai-optional",
        "name": "AI 可选开关与底座（--ai-setup / --ai-status / --ai-doctor / 侧车信封）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_ai_config.py、test_ai_gateway.py、test_ai_guard.py、test_ai_artifacts.py、test_ai_zero_config.py、test_ai_setup.py 全 mock/本地回环",
        "note": "可选增强：零配置默认关闭且零输出；未启用时为规则/模板模式；--ai-disabled/RUOYI_AI_DISABLED=1 强制关闭",
        "flags": [
            "ai_setup",
            "ai_status",
            "ai_doctor",
            "ai_config",
            "ai_provider_profile",
            "ai_data_level",
            "ai_budget_tokens",
            "ai_max_calls",
            "ai_timeout",
            "ai_cache_dir",
            "ai_audit_log",
            "ai_base_url",
            "ai_disabled",
            "ai_verbose",
            "ai_strict",
            "ai_embed",
            "ai_preset",
            "ai_non_interactive",
            "ai_from_env",
            "ai_setup_disable",
        ],
    },
    {
        "id": "ci-integration",
        "name": "CI/CD 集成（--ci / --ci-init）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_plugin_sdk_ci_wiki.py 单测覆盖配置模板生成",
        "note": "未在真实流水线里跑过生成的配置",
        "flags": ["ci", "ci_init", "severity_threshold"],
        "help_group": "D28 CI/CD 集成",
    },
    {
        "id": "wiki",
        "name": "漏洞知识库生成（--wiki）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_plugin_sdk_ci_wiki.py 单测",
        "note": "",
        "flags": ["wiki", "wiki_output"],
        "help_group": "D29 漏洞知识库",
    },
    {
        "id": "logic-scan",
        "name": "业务逻辑检测（竞争条件 / 越权流）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_oast_logic_cve_siem.py 单测",
        "note": "需要业务端点清单（--logic-endpoints），CI 无真实业务目标",
        "flags": ["logic_scan", "logic_endpoints"],
        "help_group": "D31 业务逻辑检测",
    },
    {
        "id": "cve-sync",
        "name": "CVE 同步 / 离线库查询",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_cve_offline_cnvd.py 单测；离线库 42 条 / 30 个组件 / 11 条含别名（v2.1 #111）",
        "note": "数据新鲜度与别名覆盖率是主要短板，不是代码路径",
        "flags": ["cve_sync", "cve_id", "cve_offline"],
        "help_group": "D32 CVE 同步",
    },
    {
        "id": "async-engine",
        "name": "异步批量引擎（--async）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_async_distributed.py 单测",
        "note": "仅 -f 批量模式生效；CI 未对多目标批量跑端到端",
        "flags": ["async_mode", "async_workers"],
        "help_group": "D34 异步引擎",
    },
    {
        "id": "component-detect",
        "name": "组件版本检测（fastjson / Spring / Shiro / Nacos / Log4j）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_component_detect.py 单测；综合扫描会调用，但无独立端到端断言",
        "note": "指纹判定的准确率直接决定 CVE 匹配质量，值得后续单独立靶场",
        "flags": ["components"],
    },
    {
        "id": "siem-export",
        "name": "SIEM 导出（CEF / syslog）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "仅有单测（格式组装），从未对真实 syslog/SIEM 端点投递过",
        "note": "v2.1 只标弃用与实验性，行为不变；v3.0 删除",
        "flags": ["siem_export", "siem_output", "siem_syslog", "siem_protocol"],
        "help_group": "D33 SIEM 集成",
        "deprecated": "3.0",
    },
    {
        "id": "unknown-rescan",
        "name": "UNKNOWN 复扫闭环（--retry-unknown）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_retry_unknown.py 单测；真实靶场「匿名→认证复扫」端到端演示尚未进入 CI",
        "note": "只重跑 actionability=auto 的 UNKNOWN；brute_blocked 等人工项不进入自动复扫集合；可配合复扫规划器按步骤执行",
        "flags": ["retry_unknown"],
    },
    {
        "id": "rescan-planner",
        "name": "UNKNOWN 复扫规划器（--ai-rescan-plan / --retry-unknown --with-ai-plan / Web API）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_rescan_planner.py + tests/test_ai_planner.py + tests/test_rescan_plan_api.py 单测与本地回环假 LLM；scripts/check_rescan_plan_e2e.py 起真实 uvicorn + 真实 SQLite 端到端（CI 内跑种子用例，真实靶场产出的报告在本地实跑、未进 CI）；桌面端展示有单测覆盖",
        "note": "规则排序为权威（预期收益降序→补齐成本升序）；AI 仅补说明、不改顺序/插件/参数，关闭或失败回退确定性计划；只出计划不自动执行，不自动添加凭据或绕过参数",
        "flags": ["ai_rescan_plan", "with_ai_plan", "plan_step"],
    },
    {
        "id": "distributed",
        "name": "分布式扫描（Redis Master-Worker）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_async_distributed.py / test_distributed_cli_wiring.py / test_distributed_recovery.py 单测；无真实 Redis 集群端到端",
        "note": "v2.1 只标弃用与实验性，行为不变；v3.0 删除",
        "flags": ["distributed", "redis_url", "worker_max_tasks", "distributed_timeout"],
        "help_group": "D36 分布式扫描",
        "deprecated": "3.0",
    },
    {
        "id": "mcp-server-readonly",
        "name": "MCP Server 只读工具（stdio：列插件/能力、列任务与报告、读结果与报告结论、生成复扫计划）",
        "level": LEVEL_VERIFIED,
        "evidence": "CI `MCP E2E Gate`（真实 MCP 客户端经 stdio 完成 initialize 握手 → tools/list → 逐个调用只读工具；结论与直接调用引擎逐项一致）",
        "note": "判定与排序来自引擎（core/report.py、lib/rescan_planner.py），助手改不了判定；需 pip install 'ruoyi-scan[mcp]'（可选依赖，不进核心依赖清单）",
        "flags": ["mcp"],
        "help_group": "E10 MCP Server（只读工具）",
    },
    {
        "id": "mcp-scan-tool",
        "name": "MCP 发起扫描工具（submit_scan）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_mcp_tools.py 单测 + scripts/check_mcp_e2e.py 的两种拒绝路径（未开启 / 目标不在白名单）；写路径（真正发起扫描）暂无端到端证据",
        "note": "默认关闭：需 --mcp-allow-scan 显式开启，且目标必须在 --mcp-allow-target 白名单内；不接收任何凭据",
        "flags": ["mcp_allow_scan", "mcp_allow_target"],
        "help_group": "E11 MCP 发起扫描",
    },
    {
        "id": "agent-assistant",
        "name": "内置 Agent 枚依助手（自然语言只读查询：查现状 / 看结果 / 出计划 / 解释与修复）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_agent_guard.py、tests/test_agent_gate.py、tests/test_agent_runtime.py、tests/test_agent_api.py、tests/test_agent_cli.py 单测 + scripts/check_agent_e2e.py 本地回环假 LLM 端到端（真实 uvicorn + 真实 SQLite：只读工具调用 / 与引擎一致 / 未启用零输出）",
        "note": "可选增强：需 AI 已启用且已配置（--ai-setup）；未启用/未配置时不加载 lib.ai_*、不发请求，桌面端显示「未启用（可选）」；与 MCP 共用 lib/mcp_tools 工具层，判定权在引擎；不暴露插件管理、定时任务、AI 模式切换、工厂草稿晋升、任意文件/shell、凭据或任何改写判定的入口；取消扫描需独立开关 --agent-allow-cancel（默认关闭，只作用于白名单内目标）",
        "flags": ["agent"],
        "help_group": "E12 枚依助手（内置 Agent）",
    },
    {
        "id": "agent-scan-tool",
        "name": "内置 Agent 发起扫描（submit_scan：闸门 + 授权提醒 + 用户确认）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_agent_runtime.py、tests/test_agent_api.py 覆盖默认关闭拒绝 / 白名单外拒绝 / 授权提醒逐字三处 / 用户确认前不发起；scripts/check_agent_e2e.py 端到端验证确认前后任务数变化",
        "note": "默认关闭：需 --agent-allow-scan 显式开启且目标在 --agent-allow-target 白名单（与 MCP 的 --mcp-* 配置各管各的）；闸门顺序不可跳过：Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 submit_scan；授权提醒逐字使用定稿文案",
        "flags": ["agent_allow_scan", "agent_allow_target"],
        "help_group": "E13 枚依助手发起扫描",
    },
    {
        "id": "mcp-cancel-tool",
        "name": "MCP 取消扫描工具（cancel_scan：独立授权 + 目标白名单范围）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "scripts/check_mcp_e2e.py 的取消阶段（真实 MCP 客户端：默认工具表不含取消工具 / 直接调用被拒 cancel_disabled / 开启后白名单外拒绝 cancel_target_not_allowed / 白名单内终态任务幂等返回）+ tests/test_agent_cancel_authorization.py 单测；真正取消一个运行中任务的写路径暂无端到端证据",
        "note": "独立授权：需 --mcp-allow-cancel 显式开启，与 --mcp-allow-scan 互相独立（能发起扫描不等于能取消，能取消也不等于能取消白名单外的任务）；只作用于目标在 --mcp-allow-target 白名单内的任务；拒绝时给明确错误码（cancel_disabled / cancel_target_not_allowed / task_not_found / cancel_unavailable）且任务状态不变",
        "flags": ["mcp_allow_cancel"],
        "help_group": "E11b MCP 取消扫描",
    },
    {
        "id": "agent-cancel-tool",
        "name": "内置 Agent 取消扫描（cancel_scan：独立授权 + 目标白名单范围）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_agent_cancel_authorization.py 单测（默认关闭拒绝 / 白名单外拒绝 / 缺任务 ID 追问 / 与发起扫描权限互不影响 / 模型工具集不含取消工具）",
        "note": "独立授权：需 --agent-allow-cancel 显式开启，与 --agent-allow-scan 互相独立；只作用于目标在 --agent-allow-target 白名单内的任务；取消由用户明示发起（模型工具集仍只读，提示词注入无法凭空取消任务）；被拒绝时如实说明并保持任务状态不变",
        "flags": ["agent_allow_cancel"],
        "help_group": "E13b 枚依助手取消扫描",
    },
    {
        "id": "ai-provider-setup",
        "name": "桌面端 AI 供应商配置（一键开启枚依助手：厂商列表 / 自定义供应商 / API Key 落本机密钥文件）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "desktop/tests/AiProviderSetup.test.tsx（vitest）+ tests/test_ai_provider_catalog.py、tests/test_ai_config_api_route.py（pytest）；真实厂商端点的端到端调用暂无 CI 常驻证据",
        "note": "可选增强：Key 只由桌面端本地写入 ~/.ruoyi-scan/ai.key（0600），不经过 HTTP 请求体、不写 localStorage；引擎侧接口只登记密钥文件引用（递归拒绝 api_key/token 等字段）；厂商清单唯一事实源是 config/ai_providers.py，与引擎真实支持的协议一一对应；开启枚依助手 ≠ 允许它发起扫描（--agent-allow-scan / --agent-allow-target 仍默认关闭）",
        "flags": ["ai_providers"],
        "help_group": "E14 AI 供应商清单",
    },
    {
        "id": "anthropic-api-format",
        "name": "Anthropic Messages 协议接入（/v1/messages，含智谱/Kimi/MiniMax/Z.ai 的 Anthropic 兼容端点）",
        "level": LEVEL_EXPERIMENTAL,
        "evidence": "tests/test_ai_gateway_anthropic.py 单测（请求形状 / 响应解析 / tool_use→OpenAI 形状 / 端点路径回退）+ tests/test_ai_provider_catalog.py；真实厂商联调暂无 CI 常驻证据",
        "note": "仅在配置里显式写 api_format=anthropic 时启用；引擎内部把响应收敛成 OpenAI 形状的 tool_calls，内置 Agent 不感知协议差异；引擎未实现的协议（如 Ollama 原生 /api/chat）不出现在供应商清单里",
        "flags": ["ai_setup"],
        "help_group": "E14 AI 供应商清单",
    },
]


def by_id(capability_id: str) -> Dict[str, Any]:
    for cap in CAPABILITIES:
        if cap["id"] == capability_id:
            return cap
    raise KeyError(capability_id)


def counts() -> Dict[str, int]:
    out = {LEVEL_VERIFIED: 0, LEVEL_EXPERIMENTAL: 0, LEVEL_CODE_ONLY: 0}
    for cap in CAPABILITIES:
        out[cap["level"]] += 1
    return out
