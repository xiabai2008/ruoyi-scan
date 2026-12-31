// 由 scripts/export_capability_levels.py 从 config/capability_levels.py 生成，禁止手改。
// 设置页只展示「级别 + 名称 + 备注」，完整证据见 docs/capability-levels.md。

export type CapabilityLevel = "verified" | "experimental" | "code-only";

export const CAPABILITY_LEVEL_LABEL: Record<CapabilityLevel, string> = {
  verified: "已验证",
  experimental: "实验性",
  "code-only": "仅代码",
};

export const CAPABILITY_LEVEL_RULE: Record<CapabilityLevel, string> = {
  verified: "有 CI 常驻的端到端证据",
  experimental: "只有单元测试，或需外部服务/凭证/可选依赖",
  "code-only": "仓库内无任何自动化测试引用",
};

export type Capability = {
  id: string;
  name: string;
  level: CapabilityLevel;
  deprecatedVersion?: string;
  note: string;
};

export const CAPABILITIES: Capability[] = [
  { id: "scan-core", name: "扫描引擎（综合 / 目录 / 漏洞 / 批量模式 + 63 插件）", level: "verified", note: "插件级别的验证深度见 docs/verification-matrix.md（L1/L2/L3）" },
  { id: "report-core", name: "报告 HTML / JSON / CSV", level: "verified", note: "" },
  { id: "report-office", name: "报告 PDF / Word / Excel", level: "verified", note: "依赖 reportlab / python-docx / openpyxl（[report] extra），未装时显式降级" },
  { id: "report-sarif", name: "SARIF 导出", level: "verified", note: "schema 随仓库分发于 schemas/sarif-schema-2.1.0.json；校验脚本 scripts/check_sarif_schema.py" },
  { id: "evidence-v2", name: "结构化证据 v2 与覆盖度报告块", level: "verified", note: "additive 字段；--report-schema=v1 可省略新键；摘要只存 sha256，不含凭据" },
  { id: "coverage-metrics", name: "判定覆盖率（有效判定率 / coverage 块）", level: "verified", note: "effective_rate = (CONFIRMED+SAFE) / 候选判定项（GT 可判定、插件实际加载）；GT v1.2 见 docs/verdict_experiment_v2.5.md" },
  { id: "web-api", name: "Web API 服务（FastAPI + WebSocket + 任务编排）", level: "verified", note: "桌面端即消费者的真实用法" },
  { id: "desktop", name: "桌面端（React + Tauri）", level: "verified", note: "" },
  { id: "waf-bypass", name: "WAF 绕过（策略库 / 引擎 / 成功率统计）", level: "verified", note: "" },
  { id: "adversarial-transport", name: "对抗型传输层（指纹伪装 / 隐身浏览器）", level: "experimental", note: "需 pip install 'ruoyi-scan[adversarial]'（拉 playwright/patchright，约 150MB+），刻意不并入 all" },
  { id: "nuclei-templates", name: "nuclei 模板包", level: "verified", note: "nuclei 二进制版本在 CI 内 pin 并校验 SHA256" },
  { id: "oast", name: "OAST 带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE）", level: "verified", note: "回调服务与扫描器同进程，属真实协议交互，非 mock" },
  { id: "auth-scan", name: "认证扫描（--auth-login / --auth-surface / 越权矩阵）", level: "verified", note: "--auth > --auth-file > --auth-login 优先级固定；SessionHealth 在分组边界心跳，重登走隔离会话" },
  { id: "chain-engine", name: "利用链引擎（3 条链 / DAG 编排）", level: "experimental", note: "CI 未对靶场跑过 --chain 端到端" },
  { id: "exploit", name: "真实利用验证（Spring4Shell --exploit）", level: "experimental", note: "默认关闭；非回环/内网目标自动拒绝；会写入一个无害 JSP" },
  { id: "recon", name: "信息收集（主动爬虫 / 被动代理 / 子域名 / JS 端点提取）", level: "experimental", note: "爬虫与 JS 提取的结果会影响攻击面盘点，但没有对靶场的端到端断言" },
  { id: "scan-templates", name: "扫描模板（--template / --template-list）", level: "experimental", note: "" },
  { id: "yaml-config", name: "YAML 配置合并", level: "experimental", note: "优先级链（CLI > 模板 > YAML > 默认）有测试，但无端到端场景" },
  { id: "report-diff", name: "差异对比 / 基线保存", level: "verified", note: "指纹按 name+非易变 URL；仅 CONFIRMED 参与差异（SAFE/UNKNOWN 不计入）" },
  { id: "remediation", name: "整改复测（--remediation）", level: "verified", note: "复测需对同一目标先后扫两次（基线→整改后）；输出 remediation.json 与 docx（未装 python-docx 时仅 JSON）" },
  { id: "notify", name: "扫描完成通知集成", level: "verified", note: "Webhook 默认拒绝 localhost/内网字面量，内网端点需 RUOYI_SCAN_ALLOW_PRIVATE_WEBHOOKS=1 显式放开（CI 对回环接收器显式开启）；邮件需 SMTP_HOST/SMTP_USER/SMTP_PASS 环境变量" },
  { id: "schedule", name: "定时扫描（cron / every）", level: "experimental", note: "未装 apscheduler 时降级为每 5 分钟，UI/API 会提示" },
  { id: "plugin-sdk", name: "插件 SDK（init / check / list / path / export / manifest）", level: "verified", note: "框架接入漏登记会直接卡 CI（v1.6 教训固化）" },
  { id: "plugin-update", name: "插件模板仓库更新（Ed25519 验签）", level: "code-only", note: "强制验签需要 cryptography 与可信公钥，从未端到端跑通" },
  { id: "self-update", name: "在线更新（--check-update / --self-update）", level: "code-only", note: "依赖 GitHub Release 清单与 pip/单文件 exe 分支，未验证" },
  { id: "ai-generate", name: "AI 插件生成 / 生成即验证", level: "experimental", note: "需 LLM API Key（RUOYI_AI_API_KEY）；真实模型输出质量未评估" },
  { id: "ai-triage", name: "AI 降噪（UNKNOWN 分流 v2：7 类标签 + 证据引用）", level: "verified", note: "可选增强：原因码确定性映射优先，仅 evidence_insufficient 组调用 LLM 细分；未配置/失败静默回退规则；不写三态判定" },
  { id: "ai-report", name: "AI 报告解读（v2 事实包 + 引用校验 + 增强导出）", level: "experimental", note: "可选增强；未配置时规则/模板回退并输出 report.ai.json(not_configured)；增强版独立文件不覆盖基础报告；真实模型质量待 nightly 评测" },
  { id: "ai-optional", name: "AI 可选开关与底座（--ai-setup / --ai-status / --ai-doctor / 侧车信封）", level: "experimental", note: "可选增强：零配置默认关闭且零输出；未启用时为规则/模板模式；--ai-disabled/RUOYI_AI_DISABLED=1 强制关闭" },
  { id: "ci-integration", name: "CI/CD 集成（--ci / --ci-init）", level: "experimental", note: "未在真实流水线里跑过生成的配置" },
  { id: "wiki", name: "漏洞知识库生成（--wiki）", level: "experimental", note: "" },
  { id: "logic-scan", name: "业务逻辑检测（竞争条件 / 越权流）", level: "experimental", note: "需要业务端点清单（--logic-endpoints），CI 无真实业务目标" },
  { id: "cve-sync", name: "CVE 同步 / 离线库查询", level: "experimental", note: "数据新鲜度与别名覆盖率是主要短板，不是代码路径" },
  { id: "async-engine", name: "异步批量引擎（--async）", level: "experimental", note: "仅 -f 批量模式生效；CI 未对多目标批量跑端到端" },
  { id: "component-detect", name: "组件版本检测（fastjson / Spring / Shiro / Nacos / Log4j）", level: "experimental", note: "指纹判定的准确率直接决定 CVE 匹配质量，值得后续单独立靶场" },
  { id: "siem-export", name: "SIEM 导出（CEF / syslog）", level: "experimental", deprecatedVersion: "3.0", note: "v2.1 只标弃用与实验性，行为不变；v3.0 删除" },
  { id: "unknown-rescan", name: "UNKNOWN 复扫闭环（--retry-unknown）", level: "experimental", note: "只重跑 actionability=auto 的 UNKNOWN；brute_blocked 等人工项不进入自动复扫集合；可配合复扫规划器按步骤执行" },
  { id: "rescan-planner", name: "UNKNOWN 复扫规划器（--ai-rescan-plan / --retry-unknown --with-ai-plan / Web API）", level: "experimental", note: "规则排序为权威（预期收益降序→补齐成本升序）；AI 仅补说明、不改顺序/插件/参数，关闭或失败回退确定性计划；只出计划不自动执行，不自动添加凭据或绕过参数" },
  { id: "distributed", name: "分布式扫描（Redis Master-Worker）", level: "experimental", deprecatedVersion: "3.0", note: "v2.1 只标弃用与实验性，行为不变；v3.0 删除" },
  { id: "mcp-server-readonly", name: "MCP Server 只读工具（stdio：列插件/能力、列任务与报告、读结果与报告结论、生成复扫计划）", level: "verified", note: "判定与排序来自引擎（core/report.py、lib/rescan_planner.py），助手改不了判定；需 pip install 'ruoyi-scan[mcp]'（可选依赖，不进核心依赖清单）" },
  { id: "mcp-scan-tool", name: "MCP 发起扫描工具（submit_scan）", level: "experimental", note: "默认关闭：需 --mcp-allow-scan 显式开启，且目标必须在 --mcp-allow-target 白名单内；不接收任何凭据" },
  { id: "agent-assistant", name: "内置 Agent 枚依助手（自然语言只读查询：查现状 / 看结果 / 出计划 / 解释与修复）", level: "experimental", note: "可选增强：需 AI 已启用且已配置（--ai-setup）；未启用/未配置时不加载 lib.ai_*、不发请求，桌面端显示「未启用（可选）」；与 MCP 共用 lib/mcp_tools 工具层，判定权在引擎；不暴露插件管理、定时任务、AI 模式切换、工厂草稿晋升、任意文件/shell、凭据或任何改写判定的入口；取消扫描需独立开关 --agent-allow-cancel（默认关闭，只作用于白名单内目标）" },
  { id: "agent-scan-tool", name: "内置 Agent 发起扫描（submit_scan：闸门 + 授权提醒 + 用户确认）", level: "experimental", note: "默认关闭：需 --agent-allow-scan 显式开启且目标在 --agent-allow-target 白名单（与 MCP 的 --mcp-* 配置各管各的）；闸门顺序不可跳过：Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 submit_scan；授权提醒逐字使用定稿文案" },
  { id: "mcp-cancel-tool", name: "MCP 取消扫描工具（cancel_scan：独立授权 + 目标白名单范围）", level: "experimental", note: "独立授权：需 --mcp-allow-cancel 显式开启，与 --mcp-allow-scan 互相独立（能发起扫描不等于能取消，能取消也不等于能取消白名单外的任务）；只作用于目标在 --mcp-allow-target 白名单内的任务；拒绝时给明确错误码（cancel_disabled / cancel_target_not_allowed / task_not_found / cancel_unavailable）且任务状态不变" },
  { id: "agent-cancel-tool", name: "内置 Agent 取消扫描（cancel_scan：独立授权 + 目标白名单范围）", level: "experimental", note: "独立授权：需 --agent-allow-cancel 显式开启，与 --agent-allow-scan 互相独立；只作用于目标在 --agent-allow-target 白名单内的任务；取消由用户明示发起（模型工具集仍只读，提示词注入无法凭空取消任务）；被拒绝时如实说明并保持任务状态不变" },
  { id: "ai-provider-setup", name: "桌面端 AI 供应商配置（一键开启枚依助手：厂商列表 / 自定义供应商 / API Key 落本机密钥文件）", level: "experimental", note: "可选增强：Key 只由桌面端本地写入 ~/.ruoyi-scan/ai.key（0600），不经过 HTTP 请求体、不写 localStorage；引擎侧接口只登记密钥文件引用（递归拒绝 api_key/token 等字段）；厂商清单唯一事实源是 config/ai_providers.py，与引擎真实支持的协议一一对应；开启枚依助手 ≠ 允许它发起扫描（--agent-allow-scan / --agent-allow-target 仍默认关闭）" },
  { id: "anthropic-api-format", name: "Anthropic Messages 协议接入（/v1/messages，含智谱/Kimi/MiniMax/Z.ai 的 Anthropic 兼容端点）", level: "experimental", note: "仅在配置里显式写 api_format=anthropic 时启用；引擎内部把响应收敛成 OpenAI 形状的 tool_calls，内置 Agent 不感知协议差异；引擎未实现的协议（如 Ollama 原生 /api/chat）不出现在供应商清单里" },
];

export const CAPABILITY_COUNTS: Record<CapabilityLevel, number> = {
  verified: 18,
  experimental: 27,
  "code-only": 2,
};
