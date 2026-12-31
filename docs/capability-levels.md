# 非插件能力分级（v2.1）

> 本文件由 `scripts/export_capability_levels.py` 从 `config/capability_levels.py` 生成，禁止手改。
> 同一份事实源也决定 `--help` 的标记与桌面端设置页的能力清单，三处由 CI 门禁绑定。

## 为什么分级

v2.0 之后，可信度短板不在插件数量，而在「非插件能力的证据强度从未被声明」。
插件有 `docs/verification-matrix.md` 的 L1/L2/L3，非插件能力此前什么都没有：
用户看不出「通知集成」和「Web API」的可信度差别。

**分级不是质量评级，是证据强度声明。升级靠补证据，不靠补文档。**

## 三级标准

| 级别 | 判定标准 | 能力数 |
|---|---|---:|
| 已验证 | 有 CI 常驻的端到端证据（真实靶场对拍 / 真实协议交互 / 专用 job） | 18 |
| 实验性 | 只有单元测试（外部依赖被 mock），或需外部服务/凭证/可选依赖，默认关闭 | 27 |
| 仅代码 | 仓库内无任何自动化测试引用，只有实现与入口 | 2 |

## 能力清单

| 能力 | 级别 | 证据 | 说明 | CLI |
|---|---|---|---|---|
| 扫描引擎（综合 / 目录 / 漏洞 / 批量模式 + 63 插件） | 已验证 | CI `Signature Labs E2E` + nightly `lab/run_acceptance.py`（vuln 漏报门禁 / safe 误报门禁） | 插件级别的验证深度见 docs/verification-matrix.md（L1/L2/L3） | — |
| 报告 HTML / JSON / CSV | 已验证 | CI `D8 Report Formats`（7 格式冒烟）+ tests/test_cli_reports.py | — | — |
| 报告 PDF / Word / Excel | 已验证 | CI `D8 Report Formats`（render_all formats=all → 7 文件）+ 三个格式单测 | 依赖 reportlab / python-docx / openpyxl（[report] extra），未装时显式降级 | — |
| SARIF 导出 | 已验证 | CI `SARIF Schema Gate (official 2.1.0)`：真实靶场扫描 → OASIS SARIF 2.1.0 官方 schema 校验 + 跨运行指纹公式不变 | schema 随仓库分发于 schemas/sarif-schema-2.1.0.json；校验脚本 scripts/check_sarif_schema.py | — |
| 结构化证据 v2 与覆盖度报告块 | 已验证 | CI `Plugin Contract Gate (evidence_v2 + coverage)`：真实靶场报告契约（CONFIRMED/SAFE 缺 evidence_v2 即失败）+ tests/test_evidence_*.py | additive 字段；--report-schema=v1 可省略新键；摘要只存 sha256，不含凭据 | `--report-schema SCHEMA` |
| 判定覆盖率（有效判定率 / coverage 块） | 已验证 | CI `GT v1.2 Gate (effective rate / G3 / Wilson)`：30 站复跑（anon 85.84% / primary 90.56% / auth 90.91%）+ 口径与 Wilson 区间校验；CI `Plugin Contract Gate` 报告 coverage 可复算 | effective_rate = (CONFIRMED+SAFE) / 候选判定项（GT 可判定、插件实际加载）；GT v1.2 见 docs/verdict_experiment_v2.5.md | — |
| Web API 服务（FastAPI + WebSocket + 任务编排） | 已验证 | CI `D9 Web API`（orchestrator + API + WebSocket + 报告下载） | 桌面端即消费者的真实用法 | `--serve` |
| 桌面端（React + Tauri） | 已验证 | CI `Desktop Lint`（vitest 157 用例）+ `Desktop UI Smoke`（CDP 真点击 + 控制台错误即失败） | — | — |
| WAF 绕过（策略库 / 引擎 / 成功率统计） | 已验证 | CI `D7 WAF Bypass`（tamper + bypass + origin + engine + acceptance + stats 全量） | — | `--bypass-waf <bypass-waf>` |
| 对抗型传输层（指纹伪装 / 隐身浏览器） | 实验性<br>[实验性] | 仅 tests/test_auth_endpoint.py 中的可达性断言；无真实 CF/JS 挑战对拍 | 需 pip install 'ruoyi-scan[adversarial]'（拉 playwright/patchright，约 150MB+），刻意不并入 all | `--adversarial-transport` |
| nuclei 模板包 | 已验证 | CI `Nuclei Template Pack`（模板校验 + vuln 模式 ≥3 命中 + safe 模式 0 误报） | nuclei 二进制版本在 CI 内 pin 并校验 SHA256 | `--nuclei DIR/FILE`<br>`--nuclei-tags a,b`<br>`--nuclei-severity high,medium` |
| OAST 带外验证（Log4j JNDI / 盲 SSRF / 盲 XXE） | 已验证 | tests/test_oast_scan.py 用进程内真实 HTTP/TCP 回调对拍：有回调=CONFIRMED、无回调=UNKNOWN | 回调服务与扫描器同进程，属真实协议交互，非 mock | `--oast`<br>`--oast-server` |
| 认证扫描（--auth-login / --auth-surface / 越权矩阵） | 已验证 | CI `Auth E2E (real login chain + low-priv)`：签名靶场真实登录链（admin:admin123）+ 低权账号（user:user123），--auth-surface 越权矩阵与 requires_auth 插件确定率断言；`desktop-release` 归档校验 ddddocr 默认模型（冻结引擎/CLI exe 可 OCR 登录） | --auth > --auth-file > --auth-login 优先级固定；SessionHealth 在分组边界心跳，重登走隔离会话 | `--auth TYPE=VALUE`<br>`--auth-file PATH`<br>`--auth-login USER:PASS`<br>`--auth-surface`<br>`--surface-account USER:PASS`<br>`--surface-profile FILE` |
| 利用链引擎（3 条链 / DAG 编排） | 实验性<br>[实验性] | tests/test_chain*.py 覆盖注册表与引擎；3 条链的步骤类只有 L1 签名靶场验证 | CI 未对靶场跑过 --chain 端到端 | `--chain NAME`<br>`--chain-list` |
| 真实利用验证（Spring4Shell --exploit） | 实验性<br>[实验性] | 仅 tests/test_spring4shell_exploit.py 单测 | 默认关闭；非回环/内网目标自动拒绝；会写入一个无害 JSP | `--exploit` |
| 信息收集（主动爬虫 / 被动代理 / 子域名 / JS 端点提取） | 实验性<br>[实验性] | 仅有单测（被动模式只断言 run_passive_mode 可调用，未跑真实代理流量） | 爬虫与 JS 提取的结果会影响攻击面盘点，但没有对靶场的端到端断言 | `--crawl`<br>`--passive`<br>`--subdomain`<br>`--js-extract` |
| 扫描模板（--template / --template-list） | 实验性<br>[实验性] | tests/test_scan_profiles_config.py 单测 | — | `--template <template>`<br>`--template-list` |
| YAML 配置合并 | 实验性<br>[实验性] | tests/test_scan_profiles_config.py 单测；需 [yaml] extra | 优先级链（CLI > 模板 > YAML > 默认）有测试，但无端到端场景 | `--config PATH` |
| 差异对比 / 基线保存 | 已验证 | CI `Workflow E2E Gate (diff / remediation / notify)`：真实签名靶场两次扫描（vuln→safe）用 --save-baseline / --diff / --diff-only 产出 diff_report.json+html，断言 fixed=基线 CONFIRMED / new=0 / persisted=0 | 指纹按 name+非易变 URL；仅 CONFIRMED 参与差异（SAFE/UNKNOWN 不计入） | `--diff OLD_REPORT`<br>`--diff-only ('OLD', 'NEW')`<br>`--save-baseline` |
| 整改复测（--remediation） | 已验证 | CI `Workflow E2E Gate (diff / remediation / notify)`：真实签名靶场基线（vuln）→ 同端口整改复测（safe），断言 remediation.json closed=基线 CONFIRMED/open=0/new=0/整改率 100% 并生成 remediation.docx | 复测需对同一目标先后扫两次（基线→整改后）；输出 remediation.json 与 docx（未装 python-docx 时仅 JSON） | `--remediation BASELINE_JSON` |
| 扫描完成通知集成 | 已验证 | CI `Workflow E2E Gate (diff / remediation / notify)`：真实扫描触发本地回环 webhook/钉钉/企业微信/飞书 HTTP 接收器 + 本地 STARTTLS/AUTH SMTP，5 渠道均真实投递并校验消息内容/收件人/认证用户 | Webhook 默认拒绝 localhost/内网字面量，内网端点需 RUOYI_SCAN_ALLOW_PRIVATE_WEBHOOKS=1 显式放开（CI 对回环接收器显式开启）；邮件需 SMTP_HOST/SMTP_USER/SMTP_PASS 环境变量 | `--notify TYPE=TARGET` |
| 定时扫描（cron / every） | 实验性<br>[实验性] | tests/test_schedule_api.py 覆盖 API 与表达式解析；CI 未真的等一次定时触发 | 未装 apscheduler 时降级为每 5 分钟，UI/API 会提示 | `--schedule CRON`<br>`--schedule-target URL` |
| 插件 SDK（init / check / list / path / export / manifest） | 已验证 | CI `插件清单与插件源码一致`、`框架注册完整性`、`SSOT` 三道门禁 + tests/test_plugin_sdk_ci_wiki.py | 框架接入漏登记会直接卡 CI（v1.6 教训固化） | `--plugin-init NAME`<br>`--plugin-check PATH`<br>`--plugin-list`<br>`--plugin-path DIR/FILE`<br>`--plugin-export DIR` |
| 插件模板仓库更新（Ed25519 验签） | 仅代码<br>[仅代码] | 仓库内无任何测试引用 --plugin-update / verify_signature | 强制验签需要 cryptography 与可信公钥，从未端到端跑通 | `--plugin-update URL` |
| 在线更新（--check-update / --self-update） | 仅代码<br>[仅代码] | 仓库内无任何测试引用 update 流程 | 依赖 GitHub Release 清单与 pip/单文件 exe 分支，未验证 | `--check-update`<br>`--self-update`<br>`--update-url URL` |
| AI 插件生成 / 生成即验证 | 实验性<br>[实验性] | tests/test_ai_g3.py 用 mock LLM 覆盖生成、重试与验证分支 | 需 LLM API Key（RUOYI_AI_API_KEY）；真实模型输出质量未评估 | `--ai DESC`<br>`--ai-validate PLUGIN.py`<br>`--ai-name NAME`<br>`--ai-model MODEL`<br>`--ai-retries <ai-retries>` |
| AI 降噪（UNKNOWN 分流 v2：7 类标签 + 证据引用） | 已验证 | tests/test_ai_triage_v2.py + tests/test_ai_artifacts.py + scripts/eval_ai.py --suite triage --mock --check + CI ai-contract-gate（127.0.0.1 假 LLM E2E） | 可选增强：原因码确定性映射优先，仅 evidence_insufficient 组调用 LLM 细分；未配置/失败静默回退规则；不写三态判定 | `--ai-triage` |
| AI 报告解读（v2 事实包 + 引用校验 + 增强导出） | 实验性<br>[实验性] | tests/test_ai_report_v2.py + tests/test_ai_report.py + scripts/eval_ai.py --suite report --mock --check + CI ai-contract-gate | 可选增强；未配置时规则/模板回退并输出 report.ai.json(not_configured)；增强版独立文件不覆盖基础报告；真实模型质量待 nightly 评测 | `--ai-report zh|en`<br>`--ai-embed` |
| AI 可选开关与底座（--ai-setup / --ai-status / --ai-doctor / 侧车信封） | 实验性<br>[实验性] | tests/test_ai_config.py、test_ai_gateway.py、test_ai_guard.py、test_ai_artifacts.py、test_ai_zero_config.py、test_ai_setup.py 全 mock/本地回环 | 可选增强：零配置默认关闭且零输出；未启用时为规则/模板模式；--ai-disabled/RUOYI_AI_DISABLED=1 强制关闭 | `--ai-setup`<br>`--ai-status`<br>`--ai-doctor`<br>`--ai-config PATH`<br>`--ai-provider-profile PROFILE`<br>`--ai-data-level LEVEL`<br>`--ai-budget-tokens N`<br>`--ai-max-calls N`<br>`--ai-timeout SEC`<br>`--ai-cache-dir DIR`<br>`--ai-audit-log PATH`<br>`--ai-base-url URL`<br>`--ai-disabled`<br>`--ai-verbose`<br>`--ai-strict`<br>`--ai-embed`<br>`--preset NAME`<br>`--non-interactive`<br>`--from-env`<br>`--disable` |
| CI/CD 集成（--ci / --ci-init） | 实验性<br>[实验性] | tests/test_plugin_sdk_ci_wiki.py 单测覆盖配置模板生成 | 未在真实流水线里跑过生成的配置 | `--ci`<br>`--ci-init PLATFORM`<br>`--severity-threshold <severity-threshold>` |
| 漏洞知识库生成（--wiki） | 实验性<br>[实验性] | tests/test_plugin_sdk_ci_wiki.py 单测 | — | `--wiki`<br>`--wiki-output PATH` |
| 业务逻辑检测（竞争条件 / 越权流） | 实验性<br>[实验性] | tests/test_oast_logic_cve_siem.py 单测 | 需要业务端点清单（--logic-endpoints），CI 无真实业务目标 | `--logic-scan`<br>`--logic-endpoints FILE` |
| CVE 同步 / 离线库查询 | 实验性<br>[实验性] | tests/test_cve_offline_cnvd.py 单测；离线库 42 条 / 30 个组件 / 11 条含别名（v2.1 #111） | 数据新鲜度与别名覆盖率是主要短板，不是代码路径 | `--cve-sync`<br>`--cve-id CVE-ID`<br>`--cve-offline COMPONENT` |
| 异步批量引擎（--async） | 实验性<br>[实验性] | tests/test_async_distributed.py 单测 | 仅 -f 批量模式生效；CI 未对多目标批量跑端到端 | `--async`<br>`--async-workers <async-workers>` |
| 组件版本检测（fastjson / Spring / Shiro / Nacos / Log4j） | 实验性<br>[实验性] | tests/test_component_detect.py 单测；综合扫描会调用，但无独立端到端断言 | 指纹判定的准确率直接决定 CVE 匹配质量，值得后续单独立靶场 | `--components` |
| SIEM 导出（CEF / syslog） | 实验性<br>[实验性] [已弃用 v3.0] | 仅有单测（格式组装），从未对真实 syslog/SIEM 端点投递过 | v2.1 只标弃用与实验性，行为不变；v3.0 删除 | `--siem-export FORMAT`<br>`--siem-output PATH`<br>`--siem-syslog HOST[:PORT]`<br>`--siem-protocol <siem-protocol>` |
| UNKNOWN 复扫闭环（--retry-unknown） | 实验性<br>[实验性] | tests/test_retry_unknown.py 单测；真实靶场「匿名→认证复扫」端到端演示尚未进入 CI | 只重跑 actionability=auto 的 UNKNOWN；brute_blocked 等人工项不进入自动复扫集合；可配合复扫规划器按步骤执行 | `--retry-unknown REPORT_JSON|TASK_ID` |
| UNKNOWN 复扫规划器（--ai-rescan-plan / --retry-unknown --with-ai-plan / Web API） | 实验性<br>[实验性] | tests/test_rescan_planner.py + tests/test_ai_planner.py + tests/test_rescan_plan_api.py 单测与本地回环假 LLM；scripts/check_rescan_plan_e2e.py 起真实 uvicorn + 真实 SQLite 端到端（CI 内跑种子用例，真实靶场产出的报告在本地实跑、未进 CI）；桌面端展示有单测覆盖 | 规则排序为权威（预期收益降序→补齐成本升序）；AI 仅补说明、不改顺序/插件/参数，关闭或失败回退确定性计划；只出计划不自动执行，不自动添加凭据或绕过参数 | `--ai-rescan-plan REPORT_JSON|TASK_ID`<br>`--with-ai-plan`<br>`--plan-step N|STEP_ID` |
| 分布式扫描（Redis Master-Worker） | 实验性<br>[实验性] [已弃用 v3.0] | tests/test_async_distributed.py / test_distributed_cli_wiring.py / test_distributed_recovery.py 单测；无真实 Redis 集群端到端 | v2.1 只标弃用与实验性，行为不变；v3.0 删除 | `--distributed MODE`<br>`--redis-url <redis-url>`<br>`--worker-max-tasks <worker-max-tasks>`<br>`--distributed-timeout <distributed-timeout>` |
| MCP Server 只读工具（stdio：列插件/能力、列任务与报告、读结果与报告结论、生成复扫计划） | 已验证 | CI `MCP E2E Gate`（真实 MCP 客户端经 stdio 完成 initialize 握手 → tools/list → 逐个调用只读工具；结论与直接调用引擎逐项一致） | 判定与排序来自引擎（core/report.py、lib/rescan_planner.py），助手改不了判定；需 pip install 'ruoyi-scan[mcp]'（可选依赖，不进核心依赖清单） | `--mcp` |
| MCP 发起扫描工具（submit_scan） | 实验性<br>[实验性] | tests/test_mcp_tools.py 单测 + scripts/check_mcp_e2e.py 的两种拒绝路径（未开启 / 目标不在白名单）；写路径（真正发起扫描）暂无端到端证据 | 默认关闭：需 --mcp-allow-scan 显式开启，且目标必须在 --mcp-allow-target 白名单内；不接收任何凭据 | `--mcp-allow-scan`<br>`--mcp-allow-target URL` |
| 内置 Agent 枚依助手（自然语言只读查询：查现状 / 看结果 / 出计划 / 解释与修复） | 实验性<br>[实验性] | tests/test_agent_guard.py、tests/test_agent_gate.py、tests/test_agent_runtime.py、tests/test_agent_api.py、tests/test_agent_cli.py 单测 + scripts/check_agent_e2e.py 本地回环假 LLM 端到端（真实 uvicorn + 真实 SQLite：只读工具调用 / 与引擎一致 / 未启用零输出） | 可选增强：需 AI 已启用且已配置（--ai-setup）；未启用/未配置时不加载 lib.ai_*、不发请求，桌面端显示「未启用（可选）」；与 MCP 共用 lib/mcp_tools 工具层，判定权在引擎；不暴露插件管理、定时任务、AI 模式切换、工厂草稿晋升、任意文件/shell、凭据或任何改写判定的入口；取消扫描需独立开关 --agent-allow-cancel（默认关闭，只作用于白名单内目标） | `--agent` |
| 内置 Agent 发起扫描（submit_scan：闸门 + 授权提醒 + 用户确认） | 实验性<br>[实验性] | tests/test_agent_runtime.py、tests/test_agent_api.py 覆盖默认关闭拒绝 / 白名单外拒绝 / 授权提醒逐字三处 / 用户确认前不发起；scripts/check_agent_e2e.py 端到端验证确认前后任务数变化 | 默认关闭：需 --agent-allow-scan 显式开启且目标在 --agent-allow-target 白名单（与 MCP 的 --mcp-* 配置各管各的）；闸门顺序不可跳过：Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 submit_scan；授权提醒逐字使用定稿文案 | `--agent-allow-scan`<br>`--agent-allow-target URL` |
| MCP 取消扫描工具（cancel_scan：独立授权 + 目标白名单范围） | 实验性<br>[实验性] | scripts/check_mcp_e2e.py 的取消阶段（真实 MCP 客户端：默认工具表不含取消工具 / 直接调用被拒 cancel_disabled / 开启后白名单外拒绝 cancel_target_not_allowed / 白名单内终态任务幂等返回）+ tests/test_agent_cancel_authorization.py 单测；真正取消一个运行中任务的写路径暂无端到端证据 | 独立授权：需 --mcp-allow-cancel 显式开启，与 --mcp-allow-scan 互相独立（能发起扫描不等于能取消，能取消也不等于能取消白名单外的任务）；只作用于目标在 --mcp-allow-target 白名单内的任务；拒绝时给明确错误码（cancel_disabled / cancel_target_not_allowed / task_not_found / cancel_unavailable）且任务状态不变 | `--mcp-allow-cancel` |
| 内置 Agent 取消扫描（cancel_scan：独立授权 + 目标白名单范围） | 实验性<br>[实验性] | tests/test_agent_cancel_authorization.py 单测（默认关闭拒绝 / 白名单外拒绝 / 缺任务 ID 追问 / 与发起扫描权限互不影响 / 模型工具集不含取消工具） | 独立授权：需 --agent-allow-cancel 显式开启，与 --agent-allow-scan 互相独立；只作用于目标在 --agent-allow-target 白名单内的任务；取消由用户明示发起（模型工具集仍只读，提示词注入无法凭空取消任务）；被拒绝时如实说明并保持任务状态不变 | `--agent-allow-cancel` |
| 桌面端 AI 供应商配置（一键开启枚依助手：厂商列表 / 自定义供应商 / API Key 落本机密钥文件） | 实验性<br>[实验性] | desktop/tests/AiProviderSetup.test.tsx（vitest）+ tests/test_ai_provider_catalog.py、tests/test_ai_config_api_route.py（pytest）；真实厂商端点的端到端调用暂无 CI 常驻证据 | 可选增强：Key 只由桌面端本地写入 ~/.ruoyi-scan/ai.key（0600），不经过 HTTP 请求体、不写 localStorage；引擎侧接口只登记密钥文件引用（递归拒绝 api_key/token 等字段）；厂商清单唯一事实源是 config/ai_providers.py，与引擎真实支持的协议一一对应；开启枚依助手 ≠ 允许它发起扫描（--agent-allow-scan / --agent-allow-target 仍默认关闭） | `--ai-providers` |
| Anthropic Messages 协议接入（/v1/messages，含智谱/Kimi/MiniMax/Z.ai 的 Anthropic 兼容端点） | 实验性<br>[实验性] | tests/test_ai_gateway_anthropic.py 单测（请求形状 / 响应解析 / tool_use→OpenAI 形状 / 端点路径回退）+ tests/test_ai_provider_catalog.py；真实厂商联调暂无 CI 常驻证据 | 仅在配置里显式写 api_format=anthropic 时启用；引擎内部把响应收敛成 OpenAI 形状的 tool_calls，内置 Agent 不感知协议差异；引擎未实现的协议（如 Ollama 原生 /api/chat）不出现在供应商清单里 | `--ai-setup` |

## 弃用预告（v3.0）

v2.1 **不删除任何能力，运行时行为不变**。以下能力在 v2.1 标为实验性 + 弃用，v3.0 删除：

- **SIEM 导出（CEF / syslog）**（`siem-export`）：v3.0 删除。v2.1 只标弃用与实验性，行为不变；v3.0 删除
- **分布式扫描（Redis Master-Worker）**（`distributed`）：v3.0 删除。v2.1 只标弃用与实验性，行为不变；v3.0 删除

## 怎么升级一级

| 从 | 到 | 需要的证据 |
|---|---|---|
| 仅代码 | 实验性 | 至少一条单测（外部依赖可 mock） |
| 实验性 | 已验证 | CI 常驻的端到端证据：真实靶场对拍、真实协议交互（非 mock），或专用 CI job |
