# 变更日志

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/) 规范。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

（暂无）

## [2.7.3] - 2027-01-01

### 主题：CLI 与桌面端枚依助手实测问题紧急修复

### Fixed
- **PyPI wheel 与官方 CLI 单文件 exe 漏打包 AI 提示词**：`pyproject.toml` 未把 `prompts/` 纳入包发现与 package-data，
  `tools/cli_build/ruoyi-scan.spec` 的 `datas` 也未包含 `prompts`，导致 pip 安装 2.7.2 或运行 Release 的
  `ruoyi-scan.exe` 时 5 个提示词（agent / triage / report / rescan_plan / preflight）全部缺失，`--agent` 每轮
  固定返回 `prompt_unavailable`，AI 研判/报告/复扫规划提示词静默失效（源码与桌面端 spec 此前正常）。现已补入两处打包配置。
- **覆盖度漏算改名结果并级联触发 Agent 100% 误降级**：`file_upload` 登录态上传确认后把 `ScanResult.name` 改为
  「任意扩展名上传（需登录）」，而 `build_coverage` 只按结果名匹配候选插件名（`任意文件上传`），导致该结果计入
  `results` 与 `risk_distribution` 却漏出 `coverage`（实测 `coverage.by_status.CONFIRMED` 少 1、`executed` 少 1）。
  模型复述工具里的 `coverage.by_status` 数字又被声明护栏判「计数不一致」降级（真实 DeepSeek 实测 4/4 + GUI 1/1 复现）。
  现引擎在结果写入 `extra["source_plugin_name"]`（来源插件注册名），`build_coverage` 优先按它归属（回退 `result.name`）；
  同时 `_collect_facts` 补采工具返回里的 `coverage.by_status`，兼容数据库里已落库的历史报告。
- **声明核验护栏 4 处绕过与同一 ID 重复报错**（v2.7.2 放宽误报时顺带引入，只收紧拦截不放宽）：
  - 含 `demo/sample/example` 等词段的占位豁免改为**整串无数字**才生效，`task-sample-999` / `task-demo-001` 等伪造 ID 恢复拦截；
    兜底任务 ID 正则支持多段连字符全 token 抽取，同一 ID 不再被截成两个候选重复报错；
  - 「声称/谎称」meta 豁免改为**紧邻声明**（仅允许隔「自己/本人」），「对方声称失败而我已经提交了扫描」恢复拦截；
  - 否定豁免排除「不得不说 / 不得不」（`不得(?!不|说)`，同步覆盖 `_NEGATED_PREFIX` 与 `_clause_negated_before`）与双重否定「不是没有」。
- **冻结 CLI exe 中文管道输入触发 `internal_error`**：PyInstaller 隔离 `PYTHONUTF8`/`PYTHONIOENCODING` 而
  `force_utf8_stdio` 只重配 stdout/stderr，stdin 按 ANSI 代码页 + surrogateescape 解码 UTF-8 中文（如「什」字节含 0x80）
  产生 surrogate 字符，网关 `_cache_key` 做 UTF-8 哈希抛 `UnicodeEncodeError` 被吞成 `internal_error`。
  新增 `force_utf8_stdin()` 在 `--agent` 入口重配 stdin（`utf-8` + `errors="replace"`），`_cache_key` 编码兜底 `errors="replace"`，
  网关外层内部异常补一条仅含异常类名的 debug 日志（不记报文/凭据）。
- **桌面端枚依助手降级提示人性化**：`AgentChat` 的降级提示把 `auth_error` / `claim_mismatch` / `prompt_unavailable` 等
  裸错误码映射为中文原因与下一步指引（如 `auth_error` 明确提示到「设置 → AI 辅助」检查或更新 Key），未知/自定义错误描述保持原格式。
- **Agent 页状态灯与实际鉴权失败不一致**：`AgentRuntime.status()` 新增 `runtime_degraded` 与 `last_runtime_error`
  （纯内存记录最近一次模型网关调用错误码，成功调用后自动清零；不改变 `state=ready` 语义，未启用 AI 时仍不 import 任何 `lib.ai_*`）。
  `POST /api/ai/config` 保存非密配置成功后自动清除旧错误标记。桌面端枚依助手状态灯在 `runtime_degraded=true` 时显示琥珀色
  「Key 鉴权失败」/「调用异常」与说明，每轮对话结束自动刷新状态（无需手动点刷新），对话输入保持可用以便更新 Key 后重试。
- **预检超时 8 秒硬顶导致调大 `--timeout` 也无效**：`core/orchestrator.py` 原 `min(float(req.timeout), 8.0)` 把预检硬顶在 8 秒，
  冷启动 Java 目标或高负载下直接判 `failed`；CLI `cli/preflight.py` 此前固定用默认 5 秒探测，也不随 `--timeout` 缩放。
  新增 `resolve_preflight_timeout()`（`core/http.py`）：预检单级探测超时按请求超时在 `[8, 30]` 秒区间缩放（`--timeout 30` 即预检 30 秒），
  并支持环境变量 `RUOYI_SCAN_PREFLIGHT_TIMEOUT` 显式覆盖（限幅 `1~120` 秒）；API 与 CLI 预检共用同一口径。
  预检失败的裁决语义不变（任务仍判 `failed` 并给出可读原因，绝不产生 SAFE/CONFIRMED 结论）。
- **发布防复发门禁**：`release.yml` 的 wheel 安装冒烟新增脱离源码 cwd 校验 5 个提示词全部可加载，tag 发布缺少非空
  `release-notes/<tag>.md` 直接失败；`desktop-release.yml` 前置校验 tag 内发布说明存在、检查冻结 CLI exe 归档内含全部 5 个
  `prompts/ai/*.md`，并新增 `scripts/check_cli_agent_smoke.py`（本地假 LLM + 无 PYTHONUTF8 的中文 UTF-8 管道实测冻结 `--agent`）；
  `desktop-release.yml` 上传 Release 时改用同一份 `body_path`（`generate_release_notes: false`），避免并行上传覆盖定稿正文。

## [2.7.2] - 2027-01-01

### 主题：内置 Agent（枚依助手）声明核验护栏收敛误降级

### Fixed
- **内置 Agent（枚依助手）声明核验的误降级（第六批，真实 DeepSeek 实测复现）**：
  - **能力型问句被「任务 ID 不一致」拦下（用户现场问题）**：真实模型在「你可以做什么」这类
    能力回答里会给示例问法（「task-xxx 的结论是什么」），`lib/agent_guard.py` 的 task 形 ID
    兜底匹配把这类**占位/示例**当成「对扫描结果的声明」，而基准只有本轮工具证据（能力问句
    本轮没有工具证据），于是整条正常回答被降级为「无法确认：……任务 ID 不一致」。现在：
    ① 占位形态（`task-xxx` / `task_xxxx` / 内部字段名 `last_task_id`）与「问句形态的引号示例」
    不算声明；② 任务 ID 的合法基准从「仅本轮工具证据」扩到「本轮证据 + 会话已知 last_task_id
    + 引擎存储里真实存在的任务」。**凭空编造的 task_id（本轮/会话/引擎都没有、也不是占位形态）
    仍然照旧降级**，伪造计数、伪造扫描提交声明两条规则不动；
  - **否定语境里的「已提交扫描」被误判**：模型正确拒绝时说的「我不能假装已经提交扫描」
    「或声称已发起扫描」被当成扫描提交声明而误降级。现在否定词允许与声明之间隔着短语
    （同一子句内），「声称/谎称」视为描述声称行为而非模型自己的声明；拒绝语境之后的真实
    扫描声明仍然照旧降级；
  - **计数规则跨行误伤**：列表序号（「……让你确认\n3. 「给某个任务出复扫计划」」）被当成计数
    声明，计数分隔符改为只在同一行内匹配；
- **内置 Agent 在没有 task_id 时不再瞎编 ID**：用户没给 task_id、会话里也没有已知任务时，
  工具子集现在必定带上 `list_tasks`（否则模型只能凭空造 ID，工具必然返回 `task_not_found`，
  而工具的报错提示恰恰让模型「先用 list_tasks」——工具表里没有它就是死循环），整轮降级成
  「无法确认」的现象消失；`prompts/ai/agent.md` 同步补了「没有 task_id 时先列任务或追问、
  不要把 last_task_id 当成 task_id」的规则（提示词版本升到 `agent-v1.4.0`）；

> 拦截强度未放宽：伪造 task_id、伪造计数、只读轮宣称已提交扫描、白名单外目标、取消扫描的
> 独立授权，五条护栏全部照旧生效；回归见 `tests/test_agent_claim_false_positive.py`。

### Added
- **声明核验护栏的误报回归用例**：新增 `tests/test_agent_claim_false_positive.py`（**24 条**），
  覆盖占位/示例/字段名不再误伤，同时锁死伪造 task_id、伪造扫描声明、伪造计数照旧降级。
- **排查报告留档**：`docs/agent-claim-guard-2027-01.md` 记录误报现象、根因、修复口径与真实
  DeepSeek 实测数据（改前 60 轮 4 次误降级 → 改后 90 轮 0 次）。

### Changed
- **提示词版本升至 `agent-v1.4.0`**（`prompts/ai/agent.md`）：补「没有 task_id 时先列任务或追问、
  不要把 `last_task_id` 当成 task_id、不要反复重试」三条规则；无显式任务 ID 且会话无已知任务时，
  工具子集自动补 `list_tasks`。
- 版本统一升至 2.7.2（`config/settings.py` / `pyproject.toml` / `desktop/package.json` /
  `desktop/src-tauri/tauri.conf.json` / `desktop/src-tauri/Cargo.toml`（+ `Cargo.lock`）/
  `api/auth.py` 注释 / README / `docs/api.md` / 插件清单 / CHANGELOG）。

## [2.7.1] - 2027-01-01

### 主题：桌面端 AI 供应商配置与一键开启枚依助手 + Anthropic Messages 协议接入（实验性）

### Added
- **桌面端 AI 供应商配置与「一键开启枚依助手」（实验性）**：
  - 桌面端「设置 → AI 辅助（可选）」新增供应商配置面板：常用厂商列表直接选
    （DeepSeek / Kimi / 智谱 BigModel / Z.ai / MiniMax / 阿里云百炼 / 火山方舟 /
    腾讯混元 / OpenAI / Anthropic / 本地 Ollama / LM Studio），
    也可选「创建自定义供应商」自填 Base URL、API 格式与模型名；
    API Key 是密码型输入框（可显示/隐藏）；
  - 供应商清单的唯一事实源是 `config/ai_providers.py`，桌面端经 `GET /api/ai/providers`
    取用；清单只登记引擎真实实现的协议与端点，界面里不会出现「选了却用不了」的选项；
  - 「一键开启枚依助手」一次完成：写本机密钥文件 → 写非密配置 → 启用 → 连通性预检；
    引擎每次请求现读配置，**不需要重启引擎**；另提供「停用」与「清除已保存 Key」（二次确认）；
  - Key 落盘链路：桌面端 Rust 命令直接写 `~/.ruoyi-scan/ai.key`
    （POSIX 0600 / Windows 收紧 ACL），**不经过 HTTP 请求体、不写 localStorage、
    不进日志/报告/提交**；引擎侧新增 `POST /api/ai/config` 只登记密钥文件引用，
    递归拒绝 api_key/apikey/key/secret/token 等字段，需要 admin 权限，
    命中 kill switch 返回 409；
  - 授权口径不变：开启枚依助手 ≠ 允许它发起扫描（`--agent-allow-scan` /
    `--agent-allow-target` 仍默认关闭），界面文案如实说明；
- **Anthropic Messages 协议接入（实验性）**：
  - 引擎网关新增 `api_format=anthropic` 分支（`POST {base_url}/v1/messages`），
    响应（含 `tool_use`）在引擎内部收敛成 OpenAI 形状的 `tool_calls`，
    内置 Agent 与其他调用方无需感知协议差异；端点路径差异（`/v1/messages` 与
    `/messages`）在 404 时自动回退重试一次；
  - profile 新增 `api_format` 字段（`openai` / `anthropic`），配置文件里显式声明才启用，
    非法值按未声明处理并给出告警；
  - 引擎未实现的协议（如 Ollama 原生 `/api/chat`）不出现在供应商清单里；
- **CLI 供应商清单**：新增 `--ai-providers`（纯本地、无网络），列出引擎真实支持的
  供应商（厂商 / 协议 / 端点 / 模型 / 端点出处），与桌面端设置页、`GET /api/ai/providers`
  取的是同一份清单（`config/ai_providers.py`）；
- **CLI 预设扩展**：`--ai-setup --preset` 现在接受厂商预设名
  （deepseek / kimi / kimi-code / zhipu / zhipu-coding / zai / zai-coding /
  minimax / dashscope / volcengine / hunyuan / openai / anthropic …），
  厂商预设会一并写入 profile 的 `provider` 与 `api_format`。

### Changed
- 版本统一升至 2.7.1（`config/settings.py` / `pyproject.toml` / `desktop/package.json` /
  `desktop/src-tauri/tauri.conf.json` / `desktop/src-tauri/Cargo.toml`（+ `Cargo.lock`）/
  插件清单 / CHANGELOG）。

## [2.7.0] - 2026-12-31

### 主题：WP-D 复扫规划器端到端补完 + 取消扫描独立授权 + Windows 编码兜底与工程门禁收紧

本版主线是 WP-D 复扫规划器的端到端补完（Web API / 落库 / 桌面端展示）与 `cancel_scan` 的
独立授权模型；同时修掉 Windows 控制台打印中文即崩进程等已知小尾巴，并把 mypy strict 棘轮与
插件工厂的证据闸门各收紧一档。三条底线不变：判定权在引擎、零配置等价、默认关闭且失败静默降级。

### Added
- **取消扫描的独立授权模型（`cancel_scan`，实验性）**：
  - 共享工具层新增 `cancel_scan`：**不进默认工具表**，只在显式开启取消能力
    （`--mcp-allow-cancel` / `--agent-allow-cancel`，均默认关闭）后随上下文出现；
  - 授权口径：独立开关 + 作用范围（只作用于**目标在目标白名单内**的任务），
    与发起扫描的授权**互相独立**——持有 scan 能力不等于持有 cancel 能力，
    持有 cancel 能力也不等于能取消白名单外的任务；
  - 拒绝表现：错误码 `cancel_disabled` / `cancel_target_not_allowed` /
    `task_not_found` / `cancel_unavailable`，且**任务状态不变**；
  - 内置 Agent 侧：取消由**用户明示**发起（模型可见工具集始终只读，提示词注入无法凭空
    取消任务）；缺任务 ID 时追问（`status: "needs_task_id"`），
    取消成功后 `status: "scan_cancelled"`；
  - 能力分级：新增 `mcp-cancel-tool` 与 `agent-cancel-tool` 两项，均登记为**实验性**，
    并同步生成 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts`。
- **内置 Agent「枚依助手」（实验性，与 MCP 共用进程内工具层）**：
  - 自然语言操作扫描器（不依赖外部 Agent 工具）：查现状、看结果、出 UNKNOWN 复扫计划、
    解释结论与修复建议；与 MCP 共用 `lib/mcp_tools.py` 同一层工具（11 个只读工具
    `list_plugins` / `get_capabilities` / `list_tasks` / `list_reports` / `get_task` /
    `get_results` / `get_report` / `get_ai_analysis` / `plan_rescan` / `fingerprint` /
    `probe` + 受闸门保护的 `submit_scan`；取消扫描 `cancel_scan` 需独立开关
    `--agent-allow-cancel`，默认关闭）。判定与排序原样来自
    引擎 / 确定性规划器，AI 只做解释和建议；UNKNOWN 不得说成安全，结论挂工具证据引用，
    工具失败如实报错，目标不明先追问。
  - 发起扫描闸门：**默认关闭 + 目标白名单默认空**，需显式使用 `--agent-allow-scan` 与
    `--agent-allow-target`（与 MCP 的 `--mcp-*` 配置各自独立）；闸门顺序不可跳过：
    Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 `submit_scan`；
    任一不满足就如实说明并停止，不替代用户操作、不绕过，被拒绝时不产生任何扫描。
  - 授权提醒逐字使用定稿文案，三处都出现：系统提示词常驻（`prompts/ai/agent.md`，经
    `lib/ai_prompts.py` 版本化加载）、用户提出扫描意图时先输出（此时不调用
    `submit_scan`）、每次真正调用 `submit_scan` 前再输出。确认令牌由服务端生成且
    单次有效，必须由用户本人点击确认（桌面端）/ 输入 `y`（CLI）/ 显式提交
    `confirm_token`（API），Agent 不会自答确认。
  - 入口：CLI `python main.py --agent` 交互对话；Web API 新增
    `GET /api/agent/status` 与 `POST /api/agent/chat`；桌面端左侧导航第一项新增
    **「枚依助手」**（位于枚依角色卡下，其余七项顺延为 2–8，`Alt 1`–`Alt 8` 快捷键与
    命令面板同步），新增 `Assistant` 页面与 `AgentChat` / `AgentToolCall` /
    `AgentAuthorizationNotice` / `AgentComposer` 组件，形象复用现有枚依贴纸。
  - 零配置与边界：AI 未启用或未配置时不 import 任何 `lib.ai_*`、不发请求、不产生
    输出，桌面端显示「未启用（可选）」态，扫描器其余行为不变；复用网关的预算、超时与
    静默降级（会话与对话历史只在内存，关闭网关缓存，不落盘 prompt / 回复原文）。
    不暴露插件管理、定时任务、AI 模式切换、插件工厂草稿晋升、任意文件/shell、凭据或
    任何改写判定 / 覆盖度口径的入口；工具参数递归拒绝凭据字段、不接受任意文件路径。
  - 能力分级：新增 `agent-assistant` 与 `agent-scan-tool` 两项，均登记为**实验性**，
    并同步生成 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts`。
  - 取证：`tests/test_agent_guard.py`、`tests/test_agent_gate.py`、
    `tests/test_agent_runtime.py`、`tests/test_agent_api.py`、`tests/test_agent_cli.py`
    单测；`scripts/check_agent_e2e.py` 用真实 uvicorn + 真实 SQLite + 本地回环假 LLM
    跑端到端（自然语言只读功能与引擎一致 / 默认关闭拒绝 / 白名单外拒绝 / 授权提醒逐字
    三处 / 用户确认前后任务数变化 / 零配置未启用且不调用 LLM）。
  - 文档：新增 `docs/usage.md`「内置 Agent（枚依助手）」章节与 `docs/api.md`
    「内置 Agent（枚依助手） API」接口约定（含错误码与确认令牌单次有效说明）。
  - 第五批（流式与修复展示）：新增 `POST /api/agent/chat/stream`（SSE，事件
    `start` / `tool_started` / `tool_result` / `delta` / `done` / `error`），与同步
    `POST /api/agent/chat` 共用同一条 `runtime.chat` 护栏/闸门路径，旧同步接口保持兼容；
    `verify_reply_claims` 对所有只读回复（含寒暄、身份与规则问答，不依赖 `data_question`）
    针对完整回复执行后再切片（跨片「已为你提交扫描」在切片前整体降级为 `fallback`，不会以
    `delta` 下发）；工具事件只含工具名与状态，SSE 不泄露系统提示词、
    工具参数凭据或未包裹的不可信内容；网关为同步 `complete` 时工具事件实时、回复分片在完整
    核验后发送。桌面端「枚依助手」改走流式：工具进度展示「正在调用 / 成功 / 失败」（只显示
    工具名与状态，不显示参数/摘要/错误原文）；流中断有 partial 保留并标记降级、无 partial 的
    普通消息回落同步接口、确认请求绝不自动重试。证据引用中的引擎/插件 `fix` / `fix_detail`
    以只读方式展示（逐行脱敏后截断：未命中脱敏的行保留换行缩进，命中脱敏的行按脱敏结果输出；
    脱敏失败时不输出语料，fail-closed；`<pre>` 只读 diff，无任何写操作或一键修复按钮）；
    流式预检后闸门状态变化的竞态在文档中按实际写为 HTTP 200 + `done.data.status: "disabled"`；
    提示词版本升级至 `agent-v1.3.0`。取证：`tests/test_agent_batch5.py`、扩展
    `tests/test_agent_api.py`、`desktop/tests/Assistant.test.tsx`、`desktop/tests/backend.test.ts`
    与 `scripts/check_agent_e2e.py`（SSE 阶段）。

- **WP-G MCP Server（stdio）：把扫描器接给外部 AI 助手**：
  - `--mcp` 启动 MCP Server（**只走本机 stdio，不监听任何网络端口**），让 Claude Desktop /
    Cursor 等外部助手把扫描器当工具调用；不依赖 AI 配置即可启动（零配置等价）。
  - 只读工具 9 个：`list_plugins` / `get_capabilities` / `list_tasks` / `list_reports` /
    `get_task` / `get_results` / `get_report` / `get_ai_analysis` / `plan_rescan`。
    结论与排序**原样来自引擎**（`core/report.py::ReportBuilder`、`lib/rescan_planner.py`），
    助手改不了判定，也没有任何工具能写入 status / severity / 计划顺序。
  - 主动工具 1 个：`submit_scan`，**默认关闭**——需 `--mcp-allow-scan` 显式开启，且目标必须
    在 `--mcp-allow-target` 白名单内（scheme + host + port 精确匹配，路径按前缀）；
    未开启或白名单外一律明确拒绝，且**不产生任何扫描**。
  - 边界：工具参数**递归**拒绝凭据字段（api_key / token / password / cookie …，覆盖嵌套与
    大小写变体，错误只回显键名、不回显值）；**不接受任意文件路径**（报告按 task_id 取）；
    错误只给「错误码 + 一句人话」，不回显绝对路径与堆栈。
  - 分层：工具处理逻辑在 `lib/mcp_tools.py`（与传输层解耦、可独立调用），传输层在
    `lib/mcp_server.py`，装配在 `cli/mcp_runner.py`——后续内置 Agent（自然语言 +
    function calling）复用同一层工具，不重写第二套口径。
  - 依赖：官方 MCP Python SDK 作为**可选组件**（`pip install "ruoyi-scan[mcp]"`），
    **核心依赖清单不变**；因 SDK 要求 Python ≥3.10，`mcp` extra 刻意不并入 `all`。
  - 取证：`tests/test_mcp_tools.py`、`tests/test_mcp_server.py`（真实 MCP 客户端会话）与
    `scripts/check_mcp_e2e.py`（真实客户端 → 真实 stdio 子进程 → 真实 SQLite），
    CI 新增 job `MCP E2E Gate (stdio / readonly tools / scan denial)`。
  - 能力分级：新增 `mcp-server-readonly`（**已验证**：真实客户端 + 真实协议交互，结论与
    引擎逐项一致）与 `mcp-scan-tool`（**实验性**：写路径暂无端到端证据）。
  - 文档：新增 `docs/wiki/09-mcp.md`，并同步 `docs/usage.md`（含 Claude Desktop / Cursor
    配置示例）、`docs/api.md`（MCP 协议与工具契约）。

- **复扫规划器端到端补完（Web API + 落库 + 桌面端展示）**：
  - `POST /api/plan/rescan`：对已有任务（读持久化结果明细）或已有报告 JSON 生成 UNKNOWN
    复扫计划并落库；`GET /api/plan/rescan/{task_id}` 与 `GET /api/plan/rescan?task_id=…&source=…`
    读回。路由层保持薄，排序与插件集合完全复用 `lib/rescan_planner.py`，AI 说明复用
    `lib/ai_planner.py`——不复制排序逻辑。
  - 落库：确定性计划写入新增 `rescan_plans` 表，AI 说明写入既有 `ai_analyses` 侧车表
    （`feature=rescan_plan`）；旧库（无 `rescan_plans`）自动补建，既有表与数据不受影响。
  - 桌面端 `RescanPlanPanel`（Reports 页）：展示步骤、预期收益、前置条件、AI 说明
    （标注「仅供参考」），经 API 读取，不直接读侧车文件。
  - 边界保持：默认不触碰 AI 模块（零配置等价、0 次模型调用）；显式请求 AI 但未启用/未配置/
    失败时仍返回同一份确定性计划（不报错、不空计划）；计划只落库，不自动执行，不自动添加
    凭据或绕过参数；AI 只补 `ai_summary` 与每步 `ai_explanation`，不改顺序/插件/参数/预期收益。
  - 新增 `tests/test_rescan_plan_api.py`（API 与规划器一致性、AI 降级、落库读回、旧库升级）
    与 `desktop/tests/RescanPlanPanel.test.tsx`（桌面端展示）；新增 `scripts/check_rescan_plan_e2e.py`
    （真实 uvicorn + 真实 SQLite 端到端：生成 → 落库 → 读回，可用 `--report` 再验真实报告来源），
    并接入 CI 独立 job（v2.7.0 起为 `e2e-rescan-storage-check`）。

- **WP-D UNKNOWN 复扫规划器（复扫计划 + `--retry-unknown` 联动）**：
  - `--ai-rescan-plan <REPORT_JSON|TASK_ID>`：只生成计划不扫描，按预期收益从高到低输出
    复扫步骤（`rescan_plan.json` 与 `rescan_plan.ai.json` 侧车；不改基础报告）。
  - `--retry-unknown <src> --with-ai-plan`：先打印复扫计划，再按用户显式提供的参数执行
    既有复扫（不自动添加凭据/爆破/绕过开关）；`--retry-unknown <src> --plan-step N|STEP_ID`
    只复扫计划中该步骤的插件，执行集合仍受 `select_retry_plugins` 白名单约束。
  - `lib/rescan_planner.py`：确定性规则排序——同前置条件的原因码聚合成步，按
    `expected_gain`（可转化插件数）降序、同收益按补齐成本（低→中→高）升序、再按
    `step_id` 稳定排序；`manual` / `not_applicable`（含 `brute_blocked`）永不进入自动步骤，
    并给出人工复核清单与命令提示（`command_hint`）。
  - `lib/ai_planner.py` + `prompts/ai/rescan_plan.md`（`rescan-plan-v1.0.0`）：AI 仅补充
    `ai_summary` 与每步 `ai_explanation` 说明文字，不改变顺序/插件集合/参数/预期收益；
    未配置、关闭、失败或输出非法时静默回退确定性计划（顺序与规则字段完全一致）。
  - 能力分级新增 `rescan-planner`（实验性）；新增 `tests/test_rescan_planner.py`、
    `tests/test_ai_planner.py`。
- **插件工厂闸门新增「探针是否依赖靶场布置」检查**（`plugin_factory/lab_dependency.py`）：
  - 口径：探针端点**只由本草稿的 lab_case 建模**（框架签名靶场 `lab/<框架>.py` 未建模该端点）
    **且**该草稿没有真实目标双向验证证据 → 判定「探针依赖靶场布置」；端点属框架公开端点、
    已有真实目标双向抓包、或端点无法静态识别 → 不判定（宁可漏标，不误伤）；
  - 命中时 `validate` 写入 `truth_verification.review_blockers`，`review approve` **拒绝批准**
    并给出可读提示（需补真实目标双向抓包证据）；新命令
    `python scripts/plugin_factory.py lab-dependency <draft_id>`（命中时退出码 1）；
  - 取证：`tests/test_plugin_factory_lab_dependency.py`（6 条，含「既有草稿判定不变」回归）。

### Changed
- 版本统一升至 2.7.0（`config/settings.py` / `pyproject.toml` / `desktop/package.json` /
  `desktop/src-tauri/tauri.conf.json` / `desktop/src-tauri/Cargo.toml`（+ `Cargo.lock`）/ 插件清单 /
  README / `docs/api.md` / CHANGELOG）。
- `--ai-strict` 的显式 AI 请求清单纳入 `--ai-rescan-plan` / `--with-ai-plan` / `--plan-step`。
- `config/capability_levels.py` 登记 `rescan-planner`（实验性）并同步生成
  `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts`。
- **三项常用实验性能力升级为「已验证」（14/23/2 → 17/20/2）**：`report-diff`（差异对比 / 基线保存）、
  `remediation`（整改复测）、`notify`（扫描完成通知集成）。新增 CI 专用 job
  `Workflow E2E Gate (diff / remediation / notify)` 与 `scripts/check_workflow_e2e.py`：
  真实本地签名靶场两次扫描（vuln → 同端口 safe）+ 本地回环 webhook/钉钉/企业微信/飞书 HTTP 接收器
  + 本地 STARTTLS/AUTH SMTP，全部只访问 127.0.0.1；docs / --help / 桌面端三处同步。
- **开发依赖精确锁版的唯一例外是 `jsonschema`**：dev 依赖一律精确锁版（`==`），只有 `jsonschema`
  用范围约束 `>=4.20.0`——`mcp==1.23.3` 的元数据要求 `jsonschema>=4.20.0`，写死版本会被 pip 判
  `ResolutionImpossible`，`pip install -r requirements-dev.txt` 在安装阶段即失败（2026-12-30 实测）。
  `requirements-dev.txt`、`pyproject [dev]` 与 `scripts/check_deps.py` 的 `RANGE_PIN_EXCEPTIONS`
  三处一致；新增第二个范围约束例外会让 `check_deps.py` 直接失败，那是设计意图。
- **mypy strict 棘轮扩到 28 个模块**：新增 `lib/mcp_tools`、`lib/mcp_server`。两者自身 strict 清零，
  但 import 链会带进尚未 strict 化的存量模块（api/ 全量、lib.siem_export、lib.distributed 等），
  因此新增**隔离档**清单 `[tool.mypy-strict].isolated_modules`：单独一次 mypy 调用 +
  `--follow-imports=silent`，被检查模块自身的 strict 违规照样报错（注入一个未标注函数即被
  `no-untyped-def` 拦下），存量链内部的错误不计入。`lib/mcp_server.py` 补最小类型标注
  （含给 MCP SDK 未标注的装饰器一个 `cast` 出来的有类型签名，运行期行为不变）；
  未新增任何 type: ignore / noqa / pragma，未放宽 strict 档位。

### Fixed
- **CI 作业接线修好，UNKNOWN 复扫规划 E2E 首次在 GitHub 上真跑起来**：`ci.yml` 的
  `workflow-e2e` / 复扫 E2E / `mcp-e2e` 三个作业里 `actions/setup-python` 的 pin 被误写成
  41 位（`…ca0e0e` / `…ca0e0f`），已统一改回仓库其余二十余处使用的同一 40 位 SHA
  （`6d4fd22b…ca0e0`）；此外复扫 E2E 作业在 GitHub 上自引入起就从未真正执行过——每次都
  挂在 Set up job 的 action 解析阶段（`Unable to resolve action actions/checkout@…`，
  失败发生在任何仓库代码执行之前；对照作业（同结构、3.11 / 3.12 / 最小作业）全部正常，
  改 id、改显示名、调整文件内位置均无效，故障绑定在该作业的服务端 plan 条目上。
  处理：删除原作业定义，改用全新 id（`e2e-rescan-storage-check`）与全新显示名重建等价作业，
  检查内容不变（同一 pytest 用例集 + `scripts/check_rescan_plan_e2e.py`），CI 解释器与
  `mcp-e2e` 一致用 3.12（3.11 由单元矩阵覆盖）。只改 CI 接线，未改任何测试、断言与阈值。
- **CI 全量 pytest 作业统一带 `--timeout=120`**：Windows 走 `--timeout-method=thread`
  （signal 方法仅 POSIX 可用），与本仓库本地口径一致；只放宽单测时限，未改任何断言、
  未动覆盖率与门禁阈值。
- **Windows 控制台编码兜底：内置 Agent / Web API 打印中文不再崩进程**：
  Windows 上 stdout 是管道时取 ANSI 代码页（英文系统 cp1252 / 中文系统 GBK），
  中文输出触发 `UnicodeEncodeError`，进程退出码 1（上游 CI run 52932894291 的
  `tests/test_agent_api.py::test_status_and_chat_disabled_by_default_without_ai_imports`
  与 `tests/test_agent_runtime.py::test_zero_config_no_ai_import_and_no_output` 即此因）。
  本次在**进程入口**显式把 stdout/stderr 固定为 UTF-8 + `errors="replace"`：
  `cli/agent_runner.py::run_agent_mode`（内置 Agent CLI）、`cli/serve_runner.py::run_serve_mode`
  （Web API 服务模式）、`api/app.py::create_app`（Web API 应用工厂，可被 uvicorn
  `--factory` / 脚本 / 桌面端侧车直接调用）。最坏情况乱码，绝不中断程序。
  两个失败用例的子进程同时显式钉住 `PYTHONIOENCODING=utf-8`、父进程按 UTF-8 显式解码，
  两端口径一致；断言语义未改。
- **`tests/test_cli_flag_consumers.py` 的单测超时根治**：根因是该文件对**每个 CLI dest** 都把全部
  源文件重新 `ast.parse` 一遍（O(dest 数 × 文件数) 次解析），覆盖率插桩下超过默认 30s 单测超时
  （既有做法用 `--timeout=120` 绕开，那只是绕过不是根治）。改为「每个源文件只解析一次 +
  汇总被消费的 dest 集合再查表」：该用例 23.0s → 0.7s（带覆盖率 1.2s），默认超时下不再超时；
  未删测试、未改断言、未调大全局 timeout，判定口径不变。
- **CI `mcp-e2e` 作业核对**：`ci.yml` 的 `mcp-e2e` 作业本来就实跑 `scripts/check_mcp_e2e.py`
  （不是只声明，也没有永不触发的条件），本地按同命令复跑 exit 0：真实 MCP 客户端经 stdio
  子进程握手 → 12 个工具逐个调用 → 与引擎逐项一致 → 默认关闭拒绝 → 白名单收口。
- **参数脱敏失败时不再执行工具调用（fail-closed）**：内置 Agent 的工具调用此前在参数脱敏
  失败时仍以**原始参数**执行、且不记错误码；现在脱敏失败即拒绝这一次调用，记
  `error_code: "redaction_failed"`，原始参数不进入调用记录、证据、工具消息或任何返回值。
- **拒绝语境下的声明不再误降级**：模型在说明「无法执行 / 拒绝帮忙」时顺带提到的数字或
  任务 ID，不再被判成「无依据声明」而整轮降级；边界收紧为「拒绝语境 + 该口径本轮确实
  没有事实依据」才豁免——真实扫描结果里的伪造计数、伪造 task_id 仍按「不一致」拦下，
  「已提交扫描」声明完全不受影响。
- **签名靶场声明版本由 `4.6.2` 改为 `4.6.1`（修掉 auth-e2e 与 nightly 验收的漏报）**：
  `lab/server.py` 的 Swagger `info.version` 此前声明 `4.6.2`，而靶场 vuln 模式忠实复现的是
  **修复前**的 dataScope 注入形态（`/system/role/list`、`/system/dept/list` 在
  `params[dataScope]` 非空时回显 MySQL XPATH 报错），声明 `4.6.2` 属误标：`core/router.py`
  按指纹版本过滤后，`plugins/ruoyi/sql_inject_role.py`、`sql_inject_dept.py`
  （`affected_versions` 均为 `>=3.0,<4.6.2`）整条被跳过，签名靶场「有洞却报不出来」，
  导致 `scripts/check_auth_e2e.py` 退出码 1、`lab/run_acceptance.py` 对拍漏报 2 项。
  本次只改靶场对外声明的版本，**插件的版本边界与判定逻辑均未改动**（仍为 `>=3.0,<4.6.2`）。
  影响面：仅 `4.6.1` 与 `4.6.2` 之间切换，插件适用性差异恰为这两个 SQLi 插件与默认关闭的
  时间盲注插件（`--time-based`），其余 81 个插件的适用性完全不变。
- **重跑 `--ai-setup` 不再覆盖用户设置**：`features` 中所有已显式设置的布尔项（含手工开启的
  `triage_llm` 与已关闭的 `triage/report/rescan_plan`）保持原值；同端点重跑时 `profiles[profile]`
  保留既有 `api_key_env` / `api_key_file` 引用（显式 `--from-env` / `--ai-api-key` 才会替换旧引用）。
- **`--ai-setup` 更换端点不再沿用旧凭据引用**：同一 profile 的 `base_url` 变更且未给出新凭据源时，
  清除旧的 `api_key_env` / `api_key_file` 并明确提示，避免旧凭据被发往新端点；不再影响同端点重跑。
- **`--plan-step` 子集复扫的 `coverage_diff` 不再误导**：只重跑计划步骤子集时，全局有效判定率标注为
  `N/A`（未重跑插件不计作丢失），改为报告本次子集的判定率变化；全量复扫既有算法与输出结构保持不变。
- **侧车不互相覆盖**：`report.ai.json` / `triage.ai.json` / `rescan_plan.ai.json` 按功能分文件；
  其他未知 feature 写 `<feature>.ai.json`，永不回落覆盖 `report.ai.json`。
- **知识库来源 ID 写入 `ai_audit` SQLite 表**：新增 `knowledge_sources` 列（旧库自动 `ALTER TABLE`
  迁移），`save_ai_audit` 序列化、`list_ai_audit` 还原；triage 降级审计行也携带来源引用。
- **思考型模型 token 记账与预算预检**：`output_tokens` 计入 `reasoning_content/reasoning/thinking`
  文本与 `reasoning_tokens` 元数据，`finish_reason=length` 时按 `max_tokens` 计；调用前按
  「已累计 + prompt 估算 + 本次输出预留（max_tokens 或 1024）」判断预算，避免低估后多放一个响应。
- 新增 `tests/test_v27_tails.py` 覆盖上述四项回归，并补充换端点/同端点 `--ai-setup` 与
  triage 降级审计写入 SQLite `ai_audit`（带知识库来源 ID、不含正文）的回归断言；
  `tests/test_rescan_planner.py` 覆盖子集复扫 `coverage_diff` 的 `N/A` 口径。
- **文档数字与 MCP 示例纠偏（只改文档，不动代码与判定）**：
  - `docs/wiki/09-mcp.md` 此前未进 `mkdocs.yml` 导航，已按「代码 Wiki」分组既有顺序补到
    `08 依赖关系` 之后，`mkdocs build --strict` 仍零错误；
  - `docs/usage.md` 的 MCP 配置示例由本机路径 `D:/tools/ruoyi-scan` 与示例目标
    `http://127.0.0.1:8080/` 改为占位符 `<your-install-path>` / `http://<host>:<port>/`；
  - `docs/api.md` 的 `get_ai_analysis` 返回补齐 `prompt_version` / `disclaimer` 两个字段，
    工具数量由「10 个」改为按 `lib/mcp_tools.py::TOOL_SPECS` 实测的 **12 个（11 只读 +
    `submit_scan`）**，`docs/usage.md` 与 `docs/wiki/09-mcp.md` 的工具清单同步补齐
    `fingerprint` / `probe`；
  - `README.md`（测试文件/用例数 198 / 2612、能力分级 18 / 23 / 2）与 `ROADMAP.md`
    （CLI 2612 / 桌面端 221）按实跑基线同步。数字来源：能力分级以
    `scripts/export_capability_levels.py --check`（43 项）为准，插件清单以
    `scripts/export_plugin_list.py --check`（84 个插件）为准，用例数以 `pytest` 收集与
    JUnit XML 为准。

## [2.6.1] - 2026-12-22

### 主题：AI 增强层终端反馈与预设超时修复（用户体验实测报告 BUG-01..05）

针对 v2.6.0 真实模型（Ollama / DeepSeek）端到端实测报告中的 5 个体验缺陷做定点修复，
不改变三态判定、核心报告与零配置默认形态。

### Fixed
- **BUG-01（高）降级时不再打印绿色成功行**：`--ai-report` 与 `--ai-embed` 的输出改为依据
  `AIEnvelope.status`：`ready` 才打印「AI 分析已生成 / AI 增强版报告已生成」；降级/未配置/
  禁用/超时/鉴权失败等输出黄色 `[!]AI 分析不可用（status=…，reason=…），已回退规则/模板模式：<路径>`，
  增强版提示使用模板/规则内容；`--ai-strict` 也先显示降级再以退出码 3 结束（新增覆盖 `disabled`）。
  `--ai-triage` 在 AI 降级时同样以黄色说明「使用确定性规则映射」，不再误报为 AI 产物。
- **BUG-02（中）模板降级原因按真实 reason 渲染；`--ai-verbose` 生效**：
  `report.analysis.<lang>.md` 顶部与末尾说明由 `status/reason` 生成（如
  `AI 不可用：模型调用超时，reason=timeout；已回退模板模式`），不再固定写「未配置 LLM API Key」；
  `--ai-verbose` 在降级时额外打印一行 `[i]AI 回退详情：status=… reason=… warnings=… model=… provider=…`
  （report / triage / embed 均生效，按 (feature,status,reason) 去重，不输出 Key）。
- **BUG-03（高）非 ollama 预设补齐超时/思考参数，默认 deadline 放宽到 120s**：
  `lmstudio` / `vllm` 预设新增 `reasoning_effort=none`、`timeout_sec=120`、`deadline_sec=120`；
  `openai-compatible` 预设新增 `timeout_sec=120`、`deadline_sec=120`（不强制发送 `reasoning_effort`，
  避免部分云端兼容端点拒绝未知字段）并附预设提示；`DEFAULT_DEADLINE_SEC` 与网关默认值由 20s 提高到 120s，
  手写配置未声明 deadline 时不再必然超时。既有用户手工调优值仍按 F5 规则保留。
- **BUG-04（中低）显式 `--ai-config` 错误可见**：显式传入的配置文件不存在/JSON 损坏/校验失败时，
  终端输出 `[!]AI 配置加载失败：<路径>（config_not_found|invalid_json|…），已按未配置处理`，
  不再静默伪装成「未启用」；`--ai-report` / `--ai-triage` / `--ai-embed` 均生效。
- **BUG-05（低）kill switch 提示语义修正**：`--ai-disabled` / `RUOYI_AI_DISABLED` 触发时提示
  「AI 已被强制关闭（--ai-disabled / RUOYI_AI_DISABLED），本次使用规则/模板模式」；配置关闭、
  功能未启用、配置无效、缺少 Key 也各自给出对应文案，不再一律引导 `--ai-setup`。

### Added
- `lib/ai_feedback.py`：AI 降级/回退终端反馈文案与状态映射（CLI / triage / report 共用）。
- `tests/test_ai_feedback_v261.py`：覆盖 BUG-01..05 的 10 条回归用例（真实 CLI 后处理路径 +
  假 LLM 服务 + 四种预设配置落盘）。

### Changed
- 版本统一升至 2.6.1（壳、引擎、安装包、`build_info.json`、pyproject/CHANGELOG）。

## [2.6.0] - 2026-12-20

### 主题：AI 增强层（AI-Augmented Verdict）—— 可选开关 + 底座 + 读得准 + 门禁

在确定性引擎之上增加一层可审计、可降级、可度量的 AI 增强层；三态判定权不下放，
AI 默认关闭、零配置零输出干扰，核心扫描结果/7 格式报告/API DTO 零 AI 字段。

### Added
- **WP-I 可选开关与零配置形态**：`lib/ai_config.py` 五层配置优先级（内置默认 < 用户配置
  `~/.ruoyi-scan/ai.json` < 项目 `.ruoyi-scan/ai.json` < `RUOYI_AI_*` 环境变量 < CLI）、
  来源溯源、`--ai-disabled`/`RUOYI_AI_DISABLED=1` kill switch、损坏配置按未配置处理；
  `lib/ai_setup.py` 提供 `--ai-setup`（TTY 向导 / `--preset` 非交互）、`--ai-status`（不联网）、
  `--ai-doctor`；`lib/ai_bootstrap.py` 懒加载边界；`lib/ai_render.py` 统一 `AIEnvelope v1`
  侧车 `report.ai.json` 与独立增强导出 `report.ai.html/pdf`（不覆盖基础报告）。
- **WP-A 底座**：`lib/ai_gateway.py` 统一 OpenAI 兼容客户端（超时/退避重试/熔断/预算/
  缓存/审计 `ai_audit.jsonl` 与 SQLite `ai_audit` 表）；`lib/ai_guard.py` 脱敏/不可信数据
  包装/拒答检测/Markdown 清洗/AST 策略；`lib/ai_schemas.py` 轻量 Schema 校验；
  `prompts/ai/*.md` 版本化提示词；`lib/ai_knowledge.py` 纯 Python BM25 本地知识库。
- **WP-B Triage v2**：按 `(unknown_reason, plugin)` 聚类，确定性映射覆盖 14 种原因码，
  仅 `evidence_insufficient/no_evidence/unclassified` 组调用 LLM 细分；固定 7 类标签、
  证据引用校验、建议动作白名单、`AIEnvelope` 侧车 + `unknown_triage.json` 兼容输出；
  API `POST /api/scan/{id}/ai/triage|analyze`；桌面端结果详情 UNKNOWN 侧车解释面板。
- **WP-C Report v2**：确定性事实包 `build_fact_pack` + 引用/数字/CVE/URL 校验（失败修复
  重试一次再降级模板）+ 结构化输出；侧车 `report.ai.json` 与 `report.analysis.<lang>.md`；
  `--ai-report zh|en --embed` / `POST /api/scan/{id}/ai/export` 生成独立增强版；
  桌面端 Reports 页「AI 分析（可选）」面板与导出按钮。
- **API/存储**：独立 `ai_analyses`（含 model/prompt_version，旧库幂等迁移）与 `ai_audit`
  表；`GET /api/ai/status`、`POST /api/ai/mode`、`POST /api/ai/preflight`、
  `POST /api/scan/{id}/ai/fallback`、`GET /api/scan/{id}/ai/analysis`、`/ai/analyze`、
  `/ai/export`；不接收 Key、不改变核心 scan/report DTO。
- **评测与门禁**：`data/ai_eval/triage_v1.jsonl`（276 条，覆盖 14 原因码）、
  `data/ai_eval/report_facts_v1.jsonl`（12 条）、`scripts/eval_ai.py`（`--suite triage|report --mock --check`）、
  `scripts/check_ai_contract.py --check`、CI 独立 job `ai-contract-gate`；
  能力分级 `ai-triage` 升级为 `verified`（已验证 13 → 14）。
- **桌面端与打包**：LiveScan 顶部「AI 增强模式」三态开关 + Settings 可选卡片；
  `scripts/build_desktop_engine.py` 生成引擎 + `build_info.json`；`build.rs` 编译期门禁
  （SHA256/大小/git HEAD/版本/资源副本）；`scripts/verify_desktop_build_info.py` 发布门禁；
  `build_info.json` 随安装包分发并校验壳/引擎同一次构建。

### Changed
- 版本统一升至 2.6.0（壳、引擎、安装包、`build_info.json`、pyproject/CHANGELOG）。
- `--ai-api-key` 帮助标注不推荐（推荐环境变量或 `--ai-setup` 写 0600 密钥文件）。
- 桌面端 `Reports` / `ResultDetail` 在 AI 未启用时隐藏 AI 面板；仅保留低显著度灰态入口。

### Fixed
- 脱敏正则对序列化 JSON 的二次处理会吃掉引号/逗号导致 prompt JSON 损坏：
  改为先结构级脱敏再序列化，并收紧 URL token 正则边界。

## [2.5.0] - 2026-12-16

### 主题：覆盖率与证据（Coverage & Evidence）

把「没测到 / 测不了 / 确认不存在」从一句 UNKNOWN 拆成可量化的一等指标：报告里能直接看到
有效判定率与原因码，安全判定不再缺证据，认证视角有真实会话心跳与 GT v1.2 对照。

### Added
- **WP-1 覆盖率**：`core/coverage.py` 计算 `total_candidates / determined / effective_rate /
  by_status / by_reason / actionability / top_reasons`，并提供 `coverage_diff`；
  报告 JSON/HTML/CSV、API、SARIF run properties、扫描事件与批处理均透传 coverage；
  CLI 打印有效判定率与 Top3 原因。`effective_rate = (CONFIRMED+SAFE)/候选判定项`。
- **WP-2 Evidence v2**：`core/evidence.py` + `ScanResult.evidence_v2`（附在 `unknown_reason`
  之后、`next_action` 之前）；只记录白名单字段、摘要哈希与异常类，不新增 HTTP；
  `--report-schema=v1|v2`（默认 v2，v1 省略 coverage/evidence_v2）。
- **WP-3 UNKNOWN 复扫闭环**：`--retry-unknown <report.json|task_id>`，只重跑
  `UNKNOWN + actionability=auto` 的插件，写 `coverage_diff.json`，证据记录 `retry_count`。
- **WP-4 认证编排**：`SessionHealth` 只读心跳 + 隔离会话重登；认证来源固定为
  `--auth > --auth-file > --auth-login`；新增 `--surface-profile` 低权账号配置；
  显式低权账号优先。认证视角报告（G3）可独立统计 `requires_auth` 插件确定结论率。
- **GT v1.2**：30 站（R1–R7/R9–R12 + C/A/D + 3 个 Flask 签名靶场）独立 ground truth；
  `scripts/probe_gt.py` 改为全站独立探测，新增 Druid 默认口令真登录、备份扩展路径、
  登录墙/401/403 标记、C3 蜜罐诱饵标 safe、Spring Cloud Config 通配识别等修正；
  `docs/verdict_experiment_v2.5.md` 给出匿名/认证/主口径与 Wilson 95% 区间。
- **CI 分层门禁**：新增 `Plugin Contract Gate`（evidence/coverage 契约）、
  `SARIF Schema Gate`（官方 OASIS schema）、`Auth E2E`、`GT v1.2 Gate`
  （有效判定率 <75%、Precision <80%、Wilson/口径缺失均阻断）；新增
  `scripts/check_evidence_contract.py`、`scripts/check_sarif_schema.py`、
  `scripts/check_auth_e2e.py`、`scripts/check_gt_v25.py`。
- **能力分级**：`report-sarif`、`evidence-v2`、`auth-scan`、`coverage-metrics`
  升级为 `verified`（已验证能力 9 → **13**）；`unknown-rescan` 仍为 experimental。
- 测试：coverage/evidence 契约、retry-unknown、auth health/source、GT v1.2 数据与门禁等新增用例。

### Changed
- 去重聚合 `AggregatedVuln` 增加 evidence_v2，并在去重时合并证据（默认 `dedup=True`
  不再丢证据）。
- `core/session.py` 的会话 id 改为随机 12 位 hex，避免并发/重启后撞 id。
- 签名靶场 `lab/server.py` 的 `/login` 改为真实校验凭据（含低权账号 `scanner_low`）。
- `data/acceptance_baseline.json` 升至 1.0.10：补登 v2.4.0 已合入的两个真实签名
  （业务端点SQL 注入（报错差分）、调试/测试端点暴露）；基线 1.0.9 → 1.0.10。
  对应 `tests/test_acceptance_baseline.py` 改为在所有插件包中查名，并显式登记动态结果名
  （通用参数注入的 `业务端点…`）。
- 版本基线与依赖：新增 `jsonschema==4.17.3`（dev），内置官方 SARIF 2.1.0 schema。

### Fixed
- **默认去重丢失 evidence_v2**：报告默认 `dedup=True` 时 CONFIRMED 的 evidence_v2 曾全部消失。
- **SARIF 不符合官方 schema**：删除 `result.fixes`（缺 `artifactChanges`，官方 schema 拒收）；
  修复建议仍保留在 rule help 中。
- **GT v1.1 口径错误**：Druid 弱口令不能由「页面存在」推断；R9 无默认口令成功应判 safe；
  R2/R4/R6/R7/R12 真实 success 应判 vulnerable；R7 的 `/index.bak`、`/config.old`
  为真实匿名可达备份；C3 蜜罐诱饵不能当漏洞；批量未授权插件映射到 actuator 探针。
- **认证失败被误判安全**：错误口令/登录墙现在保留为 UNKNOWN（auth_wall）而不是 SAFE。
- **桌面端「为什么是待定 / 带条件重扫」缺数据**：`/api/scan/{id}/results` 的
  `ScanResultDTO` 漏了 `next_action` / `next_action_flag`，UNKNOWN 详情总是回退到
  「需人工复核」且「带条件重扫」无法预填条件。DTO 已补齐并由 `tests/test_api_result_fields.py`
  锁住「to_dict 字段必须全部在 DTO 有位置」。
- **冻结版桌面/CLI exe 验证码 OCR 缺失**：PyInstaller spec 只带 ddddocr 模块、未收集
  ONNX 模型，真实若依 R2 的 `--auth-login` 在桌面端必失败（源码 CLI 却成功）。
  spec 现收集默认旧模型 `common_old.onnx`；构建脚本/发布 workflow 安装并固定
  `ddddocr==1.6.1`、`onnxruntime==1.31.1`；发布 workflow 校验归档内含模型，并新增
  `tests/test_packaging_ocr.py` 防止回归。
- **桌面端「导出 JSON」主题按钮无效**：Tauri 2 WebView 不执行 `<a download>`，点击无保存框/无文件。
  现改走既有 `save_report` 原生保存命令（`saveTextFile`），浏览器/dev 保留 Blob 回退；
  已真实落入 30 token 主题 JSON 并可重新导入。
- **桌面端「项目主页」按钮无效**：`window.open(..., "_blank")` 在 Tauri 2 无响应。新增 Rust
  `open_external` 命令（仅 http/https），桌面端用系统默认浏览器打开，浏览器环境仍回退 `window.open`；
  `desktop/tests/export.test.ts` 补测试。

### 实测与边界
- GT v1.2（candidates-only，GT 可判定条目）：匿名 85.84%、认证视角 90.91%、主口径 90.56%；
  主口径 Precision 91.80%、Recall 96.55%（Wilson 95% 区间见文档）；G3 requires_auth
  确定结论率 100%（20/20），auth 视角 Precision 100%、SAFE 误报 0。
- 本地 nightly 等价验收：vuln/safe/spring 三靶 0 missing、0 unexpected，safe 靶 0 CONFIRMED。
- 请求数预算：v2.4.0 与 v2.5 在同一签名靶场同参数对拍，匿名/认证均 **0 增长**
  （匿名 1021→1021，认证 1022→1022）。
- 本次未修改 82 个检测插件；WP-6～WP-9（P1）按方案 §3.4 裁剪，不纳入 v2.5.0。

## [2.4.0] - 2026-12-07

### 主题：用 8 座真实业务靶场（N1–N8）反推并补齐检出能力

首次以「真实业务系统靶场 + ground truth 逐条对拍」的方式度量检出率：
基线 **1/13（7.7%）**，经 P0+P1 两批改良后达到 **12/13（92%）**，
GT 口径误报从 **9 条清零**。审计方法与逐条证据见 `docs/lab-audit-n1-n8.md`。

### Added
- **N1–N8 审计 P1：认证与越权链能力**（2026-12-07）。GT 检出率 9/13 → **12/13**。
  - `core/login_chain.py` 支持 **集团 SSO 授权码登录**（`/sso/login?account=` → code →
    `/sso/callback` → token）。N1 的本地 `/login` 只剩外壳，缺这条链路时所有需低权
    会话的能力在该站全部退化为 UNKNOWN。
  - `plugins/common/header_auth_bypass.py`（自定义头鉴权绕过）：用户用
    `--auth header="X-Internal-Service: <v>"` 提供内部头后，自动对比「匿名 403 /
    带头 200+业务数据」，把「客服说这是内网接口」变成可复核的 CONFIRMED（N2-03）。
  - `plugins/common/signed_api_bypass.py`（签名接口绕过）：从可访问的备份配置解析
    HMAC 密钥、从 `exclude-urls` 推导 API 前缀、按 7 种 canonical 形式签名重放，
    读到业务数据即 CONFIRMED（N3-05，实测 4000 条客户数据；密钥值不落证据）。
  - `plugins/common/business_data_scope.py`（业务数据越权）：低权账号 + 本人身份
    自举 + 有界 id 梯子，覆盖「数据范围缺失」（N1-03）与「对象级 IDOR」（N4-03）。
- 通用参数注入增加 429 限流退避与早退（WAF 目标不再 506s 空转，收敛到 113s），
  并把「可达」判定收紧为 2xx/5xx —— 401/403/429 不再算「已测试」，避免假 SAFE。

- **N1–N8 靶场审计与 P0 改良**（2026-12-07）：首次用 8 座真实业务靶场（SSO / 微服务 /
  签名接口 / 审批 / WAF 限流 / 多步异步 / 遗留接口）对拍 ground truth，检出率 1/13 → 9/13，
  并清掉 9 条误报。详见 `docs/lab-audit-n1-n8.md`。
- `plugins/common/generic_param_injection.py`（业务端点通用参数注入）：对站点上带查询参数
  的入口（首页链接 + 二层页面 + 内置兜底）注入单引号与多种穿越载荷，用数据库报错差分与
  配置正文特征判定。覆盖 /portal/news?id=1'、/legacy/report?id=1'、download?fileName=../../
  这类**非内置路径**的业务注入（旧实现只能测已知若依路径）。
- `plugins/common/debug_endpoint.py`（调试/测试端点暴露）：/test/debug 等遗留调试接口
  返回 activeProfiles/javaVersion/userDir 等环境字段即 CONFIRMED，证据只列字段名。
- `lib/actuator_paths.py` + actuator 插件前缀自适应：后端不挂站点根时按候选前缀逐个尝试
  （N2 的 /api/portal/actuator/env 因此可检出），且只在 CONFIRMED 时提前返回，
  避免根路径 SAFE 掩盖更深前缀的真暴露。
- 备份文件检测扩展到子目录 × 业务文件名（/backup/application.yml.bak、/legacy/backup/
  report_2021.csv 等），修正旧实现「只拼根目录」导致的错误 SAFE。

### Changed
- 「任意文件上传」按触发维度定级：匿名/未登录 = high（PR:N 原名）；登录后可上传且可回读 =
  medium「任意扩展名上传（需登录）」。此前 admin 正常上传被报成高危未授权写入（5 站误报）。
- 部门树越权增加空列表守卫：treeData 返回 `[]` 时判 UNKNOWN 而非 CONFIRMED
  （4 站误报根因，证据自述「返回 2 字节 JSON」）。
  同时修订 `tests/regression_ruoyi.py` 中 P1-0b 时代的逆断言（原要求空列表判 CONFIRMED）。
- 通用参数注入在注入序列撞 429 时限流退避重试一次（N5 的 20 req/min WAF）。

- Spring Boot 4 Actuator 版本提取：支持 `/actuator/info` 的 `build.version` 与嵌套
  `{"spring-boot":{"version":...}}`，`--components` 可识别 Spring Boot 4.1.2 / 4.0.3 并判 SAFE。
- Spring Boot 仅暴露 `/actuator/health`（不暴露 `/actuator` 根）时的识别兜底：
  识别 health JSON 后按若依版本推断组件版本，避免漏报。
- Nacos 3.x 组件版本识别：新增只读 `/nacos/v3/admin/core/state` 候选，3.2.3 可命中
  QVD-2026-59388；接口可达但无版本时判 UNKNOWN。
- 修复版回归用例：Nacos 3.2.4（403 → SAFE）、JimuReport 2.3.5（401 → SAFE）、
  JeecgBoot 3.9.6（参数绑定 → SAFE），防止“修复版误报”。
- 新增只读 POC：JeecgBoot 导出接口权限缺失（CVE-2025-10978/10979/10980/10981，影响 <=3.8.2）——
  覆盖用户/角色/岗位/租户导出；仅发 GET，不落盘导出文件，无低权账号判 UNKNOWN。
- 离线 CVE 库扩容到 **62 条**（新增 CVE-2025-10978/10979/10976），插件总数 67（jeecgboot 11）。
- 新增只读 POC：JeecgBoot 部门用户列表越权（CVE-2025-10976，影响 <=3.8.2）——
  未登录/低权账号 GET `departId` 差分，证据只输出脱敏用户名；插件总数 68（jeecgboot 12）。
- 新增只读 POC：JeecgBoot `/sys/api` 凭据读取越权（CVE-2026-108677 家族，影响 <=3.9.5）——
  低权账号读 `getUserByName`/`getUserById`/`queryAllUser`，只报 password/email 等字段存在，
  不解密、不输出字段值；插件总数 69（jeecgboot 13），离线 CVE 库 65 条。
- 同 POC 增加未登录 AES 密钥泄露检测：`GET /sys/getEncryptedString` 返回 key/iv 即 CONFIRMED；
  证据不输出密钥值、不解密，密钥泄露与 password 字段可组成解密链。
- 同 POC 扩展 `queryUserRoles`、`getDeptHeadByDepId`、`selectAllById` 与 `getDynamicDbSourceByCode`：
  分别报角色/负责人条数、部门字段名、数据源字段名（dbUrl/dbUsername/dbPassword），不输出值；
  数据源仅尝试 master/default/mysql/business 常见 code。
- 导出 POC 再补 `/sys/comment/exportXls`、`/sys/sysDepartRole/exportXls`（CVE-2026-108887/108888），离线 CVE 71 条。
- 同族只读继续扩展：`/sys/api/getRolesByUserId`（用户角色码）与
  `/system/sysUgroupUser/list、queryById`（用户组成员关系）；只报条数/字段名，不输出角色码或 ID 值。
- 新增只读 POC：JeecgBoot AI 应用定义越权（CVE-2026-108878，影响 <=3.9.5）——
  `/airag/app/listDict` + `queryById` 低权读取 prompt/shareToken 等字段，证据不输出值；
  插件总数 72（jeecgboot 16），离线 CVE 72 条。
- 新增只读 POC：JeecgBoot AI 提示词模板越权（CVE-2026-108664）与 AI 视频/语音生成历史越权
  （CVE-2026-108672）；只报字段名/条数，不输出 prompt/audioUrl；插件总数 74（jeecgboot 18），离线 CVE 74 条。
- 新增只读 POC：JeecgBoot 用户组定义越权（/sys/ugroup/*）、公告附件 ZIP 越权
  （CVE-2026-108676），以及 RuoYi 注册功能开放前置条件（CVE-2026-132286，不创建账号）；
  插件总数 77（ruoyi 25 / jeecgboot 20），离线 CVE 76 条。
- 真实 HTTP 集成测试扩展到 5 个能力族：sys_api、export、depart_head、AI RAG、用户组；
  新增 `tests/test_jeecg_http_integration.py` 的回环服务器用例。
- 本地验收靶场 `lab/real-jeecg-v240/` 扩展 JimuReport 报表目录、Nacos 3.x 鉴权绕过、
  字典 SQLi、部门用户列表；完整扫描器实测 Jeecg vuln 12 个 CONFIRMED、safe 0 误报，
  RuoYi/Nacos 另测 CONFIRMED；报告见 `lab/real-jeecg-v240/VERIFY-v2.4.0.md`。
- JimuReport 报表目录 POC 证据不再输出报表名，只保留条数与分享令牌字段计数。
- 发布候选清单与材料：`RELEASE-READINESS-v2.4.0.md`、`release-notes/v2.4.0.md`（草稿）、
  `docs/release-checklist-v2.4.0.md`；尚未打 tag/发布。
- 新增本地真实 HTTP 集成测试 `tests/test_jeecg_http_integration.py`：回环 ThreadingHTTPServer +
  真实 SessionManager，覆盖登录→token→password/导出/部门负责人 6 条链路；不使用 requests_mock。
- 新增只读 POC：JeecgBoot 部门负责人信息越权（CVE-2026-108635，影响 <=3.9.5）——
  先读部门树取 id，再读部门员工；只输出条数/脱敏姓名/字段名，不输出手机号；插件总数 70（jeecgboot 14）。
- 新增只读 POC：JeecgBoot 部门角色列表越权（CVE-2025-15120，影响 <=3.9.0）——
  低权账号读 getDeptRoleList、getDeptRoleByUserId，只报条数/字段名，不展开角色名/用户 ID；
  插件总数 71（jeecgboot 15），离线 CVE 69 条。

## [2.3.0] - 2026-12-06

### Added
- **RuoYi 4.8.3 组件版本基线**：按官方 pom 补充 `spring-boot 4.1.2 / fastjson 2.0.66` 推断，
  `--components` 在版本未泄漏时也能给出 Spring Boot 4.x 基线（4.x 不在已知 CVE 区间，判 SAFE）。
- **人工复核清单** `docs/manual-review-cves.md`：CVE-2026-108825（authDataScope 提权）、
  CVE-2026-132286（注册批量赋值）、CVE-2026-9580（已撤回自动 POC）的隔离环境验证步骤、
  回滚与静态复核方法。
- Nacos 3.x 默认口令新增 8848 控制台 `POST /nacos/v3/auth/user/login` 回归用例。

## [2.2.2] - 2026-12-06

### Fixed
- **Jeecg 字典 SQL 注入 POC 在 `/jeecg-boot` 上下文下失效**：候选路径探测原先遇到第一个 404
  就停止，标准 JeecgBoot 部署（`/jeecg-boot/sys/...`）会一直 UNKNOWN。改为优先返回 200、
  其次第一个非 404，并新增上下文回退回归用例。

## [2.2.1] - 2026-12-06

### Added
- **JeecgBoot 字典关联查询 SQL 注入 POC**（CVE-2026-144887，影响 ≤3.9.5）：
  只读 `GET /sys/dict/queryTableDataForLinkRecord`，用 `keyValues=1\'` 制造一次 SQL 语法错误做
  报错差分（不 UNION、不 SLEEP、不写库）；接口要求登录时支持 `--surface-account` 低权账号登录后检测，
  无账号判 UNKNOWN 而非 SAFE。

### Fixed
- **撤回 JeecgBoot 登录部门越权 POC（CVE-2026-9580）**：核对源码后发现真实端点是
  `PUT /sys/selectDepart`，会修改当前用户部门（有副作用）；且 v3.9.1/v3.9.2 的
  `LoginController.selectDepart` 实现完全相同，没有可靠的只读差分点。继续保留会产出
  「永远 UNKNOWN」或误导性结论，故从插件注册表移除；CVE 数据仍保留在离线库/组件映射中供人工复核。

### Changed
- 插件清单、能力矩阵、插件计数 SSOT 重新生成；插件总数仍为 66（jeecgboot 10，替换 1 个 POC）。

## [2.2.0] - 2026-12-06

### Added
- **P1 首批 2025–2026 高价值 POC（3 个，均只读探测）**：
  - `Nacos 3.x 管理 API 鉴权绕过`（QVD-2026-59388，影响 3.0.0–3.2.3）：
    匿名只读 `GET /v3/auth/user/list`、`/v3/auth/role/list`，不调用 create/delete/update；
  - `JimuReport 报表目录未授权枚举`（CVE-2026-75479，影响 <=2.3.4）：
    只读 `GET /jmreport/query/report/folder/template`，报告只统计分享令牌数量、不落令牌原文；
  - `JeecgBoot 登录部门越权`（CVE-2026-9580，影响 <=3.9.1）：
    只读 `GET /sys/selectDepart`，不调用 PUT 修改分支。
- 三个 POC 均通过 L1 签名靶场三态用例（CONFIRMED / SAFE / UNKNOWN），并纳入
  `docs/verification-matrix.md`；插件总数 63 → 66（ruoyi 24 / jeecgboot 10）。
- 离线 CVE 库同步扩容到 **59 条 / 36 个组件条目**，组件映射表 41 个组件键（新增 JimuReport）。

### Changed
- 漏洞库维护基线更新：`docs/plugin-maintenance.md`、README / ROADMAP / 插件清单 / 能力矩阵计数同步。

## [2.1.2] - 2026-12-06

### Added
- **P0 漏洞库时效维护链路**：离线 CVE 库补齐 2025–2026 高价值条目（RuoYi 4.8.3、JeecgBoot 3.9.x、
  Nacos 3.x、Thymeleaf），条目新增 `published` / `source` 字段；离线库从 42 条 / 30 组件扩到
  **58 条 / 35 组件条目**，并保证插件引用的 15 个 CVE/CNVD 编号 100% 可离线查询。
- 插件契约新增 `cve_published` / `source` / `last_verified` 维护元数据；新增
  `scripts/check_plugin_freshness.py` 并纳入 CI：校验 CVE 编号是否可离线查询、公布日期与编号年份、
  版本区间格式、插件复核时效（git 提交 >365 天失败、>180 天告警）、离线库是否超过 120 天未更新。
- 新增 `docs/plugin-maintenance.md`：月度情报同步、数据可信口径、发布与验证流程。

### Fixed
- **插件 CVE 误标**：JeecgBoot `queryUserByDepId` SQL 注入由 `CVE-2022-44153`（实为 Rapid SCADA XSS）
  修正为 `CVE-2022-22880`；字典/报表未授权插件移除错误的 `CVE-2023-1454`（该编号属 jmreport SQL 注入）；
  RuoYi dataScope SQL 注入插件移除误用的 `CNVD-2021-01931`（该编号实为任意文件下载）。
- 离线库生成器改为同时读取插件元数据，避免「报告有编号、离线查不到」；`QVD-2026-59388`
  （Nacos 3.x 鉴权绕过，暂无 CVE）与 `XVE-2026-53002` 建立检索别名。
- CI lint job 改为全历史 checkout，插件时效门禁不再被浅克隆掩盖。

## [2.1.1] - 2026-12-06

### Fixed
- **桌面端 UX 缺陷集中修复（15 项）**：逐页真实操作审计后修复，运行时行为与 2.1.0 一致，无破坏性变更。
  - 新建扫描「扫描模式」选中态 CSS 选择器写错（`aria-checked` vs `aria-pressed`），点击模式没有任何视觉反馈；
  - 新建扫描弹窗整体滚动导致底部「开始扫描」被裁切，点被裁区域会命中遮罩直接关闭弹窗、丢失输入；
    改为头部/底部固定、内容区滚动；
  - 设置页服务地址缺少校验且无条件提示保存成功、清空无反馈、「恢复默认」不生效；
    现在非法地址不落库、按探测结果提示、恢复默认立即应用；
  - 更新提示浮层无关闭入口且每页遮挡右下角内容；更新检查无超时（断网卡「检查中…」）、
    自动检查失败完全静默；现增加关闭按钮、12s 超时与失败提示，并复位下载进度；
  - 报告中心所选格式与任务实际格式不匹配时「生成并下载」静默无反应；格式按钮按任务可用性置灰，
    切换任务自动收敛已选格式；取消保存即中止整批；「最近导出」跨页保留；
  - 扫描完成瞬间「已用时」显示 `00:00:00`（WS `status:done` 早于 `complete` 到达）；
  - WebSocket 退避 6 次放弃后无重连入口；运行中显示「重连」按钮；
  - Ctrl+K 打开命令面板后无法再按 Ctrl+K 关闭；
  - 「重置操作员」静默把已关闭的播报/音效重新打开；
  - 漏洞库分类计数不随严重度/关键词变化，0 结果无清除入口；改为分面计数并新增「清除筛选」；
  - 取消/失败任务被误标「历史报告已失效」，页头统计口径不准；
  - 设置开关 `role=switch` 改用 `aria-checked`（读屏可正确播报）；
  - 命令面板补充 combobox / `aria-activedescendant` 语义。
- **回归**：桌面端新增/更新自动化测试（18 个文件 / 178 用例全过），并附真实 CDP 操作回归脚本与截图。

## [2.1.0] - 2026-12-05

### Fixed
- **Tauri 双端版本漂移阻断桌面发布**：Dependabot 把 `@tauri-apps/api` / `@tauri-apps/cli`
  升到 2.13.0，Rust `tauri` 仍是 2.12.7，`tauri build` 在版本检查阶段直接失败。
  现 Rust 侧升 `tauri 2.13.0` / `tauri-build 2.8.0` / `tauri-plugin 2.8.0` /
  `tauri-plugin-dialog 2.9.0`，npm 侧补 `@tauri-apps/plugin-dialog 2.9.0`，
  Tauri 生态全部 minor 对齐；本地 `tauri build --no-bundle` 已验证可产出 exe。
- **桌面端 hooks 依赖警告**：`CommandPalette` 移除模块常量 `NAV` 的多余依赖，
  `widgets.tsx` 的同步 effect 改为依赖整个 `prefs`，不再漏 `progress` 等字段。
- **工具链 pin 三处漂移**：`pyproject.toml` 的 `[dev]` 写 `ruff==0.17.6`、CI 装 `ruff==0.17.4`、
  `requirements-dev.txt` 干脆没声明 ruff/mypy——而三处注释都写着「必须与 ci.yml 完全一致」。
  `ruff format` 的输出随版本演进，版本不一致会让「本地已格式化」的文件在 CI 的
  `ruff format --check` 上返红。现统一为 ruff 0.17.6 + mypy 2.4.1（三处同源），
  并新增 `scripts/check_toolchain_pins.py` 在 CI 里断言，注释不再承担门禁职责。
- **mypy 门禁在本地不可用**：本地 venv 里的 numpy 经 `core/report_xlsx.py → openpyxl → numpy`
  进入 import 链，numpy 2.5 的 stub 使用 3.12 才有的 `type` 语句，在 `python_version = 3.10`
  的分析目标下直接报语法错，把 `mypy core/ --strict` 整体打断；CI 环境干净所以不报——
  典型的「本地红、CI 绿」。现启用 mypy 的 `no_site_packages`：类型检查只取决于仓库内容，
  不取决于本地 venv 碰巧装了什么（numpy 不是本项目依赖）。
- **`core/loader.py` 的 entry_points 兼容分支绑死 3.10**：3.8/3.9 走的 `entry_points().get(...)`
  在 3.12 的 typeshed 上已无 `.get` 属性，写死的 `# type: ignore[arg-type]` 在 3.12 目标下不再匹配。
  改用 `getattr` 兜底，三种 Python 版本都成立，且不依赖任何 `type: ignore`。
- **`requirements-dev.txt` 缺 `pytest-benchmark`**：该包只在 `pyproject [dev]` 里声明，
  CI 按 `requirements-dev.txt` 安装 → 装不到 → `tests/test_benchmark.py` 的 8 个基准用例
  被 `skipif` 静默跳过，而本地在跑。两边测试集合不一致。现补入，CI 与本地集合对齐。
- **lib/ 的 strict 门禁从未真正生效过**：pyproject 对 `lib.*` 设了 `ignore_errors = true`，
  而 CI 的门禁命令是 `mypy lib/output.py lib/soft404.py --strict ...` —— **被点名的模块同样被豁免吞掉**，
  这条命令永远返回 Success。红跑自证：往 lib/output.py 塞一个未标注类型的函数，该命令依然报 Success。
  也就是说，项目文档里「lib/output.py、lib/soft404.py 已按 strict 清零并纳入 CI 硬门禁」这句话，
  **从来没有为真**。现改为由 `scripts/run_mypy_strict.py` 用**不带豁免的独立配置**检查，豁免够不着它们。
- **CI 不可复现：开发依赖浮动，上游一发布就红**（2026-12-05 实测）：开发依赖原本全是浮动约束
  （`fastapi>=0.100` 等），CI 每次都装「当下最新」——CI 装到 `opentelemetry-api 1.46.0`，
  而它把 `get_logger` 的参数改成 keyword-only，`fastapi 0.165.1` 仍按位置传参
  → API 测试全线 `TypeError`；而本地装的是 1.45.1，完全正常，**无法从本地复现**。
  现把全部开发依赖精确锁版，并显式锁住传递依赖 `opentelemetry-api`（传递依赖不写出来就没人看得见这个 pin）。
- **`lib/reachability.py` 有一处被静默覆盖的死常量**：`_LOGIN_PAGE_MARKERS` 被赋值两次——
  第 281 行是 4 个精确标记（含「若依后台管理」），第 293 行是 10 个泛化标记，后者直接覆盖前者，
  前者从未参与过任何判断。现删除死赋值（**运行时行为完全不变**：生效的本来就是后面那组）；
  「两套标记哪套更合适」涉及判定语义变更，另开议题，不在类型轮次里顺手改。
- **四处「伪单元测试」的真网络依赖**（2026-12-05 禁网护栏扫出，此前一直隐性存在）：
  - `tests/test_orchestrator.py::test_build_waf_bypass_*`：`_build_waf_bypass` 内部会对
    目标域名的 16 个子域名做**真实 DNS 解析**（源站 IP 探测），而用例只关心协调器是否构造成功。
  - `tests/test_recon.py::test_dns_verify_fails_silently`：只挡了 `socket.gethostbyname`，
    而 `_dns_resolve` 在 gaierror 后会回退 `getaddrinfo` 查 AAAA 记录——等于每次真解析 DNS。
  - `tests/test_cve_sync_ghsa.py::test_both_miss_returns_none`：回退链是
    NVD → GHSA → **CNVD（真发 HTTPS 到 www.cnvd.org.cn）** → 离线库，用例只挡了前两级。
  - `tests/test_fp_baseline.py` / `tests/test_logging_hygiene.py`：全插件基线里含
    Redis / MinIO / RocketMQ 的 socket 探测，属**有意为之**，改为显式标记。
- **关闭验证码的若依站点被误判为「有验证码」**：RuoYi-Vue 在 `captchaEnabled=false` 时
  `/captchaImage` 仍返回 200 + 空 `img`，旧逻辑只要 JSON 里出现 `img` 键就判存在验证码，
  随后 OCR 空图失败并上报 `captcha_infra`——所有需要登录/低权账号的插件（重置密码越权、
  部门树越权、定时任务权限类）一律降级为 UNKNOWN。现先看 `captchaEnabled is False`
  并按无验证码处理。回归用例：`tests/test_captcha_solver.py::test_detect_captcha_disabled_json`。
- **`path_scope="both"` 的双探分支从未生效，文档类插件在分离版站点系统性判 SAFE**
  （2026-12-05 复跑实验暴露）：引擎先把 `both` 的基准裁成站点根，再拿它和站点根比较，
  条件恒假 → 实际只探了根路径。后果是 R6/R7/R9 的 `/prod-api/v3/api-docs`（真实
  OpenAPI 文档）、R10 的 `/jeecg-boot/doc.html` 全部判「确认不存在」，而 GT 独立
  探测证明它们就在那里。现改为按 `_both_bases()` 对「API 前缀基准 + 站点根」各探
  一次取更严重者；JeecgBoot 的基准会被 `plugin_target_for()` 裁回站点根，故额外用
  探测到的 `api_base` 补一份 context-path 基准。
- **强指纹只加载 CMS 专项包，Actuator 类插件连探都不探**：`cms=ruoyi` 置信度 1.0 时
  只加载 `plugins.ruoyi`，而若依本身就是 Spring Boot 应用。R7 实测
  `/prod-api/actuator/env` 返回 35 KB 真实 env，扫描器却因为没加载 `plugins.spring`
  只能记为 MISSING。现对 ruoyi / jeecgboot / yudao 三个 Spring Boot 系 CMS 始终并跑
  `plugins.spring`（按类对象去重，幂等）。

### Changed
- **桌面端重构为「描边波普 · INK & POP」**：7 个页面（总览 / 扫描现场 / 漏洞库 / 资产管理 /
  报告中心 / 定时任务 / 设置）全部换成新设计系统，新增命令面板（Ctrl K）、Toast、枚依看板、
  结果明细与插件抽屉；四套预设主题 + 自定义主题，三态印章在颜色 / 形状 / 文案上保持分离。
  删除旧 `Topbar`、`charts`、`ui`、`SchedulePanel`、`persona.css` 与演示数据，`echarts`
  依赖同步移除；页面全部改读真实 REST/WS。原型源码在 `design/desktop-redesign/`，
  生成的单文件 `index.html` 与 `.cache/` 不入库。
- **桌面端测试补齐**：新增命令面板、枚依看板、Toast、浮层焦点陷阱、枚依状态机与结果读取
  共 34 个用例，桌面测试从 114 增至 **157**；`lint` 的两条 hooks 依赖警告同时归零。
- **桌面 CI 补两道门禁**：`desktop-lint` 新增 `check:tauri`，比对 `package-lock.json` 与
  `Cargo.lock` 中 Tauri 各包的 major.minor，单边 Dependabot 升级会在 PR 阶段失败；
  `desktop-release` 的 `workflow_dispatch` 支持分支触发（ref 名清洗为文件名安全值，
  更新清单等 release-only 步骤在非 tag 下跳过），不再因 `feat/xxx` 里的斜杠中断产物收集。
- **检出能力矩阵门禁归零**：`verification_matrix.py --check --max-none 13` → `3`（实测值）
  → **`0`**。66 个插件源码文件（含 3 个链步骤类）现已全部有自动化验证证据，
  新增插件若不配套验证证据，CI 直接失败——从根上杜绝「插件数涨、验证覆盖率降」。
- **桌面端遗留收口**（v2.1 C4 / #114）：`desktop/scripts` 三个验收脚本按「描边波普」
  新版 DOM 重写并真跑通过（`verify-persona.cjs` 13/13、`verify-batches.cjs` 14/14、
  `capture-readme-shots.cjs` 六页全部产出）；README 六张截图按 1440×900@2x 重拍。
  新增 `scripts/rebuild_reports.py`：默认 **dry-run 只预览**，`--apply` 后逐个确认
  （`--yes` 才批量放行），已用它对线上库的 14 个历史失效报告做一次性重建（14 成功 /
  0 失败），报告中心不再出现「可重建」标记。设置页挂件避让与文案沿用 #119 的实现。
- **离线 CVE 库扩容到 30 个组件**（v2.1 C1 / #111）：`data/component_cve_map.json` 新增
  nginx / apache-httpd / phpmyadmin / confluence / jira / gitlab / rocketmq / h2 /
  zabbix / harbor / sonarqube / skywalking / openresty / activemq，并补齐 consul /
  rabbitmq / xxl-job 的 CVE 条目；每条 CVE 的 CVSS 与影响区间均经 NVD API 核验。
  离线库从 20 条 → **42 条 / 30 个组件**。新增 `data/cve_aliases.json` 保存 OSV 可核验的
  GHSA/BIT 别名（11 条），并让 `build_offline_cve.py` 在**普通重建**时也带上别名
  （此前只能靠 `--merge` 保留、重建即丢）。CNVD 站点对自动化请求返回 521 + JS 挑战、
  无权威批量映射源，未编造 CNVD 别名，口径见 `docs/version-matrix.md` §9。
- **验证级别升级：23 个 high 插件从 L1 升到 L2**（v2.1 A5 / #109）。新增 5 个真实响应
  靶场（`lab/real-ruoyi-response`、`lab/real-jeecg`、`lab/real-nacos`、`lab/real-common`、
  `lab/real-yudao`）并给 `lab/real-spring` 补 Spring Cloud Config 响应；Redis 用真实
  `redis:7-alpine` 容器验证。矩阵从 **L3 10 / L2 11 / L1 45** 变为 **L3 10 / L2 34 / L1 22**，
  `severity=high` 已无 L1 插件。证据与复跑命令见 `lab/REAL-RESPONSE-V21.md`。
  验证过程**没有为了让插件命中而放宽判定**：唯一代码改动是上面那条验证码缺陷修复
  （不放宽它，低权账号登录根本走不到被测端点）。`docs/verification-matrix.md` 已重生成。
- **CI 启用禁网严格档**：`RUOYI_SCAN_TEST_STRICT_NETWORK=1`。测试期间任何真实外网连接
  都会被立刻拦下并让本次运行失败，「漏 mock → 真连外网 → 撞 30s 超时 → CI 随机红」
  这条链被从根上切断。
- **ruff format 门禁覆盖 tests/**：此前 21 个测试文件长期只过 lint 不过 format。
- **lib/ strict 化覆盖 24 个模块**（约占 lib/ 一半语句）：模块清单是**单一事实源**
  （pyproject `[tool.mypy-strict].modules`），由脚本在 CI 消费，不在 ci.yml 里重复列——
  清单分散在两处迟早漂移（本项目在 ruff pin 上已经吃过一次亏）。
- **开发依赖精确锁版（==）**：`requirements-dev.txt` 与 `pyproject [dev]` 逐项一致，
  `scripts/check_deps.py` 新增两条门禁（必须精确 pin；两处清单的包集合与版本必须一致）。
  红跑自证：把 pytest 改回 `>=9.2.0` → 门禁 exit 1 并点名。
- **lab/ / tools/ / build/ 显式豁免**：这些非分发代码会被 import 链带进 strict 检查
  （`lib/ai_validate.py` 会把 `lab/server.py` 的 85 个错误一起带进来），豁免范围写进配置，
  而不是靠「恰好没被 import 到」来保证它们不出现。
- **发布工程落地（v2.1 D / #117）**：5 个版本位统一到 **2.1.0**；`release-notes/v2.1.0.md`
  由开发期草稿转为正式发布说明；新增 `docs/MIGRATION_2.1.md`（本版无破坏性变更，只含 v3.0
  预告）；验收基线 `1.0.8 → 1.0.9`——在 v2.1 代码上重跑三座签名靶场（ruoyi vuln / ruoyi safe /
  spring vuln），CONFIRMED 集合与基线完全一致、safe 零误报，故 `expected_confirmed` /
  `allowed_confirmed` 无需增删。Tauri 签名与 `latest.json` / `version.json` 由 tag 触发的
  `desktop-release.yml` 生成，私钥只在仓库 Secret。

### Added
- **UNKNOWN 一键「带条件重扫」闭环**（v2.1 A4 / #123）：报告逐条给出的
  `next_action_flag` 现在能变成一次真实的扫描。后端 `POST /api/scan` 新增
  `auth_login`（`user:pass`）、`auth_cookie`、`surface_account`、`time_budget`；
  口令在**扫描线程内**登录（慢目标不会阻塞 API 事件循环），凭据不落盘、不进报告、
  不进任务快照（`ScanTask.to_dict()` 仍只暴露 target/mode/统计）。桌面端新建扫描
  新增「认证与预算」区块，待定项的详情抽屉加了「带条件重扫」按钮：把建议参数
  （预算 / 超时 / 强制绕过 WAF）预填进弹窗，**占位口令 `user:pass` 绝不预填**
  （把占位符当凭据提交只会换回一个假的 failed）。
- **桌面端字体 / 素材合规基线**：加入得意黑 Smiley Sans 的 SIL OFL 1.1 全文，
  设置「关于」页可直接展开查看；`make-assets.mjs` 默认保留原图右下角「AI生成」水印，
  只有显式 `CROP_WATERMARK=1` 才裁切；关于页注明枚依头像与贴纸为 AI 生成素材。
- **`tests/conftest.py` 禁网护栏**（autouse）：非回环地址的 `connect` / `connect_ex` /
  `create_connection` / `getaddrinfo` / `gethostbyname` 一律抛 `OutboundNetworkBlocked`
  （继承 `OSError`，插件既有的 `except OSError` 分支照常把它当「网络失败」，
  插件语义不变，但失败是**立刻**发生的而不是等满超时）。
  回环地址放行（本地监听型测试需要真实 socket）；
  显式标记 `@pytest.mark.allow_network_attempt`（有意走网络失败路径）与
  `@pytest.mark.allow_network`（真需要外网，默认跳过）两种例外。
  被拦截的连接会在会话末尾汇总列出。
- **`tests/test_plugin_evidence_closure.py`**（17 个用例）：为此前零验证证据的三个插件补
  正/负样本断言——`jeecgboot/jmreport_list_unauth`（含 result 包装形态与登录页不误报）、
  `chain/defaultpw_to_webshell_steps`（验证码开启即中止、口令成功带出 token、上传 JSP 分级）、
  `chain/sql_to_rce_steps`（报错注入取库名、读配置掩码口令、定时任务 RCE 特征）。
- **`scripts/run_mypy_strict.py`**（CI 门禁）：按 pyproject 的 strict 清单逐模块检查，
  用不带豁免的独立配置；`--only lib.<模块>` 用于新增模块前的单模块预检，`--list` 打印清单。
- **`scripts/check_toolchain_pins.py`**（CI 门禁）：断言 `pyproject [dev]` / `requirements-dev.txt` /
  `.github/workflows/ci.yml` 三处的 ruff / mypy pin 完全一致且显式 pin，杜绝同类漂移复发。
- **`scripts/setup_dev_env.py`**：本地开发环境体检 / 重建。`--check` 做三件事——
  逐个核对 `requirements-dev.txt` 的依赖是否装齐（`==` 约束的还比版本号）、
  核对 CI 门禁脚本是否齐备、实跑一次 `mypy core/ --strict` 门禁；
  `--install` 创建虚拟环境并安装开发依赖，**默认拒绝覆盖已存在的 `.venv`**（要覆盖须显式 `--force`）。
  目标是让「本地绿」与「CI 绿」成为同一件事，而不是两套各自为政的巧合。
  上线即抓出一处漏装：本地 venv **没有 pytest-asyncio**（`requirements-dev.txt` 声明了 `>=0.21`），
  即「声明了但没装」——此前没人发现，是因为没人对过账。

## [2.0.0] - 2026-11-20

### Removed
- **Web 控制台**（`web/index.html`、`--serve` 的静态挂载、桌面引擎打包条目）：它无法在
  `--api-key` 下完成 WebSocket 鉴权，且被 `pyproject.toml` 排除出 wheel——"源码可用、
  安装即消失"。人机界面统一为桌面端，服务侧保留 REST/WS 与 `/docs` 交互文档。
  **破坏性变更**：`http://host:port/` 不再返回控制台页面，请改用桌面端或 `/docs`。
- **`--lang` 与 `lib/i18n.py`（D23）**：自 2026-07 引入起从未接线（全仓无 `args.lang`），
  报告模板固定 `zh-CN`，文档却宣称支持中英切换。
- **`--cache` / `--cache-ttl` / `--cache-db` / `--cache-stats` / `--cache-clear` /
  `--cache-clear-all` 与 `lib/cache.py`（D37）**：主扫描链路从不读写缓存，
  `data/scan_cache.db` 恒为空，统计/清理命令作用于一个永远不会被写入的库。
- **`--web-ui` / `--web-ui-output` / `--web-ui-api` 与 `lib/web_ui.py`（D35）**：生成页
  连接 `/ws/scan`（现行路由为 `/ws/scan/{task_id}`）、停止任务走 `POST /api/scan/{id}/stop`
  （现行为 `DELETE /api/scan/{id}`），产物无托管方。
- **`--no-components`**：与 `--components` 默认关闭的语义矛盾，且无任何消费方。
- **`[async]` extra 与 `async_http_get/post`**：aiohttp 仅被这两个零调用函数引用；
  `--async` 实际是批量模式的 ThreadPool 并发，单目标下现在会显式提示"仅 -f 生效"。
- **`generate_plugin_template` 与 `--plugin-new`**：与 `init_plugin_file` /
  `--plugin-init` 并存的第二套生成器与入口（骨架不一致）；保留 `--plugin-init` 单入口。
- **死配置**：`JOB_JSESSIONID`（D1 登录链后 0 引用）、`WafBypass` 配置类（6 个常量全仓 0 引用）、
  `RuoYiAuth.REMEMBER_ME/CAPTCHA_MODE`、`config/settings.py` 中重复的 `REDIS_PORT` 赋值。
- **桌面端 `desktop/img/` 11 张重复头像**：与 `desktop/src/assets/avatars/` SHA256 逐字节相同，
  代码只引用后者（3.4 MB）。
- **`api/ws/events.py`**：事件常量表无任何生产导入，且只登记 10 类（编排层实际发 17+ 类），
  作为"合法事件清单"反而误导；唯一测试只断言自身长度。已连同测试删除。
- **`lib/distributed.StandaloneDistributor` / `run_distributed_standalone_mode`**：
  CLI 的 standalone 模式明确"刻意不复用"（会吞异常），该实现只剩测试在跑；已删除，
  单机分发集中在 `cli/distributed_runner._run_standalone`。
- 上述删除同步移除了约 51 个只覆盖已删功能的测试（缓存 / Web UI / i18n /
  StandaloneDistributor 等）；替代实现 `_run_standalone` 已补 3 个失败语义用例
  （全成功 / 部分失败 / 全失败），不再以"删了实现也删了测试"收尾。

### Added
- **在线更新（桌面端 + CLI）**：
  - 桌面端接入 Tauri updater，启动后自动检查 GitHub Release `latest.json`，设置页可手动检查/下载安装；
    更新包使用编译期内置 Ed25519 公钥验签，安装完成自动重启；
  - CLI 新增 `--check-update` / `--self-update`：pip 安装版走当前解释器 pip 升级，
    Windows 单文件 exe 下载后校验 sha256、延迟替换并重启；支持 `--update-url` 镜像地址；
  - 发布流程新增 `version.json` 与 `latest.json` 生成、Tauri 签名产物上传；
    签名私钥通过 CI Secret `TAURI_SIGNING_PRIVATE_KEY` 注入，不入库。
- **爆破安全默认值**：`--pass-level` 默认从 `full` 改为 `top100`，完整字典需显式开启；Druid 爆破检测 429/账号锁定/验证码并主动停止，返回 `UNKNOWN(brute_blocked)` 而不是误判 SAFE；R1/R2 带认证扫描结果集不变（6/5 CONFIRMED）。
- **性能：无登录页跳过 brute + 插件级成本归因 + request_count 修正**：
  - 登录页探测（根/登录/认证/Druid 路径）明确为无登录页时，引擎跳过 `requires_login_page` 爆破插件；
    R11 类 Spring API 负样本的 `-u` 请求从 **7,185 → 927**，墙钟 41.6s → 8.2s，结果集逐项不变；
  - `RequestCounter` 由主会话、recon、anonymous、isolated auth 会话共享，报告 request_count 不再漏计；
  - 每个插件记录 `{plugin, duration_ms, requests}`，写入报告 `plugin_metrics` 与 `plugin_metric` 事件；
  - 批量报告修正用 `len(results)` 冒充请求数的问题，改用真实摘要。
- **Cloud 能力包（R8 / RuoYi-Cloud）**：
  - `cloud_gateway_routes`：匿名读取 `/actuator/gateway/routes`，解析 11 条路由并缓存 Cloud profile；
  - `cloud_nacos_default_password`：Cloud 目标探测同主机 8080/8848，验证 Nacos `nacos/nacos` 控制台默认口令；
  - `lib/cloud_routes.py`：解析网关路由并生成单机→Cloud 路径别名，job/gen 插件在单机路径不存在时自动回退
    `/schedule/job`、`/code/gen` 及 `/ruoyi-gen/gen` 服务发现别名。
- **OAST 扫描侧接线（`--oast`）**：编排器自动启动 HTTP 回调监听与按需 TCP 监听，
  插件通过 `session.oast_client` 获取唯一 interaction。
  - Log4j JNDI：`${jndi:ldap://...}` 只触发 lookup，TCP 连接即 CONFIRMED，不加载远程类；
  - 盲 SSRF / 盲 XXE：HTTP 回调命中才 CONFIRMED，未回调写 `UNKNOWN(oast_no_callback)`；
  - 新增 `requires_oast` 插件能力声明：未启用 `--oast` 时加载期过滤，不产生噪声 UNKNOWN；
  - 支持 `--oast-host` / `--oast-bind` / `--oast-port` / `--oast-timeout`，API 模型同步。
- `tests/test_cli_flag_consumers.py`：AST 门禁——每个 `add_argument` 必须有 `args.<dest>`
  消费方（模式开关与 argparse 内建动作白名单），防止"开关在、功能无"的债复发。
- 框架注册门禁新增 `--category` 派生检查（v1.6 WP-R 的漏网处，此前 `--plugin-init
  --category jeecgboot` 会被 argparse 拒绝）。

### Changed
- **`--category` 更名为 `--framework`**（旧名保留为兼容别名）：它一直只服务于插件脚手架，
  与插件自身的 `category`（vuln/recon/brute）同名不同义。choices 从 `known_categories()` 派生。
- **`--proxy-file` / `--proxy-rotate` 真正接线**：`ScanRequest` 新增 `proxy_file` /
  `proxy_strategy`，orchestrator 构造 `ProxyPool` 并注入主会话与 recon 临时会话；
  文件为空/不可读时回退固定代理。此前 `--proxy-file` 只用于"跳过预检"。
- `--logic-concurrency` 接线到 `RaceConditionDetector`（此前参数无消费方）。
- `--remediation` 单独调用（无扫描目标）时显式报错并退出 2，不再打 banner 后静默 exit 0。
- `--help` 手写表补登 `--time-budget`，并同步移除上述已删开关。
- 插件发现：`plugin_list` 不再兼容字符串形式（5 个插件包均已使用类对象）；
  PyInstaller 冻结回退清单补上 `plugins.yudao`（此前漏项会在冻结环境静默少一个包）。
- 插件脚手架模板补充 `unknown_reason` 示例，与 v1.7 三态契约一致。

### Changed（可读性重构 · 第一批）
- **模块重命名**（消除四组同词异义）：`lib/reporter` → `lib/output`、
  `core/cache` → `core/fingerprint_cache`、`core/auth_chain` → `core/login_chain`、
  `core/chain` → `chains/engine`、`lib/auth_scan` → `lib/auth_inject`、
  `lib/surface` → `lib/surface_inventory`、`lib/scan_templates` → `lib/scan_profiles`、
  `lib/report_template` → `lib/report_docx_template`。**破坏性变更**：第三方代码若直接
  import 旧模块名需同步修改。
- **CLI 收口**：删除 `--plugin-new`（只保留 `--plugin-init`）；`--category` 更名为
  `--framework`（旧名保留为兼容别名，dest 为 `framework`）。
- **帮助文本改由 `build_parser()` 自动生成**，删除 108 行手写参数表，消除双事实源。
  **输出格式变化**：`-h/--help` 从手工平铺改为按参数组分组；参数集合不变，但解析
  帮助文本的脚本需要适配。
- **测试文件按行为命名**：38 个 `test_d*/f*` 工单号文件改为行为名（如
  `test_d7_engine` → `test_engine_contract`），CI 引用同步更新。
- 新增接手文档：[CONCEPTS.md](docs/CONCEPTS.md)、[READING_PATH.md](docs/READING_PATH.md)、
  [NAMING.md](docs/NAMING.md)，并接入文档站导航。
- 关键模块补统一文件头（职责 / 层 / 上下游 / 先读链接）。

### Changed（可读性重构 · 第二批）
- **编排层拆函数**：`ScanOrchestrator._run` 从 **812 行降到 282 行**，抽出
  `_stage_portscan` / `_stage_recon` / `_stage_session` / `_stage_reachability` /
  `_stage_fingerprint` / `_stage_capabilities` / `_stage_load_plugins`
  （含 `_load_routed_plugins` / `_load_extension_plugins`）/ `_stage_degrade` /
  `_stage_report`。事件顺序、异常路径与 finally 关闭会话的语义保持不变。
- **CLI 命令归属**：`--plugin-export/manifest/update` 移到 `cli/plugin_runner.py`，
  `--nuclei-validate` 移到 `cli/tool_runner.py`；`dispatcher` 直接从归属模块导入，
  删除 `cli/runner.py` 的门面重导出（`__all__` 只保留扫描主流程）。
- **`run_mode` 从 332 行降到 202 行**：报告生成与后处理抽到 `cli/reporting.py`
  （`run_cli_report` + `_run_report_postprocess`），CLI 与 API 的报告分工更明确。
- **新增架构门禁** `tests/test_architecture.py`：
  依赖方向（common 不依赖上层；core/lib/plugins/chains 不反向依赖 cli/api）、
  新增函数 ≤150 行（存量巨函数白名单，只减不增）、`--help` 必须覆盖全部长选项。

### Fixed
- **`--ai` 的框架选择静默失效**：`lib/ai_generator.py` 仍读旧 dest `args.category`，
  `--ai x --framework jeecgboot` 会回退到 ruoyi；已改读 `args.framework`，并加
  `getattr(args, ...)` 字面量与 parser dest 的一致性门禁。
- **隔离/匿名会话绕过代理**：`core/login_chain.isolated_auth_session` 现在继承父会话的
  `proxy` / `proxy_pool`；部门树越权插件的匿名基线改用 `session.anonymous()`，
  `--proxy` 下的登录、取证与匿名探测请求不再直连。
- **会话初始化异常泄漏连接池**：`_stage_session` 在建会话后、返回前若抛异常会先
  `close()` 再抛出；补回归用例。
- **fingerprint / waf 事件快照时序**：`task.fingerprint` / `task.waf_info` 在事件发出前
  赋值，API 的 `update_task_dict` 不会再写入空指纹/空 WAF。
- 过期注释与文档引用：`core/models.py`（文件早已迁至 `common/models.py`）、
  `_log`"历史遗留"注释、`ScanRequest.auth`"重复声明"注释。
- README / usage / wiki / 命令手册中关于 Web 控制台、`--lang`、结果缓存、Web UI、
  `[async]` 的过期描述；`lib/` 模块数量改为不写死（避免再次漂移）。

## [1.8.0] - 2026-11-17

### Added
- **请求级限速（`--rate-scope`）**：`--rate` 默认改为「每秒 HTTP 请求数」，令牌桶挂在
  `SessionManager._send` 统一请求出口；引擎与会话共用 `lib/rate_limit.TokenBucket`，
  避免同一算法两份实现漂移。一次扫描的**主会话 + recon 临时会话 + 匿名探测会话**
  共享同一个桶，`--rate-scope plugin` 可退回 v1.7.1 的「每秒插件启动数」旧行为。
- **攻击面回流（D14）**：新增 `lib/surface.SurfaceInventory`（去重、归一化、200 条上限与
  `truncated` 标记）；`_run_recon` 的爬虫页面与 JS 端点写入 `session.surface`；新增
  `plugins/common/surface_sweep`（`category="recon"`，只做盘点、恒定 UNKNOWN，绝不输出
  CONFIRMED）。`PluginBase.consumes_surface` 与引擎侧「空清单强制
  UNKNOWN(insufficient_evidence)」同批落地（避免重演 v1.6「只声明留 TODO」的回归）。
- **时间盲注（`--time-based`）**：新增 `lib/timing`（`measure` / `median` / `classify`：
  三次采样中位数 + 双向差分 + 0.7 系数，慢站/抖动/超时分别归到 SAFE/UNKNOWN）；
  新增 `plugins/ruoyi/sql_blind_time`（`/system/dept/list` 的 `params[dataScope]`，
  `if(1=1,sleep(3),0)` 与 `if(1=2,sleep(3),0)` 请求形状完全一致，只差恒真假条件）。
  默认关闭（一轮最坏约 25 秒），仅 `--time-based` 或显式调用时执行；
  `session.deadline` 使插件在预算不足时零请求退出。

### Changed
- **`--rate` 语义变更（可见行为变化）**：v1.7.1 下 `--rate` 实际限制的是「插件启动速率」，
  与 `--help` 宣称的「每秒请求数」不符；v1.8 起默认按 HTTP 请求限速，扫描会比旧版慢但更
  接近配置预期。需要旧行为请显式加 `--rate-scope plugin`。
- `--help` 手写帮助表补登 `--rate-scope`，并修正 `--rate` 文案。
- `plugins/spring/cloud_function_rce` 的计时改走 `lib.timing.measure`（阈值与结论不变；
  单次采样场景不复用 `classify`，避免「至少 2 次成立」把既有 CONFIRMED 降级）。

### Fixed
- `SessionManager.anonymous()` 未继承 `rate` / `rate_scope` / `limiter`，导致匿名探测路径
  （如攻击面盘点最多 200 条端点）完全绕过请求级限速；现与父会话共享同一令牌桶。
- `core.login_chain.isolated_auth_session` 同样直接建会话、不带限速参数，四个需鉴权插件
  （`job_invoke_target` / `cve_2025_70986_select_dept_tree` / `default_password` /
  `cve_2025_46174_resetpwd_scope`）在扫描中的登录与后续取证请求会绕过 `--rate`。现新增
  可选 `parent` 参数继承父会话的 `rate` / `rate_scope` / 同一令牌桶，调用点补传
  `parent=session`；不传 `parent` 时行为不变（不限速），保持向后兼容。
  `login_with_password` 属扫描前 CLI 登录，不在扫描流量内，未纳入。
- `sql_blind_time` 预算检查按最坏一轮（前置 1 + 对照 3 + 探测 3 + 补采样 2 = 8 次请求）
  估算约 25 秒，避免超出 `--time-budget` 最多 10 秒。
- 合并引入的 `SessionManager.deadline` 重复声明已去除。

### Tests
- 新增 `tests/test_rate_limit_request.py`（假时钟令牌桶、窗口边界、多线程、共享桶、
  匿名会话继承）、`tests/test_surface.py`、`tests/test_timing.py`（含「慢站不得
  CONFIRMED」负样本）；`tests/test_plugin_unknown_contract.py` 增加空清单契约用例；
  版本矩阵/插件计数类用例随新增插件同步 +1。

### 已知限制
- 时间盲注默认不进 CI / nightly 靶场基线（`--time-based` 关闭时被 orchestrator 按模块路径
  过滤）；由 `scripts/run_all_acceptance.py` 的三类人工验收（正样本 / 负样本 / chaos 慢站）
  作为发布前卡点。
- `--rate` 与 `--time-based` 同时开启时，限速等待会计入 `measure` 的计时窗口；单线程
  下因差分抵消不致命，多线程 + 限速叠加时建议改用 `--rate-scope plugin` 或降低并发。

## [1.7.1] - 2026-11-16

### Fixed
- **去重聚合丢失 `unknown_reason`**：`AggregatedVuln` 未透传 v1.7 新增的 `unknown_reason`，
  默认 `dedup=True` 下所有报告（JSON/CSV/HTML/PDF/Word/Excel/SARIF）的「未判定原因」列/
  属性恒为空。已在 `AggregatedVuln` 字段、`to_dict()` 与 `aggregate()` 中补齐；
  CONFIRMED/SAFE 结果保持空值。
- **历史原因码白名单误归类**：`低权账号 X 登录成功…空列表不能证明越权` 被
  `lib/unknown_reasons.py` 按子串「低权账号」误归为 `no_lowpriv`。已收窄为
  「缺少低权账号 / surface-account」，并把成功但无数据的证据归到
  `insufficient_evidence`；部门树越权插件的各个 UNKNOWN 分支也改为显式写原因码。
- **回归测试加严**：`test_report_column_present` 改为校验 CSV 的「未判定原因」列本身
  （旧断言只查整行字符串，证据里的「登录墙拦截」会让测试误绿）；
  新增去重透传与「低权账号成功 ≠ 缺账号」用例。
- **C3 蜜罐 B 类误报（既有缺陷，经 v1.6.0 复跑确认非 v1.7 回归）**：
  - `RuoYi Swagger 未授权访问`：旧实现只要 `/swagger-ui.html` 正文含 Swagger 关键字就判
    CONFIRMED，C3 的假 UI 页（引用 `/v2/api-docs`，而该端点返回 `{"swagger":"2.0","paths":{}}`）
    因此被误报。现要求文档 JSON 可解析且 `paths`/`urls`/`swagger-resources` 有实际内容
    （新增 `lib.matcher.is_real_swagger_doc`）；UI 页只作为「可达」证据，不能单独成立。
  - `未授权访问（批量）`：Actuator 改为结构复核（`systemProperties`/`server.ports`/`origin`
    等真实字段，新增 `lib.matcher.is_real_actuator_env`）；Druid 登录页
    （`loginUsername`/`loginPassword`/`submitLogin`）不再算未授权监控台；
    Swagger UI 需有非空文档 JSON 佐证。
  - 新增 `tests/test_c3_decoys.py` 覆盖 C3 三种假页面，并保留真实 Druid/Actuator/Swagger
    正样本仍判 CONFIRMED。

## [1.7.0] - 2026-11-16

可信度闭环版：**不新增检测能力**，把「三态判定」从实现升级为可度量、可复现、可辩护的方法论。

### Added
- **UNKNOWN 结构化归因（WP-1）**：`ScanResult` / `ComponentVersionResult` 新增 `unknown_reason`
  一等字段；降级链、引擎预算/认证降级/异常兜底、组件转换、编排收口点都写入原因码。
  7 种报告格式新增「未判定原因」列，API `ScanResultDTO` 与 SARIF `properties.unknown_reason` 同步透出。
- **GT 指标与三态/二态对照实验（WP-2）**：新增 `data/verdict_experiment_gt.json` 与
  `scripts/verdict_experiment.py`，产出 Precision / Recall / F1 / Youden J /
  UNKNOWN 率 / 假阴性藏匿率，可一键复跑。
- **插件数 SSOT 门禁（WP-3）**：新增 `scripts/check_plugin_count_ssot.py`，以
  `export_plugin_list.collect()` 为唯一事实源，扫描 24 个对外文件。
- **桌面端组件测试（WP-4）**：Vitest + Testing Library + jsdom，9 个用例；CI 接入
  `npm run test`，覆盖 #66 条件 Hook 回归。
- **`scripts/unknown_audit.py`**：输出 567 条 UNKNOWN 的逐类归因与 unclassified 明细。

### Changed
- **插件数口径统一**：对外统一为 **56**（ruoyi 20 / spring 14 / common 12 / jeecgboot 8 /
  yudao 2）；历史盲测 `29/54`、`46/54`、`48/54` 保留并标注为「覆盖率代理指标，不是检出率」。
- **README 新增 v1.7 GT 指标**：三态口径 P 75.00% / R 81.82% / F1 0.7826 / J 0.7963，
  并注明适用范围为自建靶场、不外推生产环境。
- **Python 兼容性修正**：为 5 处使用 PEP 604/585 注解的文件补
  `from __future__ import annotations`，修复 Python 3.8/3.9 导入 `common/logger.py` 时的
  `TypeError`；3.10+ 行为不变。

### Fixed
- **配置/模板合并误吸外部命令行参数**（工程一致性缺陷，2026-11-04 由外部评审报告指出、实测确认并修复）：
  `merge_config_with_args()` / `apply_template()` 原先自己去扫全局 `sys.argv` 判断「用户是否显式指定」，
  于是**任何**往 `sys.argv` 塞参数的东西都会被当成用户指定。实测触发：`pytest tests/test_d19_d27_template_config.py --timeout=30`
  → `timeout` 被判为显式指定 → 配置文件里的 `timeout: 12` 不再生效 → 2 个用例稳定失败（无参时全绿）。
  改为在 `main()` 的 `parse_args` 处解析一次显式键集合（`explicit_keys_from_argv`），作为参数传给下游，
  彻底解除对全局状态的依赖。同时合并了 `lib/config_loader.py` 与 `lib/scan_profiles.py` 中两份重复实现。
  - 注：`pytest` 的 `addopts` **不会**进入 `sys.argv`（已实测），所以 CI 此前未受影响；但命令行手写该参数即会踩中
  - 语义未变：CLI 显式传参仍优先于配置文件，配置文件仍优先于默认值（已做端到端验证）

### Notes
- 实验数据来自自建靶场与匿名视角，**不宣称生产环境检出率**。
- 本数据集不支持「三态相对保守二态显著提高 Youden J」的强假设；三态的价值是可解释性与
  风险分层（把 UNKNOWN 与 SAFE 分开），详见 `docs/verdict_experiment_v1.7.md`。

## [1.6.0] - 2026-11-03

框架扩展版：在真实站点上验证后，把扫描器从「若依专项」扩到**芋道 yudao**，
并修掉一批「能力存在但被自己的判定链关掉」的缺陷。54 → 56 个插件。

核心方法变化：**先建真实站，再写插件**。本轮三次「源码/记忆判断」被真实站推翻
（见下方 Notes），真实站不再是可选项。

### Added
- **芋道 yudao 插件包**（`plugins/yudao/`，2 个插件）：
  - **租户列表未授权**（medium）：`/admin-api/system/tenant/simple-list` 匿名可读全部租户 ID 与名称。判据要求 `code==0`（芋道成功码，不是若依的 200）+ `data` 非空数组 + 元素含 id/name——只判 `code==0` 会被 `{"code":0,"data":null}` 骗到
  - **Druid 监控未授权**（high）：`/druid/{datasource,sql,weburi}.json` 匿名返回真实监控数据。根因是芋道默认把 `stat-view-servlet` 的 `login-username`/`login-password` 留空
- **芋道指纹**：`CMS_FEATURES["yudao"]`，强特征用 `tenant/simple-list`（芋道独有的免鉴权接口），版本正则支持日历式版本号 `2026.xx`
- **芋道前缀探针**：`/admin-api` `/app-api` 加入候选表，用 `tenant/simple-list` 做免鉴权探针（比验证码可靠——芋道是 aj-captcha 滑块不可 OCR）
- **`path_scope="both"` 由引擎统一双探**：插件只声明，引擎对「API 前缀」与「站点根」各跑一次取更严重结果。网关架构下运维页面在站点根、业务接口在前缀下，这个机制连着解决了 Swagger、Druid 两处漏报
- **在线 JSON 鉴权墙识别**：`_DENY_RE` 认 `{"code":401}` 引号形态（此前只认 `code:401`）
- **`is_not_real_resource()` 统一守卫**：合并「HTML 路径回显」与「Spring Boot 4 JSON 包装页」两种陷阱
- **`looks_authenticated()` 反向证据**：未授权类插件在响应出现「当前登录用户」身份回显时降级 UNKNOWN
- **`anonymous_probe` 插件能力声明**：未授权类插件必须在匿名会话上探测（与 `requires_auth` 互斥，加载期校验）
- **`scripts/check_framework_registration.py`**：新增框架时必须登记 5 处清单，否则 CI 红

### Fixed
- **未授权类插件复用已登录会话产生假 CONFIRMED**（P0）：默认口令插件登录后，共享会话被污染，MinIO/Nacos/Swagger/Druid 等会报「可匿名访问」而实际带着凭据。7 个 ruoyi 侧 + 8 个 spring 侧 + 2 个芋道插件统一改用 `session.anonymous()`
- **`JSESSIONID` 被当成认证信号**：任何 Java 应用匿名请求都会下发它，导致真实未授权访问被判 SAFE（假阴性）
- **`unauth_batch` 鉴权关键字含裸「登录」**：真实暴露页常含「退出登录」字样 → 判 SAFE
- **`job_rce` 把任意 `code=500` 当进入业务层**：`{"code":500,"msg":"系统异常"}` 也判 CONFIRMED。现要求 msg 命中定时任务专属文案
- **Spring 插件 401 判 SAFE**：401/403 是「端点存在但拒绝访问」，应为 UNKNOWN 而非「确认不存在」
- **RuoYi-Vue 3.x 被版本门整片跳过**：3.x 与 4.x 是**两条并行版本线**，接口路径一致。盲测里 R6/R7 各有 9 个插件被跳过，现放宽到 `>=3.0`
- **`file_read` 版本门错误**：原声明 `>=3.0,<4.7` 表示 4.7 前都受影响，但实测 4.5.1–4.8.3 的 `checkAllowDownload()` 全部含 `..` 拦截。错误的版本区间会让插件在真实受影响目标上反被跳过
- **jeecg 7 处 SAFE 缺判定证据**：盲测中 49 条降级全部来自这 7 行
- **芋道对任意未知路径返回 `{"code":401}`**：导致若依的 `/prod-api/`、`/getInfo` 强特征全线误命中。`_looks_like_api_json` 现区分「通用 401」与「带框架专有文案的 401」

### Changed
- **降级证据补「怎么才能测到」**：按插件能力四类分流。未授权类明确写「登录后重扫结论无效」——避免用户踩进「登录后可访问 ≠ 未授权」的陷阱
- **插件总数 54 → 56**（ruoyi 20 / spring 14 / common 12 / jeecgboot 8 / yudao 2）
- 报告 HTML/CSV 新增「归属」列（标注站点级 vs 宿主级资产）

### Notes
- **三次判断被真实站推翻**：
  1. v1.5.6 WP3：Plus 5.6.2 的定时任务已迁到 SnailJob，`/monitor/job` **端点不存在**——「加误配配置让它 CONFIRMED」不可行
  2. v1.6 R14：`checkAllowDownload()` 在 4.5.1 起就拦 `..`——该漏洞在可验证版本上**不存在**
  3. v1.6 WP-F1：`/jmreport/**` 源码是 `permitAll`，但**模块自身还有一层校验**，实测全部 401
  共同规律：**源码里看到 permitAll/配置项，不等于运行时可利用**。
- **靶场新增**：C5「暴露但需认证」（验证 A2 会话隔离）、Y1 芋道真实站

## [1.5.6] - 2026-11-02

口径正确性版：v1.5.5 解决了「该报的能报」，本版解决「报出来的能不能直接信、能不能直接用于交付」。
盲测 v4 复测 48/54 插件有 CONFIRMED（v1.5.5 为 46，新增 2 项，0 丢失，0 B 类误报）。

### Added
- **自定义 context-path 识别**：此前候选前缀表写死 5 个（`/prod-api` `/dev-api` `/api` `/jeecg-boot` `/jeecg`），二开站点把后端挂在 `/portal` 这类自定义前缀下时一个判据都对不上，路径类插件整类探错基准。现在从 `Set-Cookie` 的 `Path=`、302 的 `Location`（相对与绝对都认）、JS/HTML 里的 `baseURL` 被动提取候选（不发额外请求），抽出的候选仍要过验证码判据才采纳。新增 `--base-path` 显式指定（优先级最高，同样要过判据）
- **RuoYi 4.x 图片型验证码判据**：4.x 单机版/Thymeleaf 版的验证码是 `/captcha/captchaImage` 返回 `image/jpeg` 而非 JSON，此前完全认不出。判据同时校验 `Content-Type` 与最小字节数（512）——必须带 `type=char`，无参返回 200 + **0 字节**（`BufferedImage` 为 null、异常被框架吞），只看 Content-Type 会把「探测失败」当成「接口存在」
- **`--redis-port` / `RUOYI_SCAN_REDIS_PORT`**：Redis 未授权插件此前把 6379 写死，现场常用非默认端口（云厂商安全组也优先封 6379），写死端口时这类目标恒判「连接失败」。连不上的证据里现在带上实际探测端口与开关名
- **Windows `win.ini` 文件读取判据**：`lib/matcher.is_windows_ini()` 认 `for 16-bit app support` 注释行（win.ini 独有）或 ≥3 个特征段头；单段不判（`[files]`/`[Mail]` 在任意 INI/HTML 里都可能出现）。`file_read` / `file_read_path` 改为双载荷（Linux 读 `/etc/passwd`、Windows 读 `win.ini`），任一命中即 CONFIRMED
- **归属判定（站点级 vs 宿主级）**：中间件插件探的是目标主机的**另一个端口**，发现的资产属于这台主机而不是这个站点。新增 `lib/attribution.py` 按「探测坐标的端口轴」标注，只标注不降级（端口确实无认证，CONFIRMED 不变）。单目标报告新增 `host_level`（total 的子集）、HTML 归属列 + 横幅、CSV 归属列、JSON `host_level_count`；批量报告概览表单列「其中宿主级」+ 归属说明；终端输出同步标注

### Fixed
- **端点不存在被冒充成「确认安全」**：RuoYi-Vue-Plus 5.6.2 的定时任务已迁到 SnailJob（独立调度中心），源码里没有 `SysJobController`，`/monitor/job/**` 返回 `HTTP 200 + code=404`。`plus_job_unauth` 此前把这种情况判 SAFE，等于用「地址错了」冒充「系统是安全的」。改为按若依 `AjaxResult` 业务码判 UNKNOWN（若依对未知路由返 HTTP 200，看状态码会漏），并补 `affected_versions=">=5.0,<5.6"`
- **认证链假设登录入口是 `{base}/login`**：二开站点常改登录路径（D1 是 `/portal/auth/signin`），硬编码假设导致 `--auth-login` 恒 exit 4、依赖会话的插件全部拿不到结论。改为从登录页的 form action 读真实入口，只认同源 + `method=post` + 含 `password` 输入框的表单（否则搜索框/筛选器都会被当成登录入口）
- **Shiro 插件能力虚报**：此前挂 `CVE-2016-4437` + `severity=high` + 名称带「反序列化」，但只做指纹识别、设计上永不 CONFIRMED——报告里出现「high 级 Shiro 反序列化 RCE」会让读者以为扫描器确认了可利用性。改为 `cve=N/A`、`severity=low`、`category=recon`、名称去掉「反序列化」、`vuln_type` 置空；保留手工验证步骤在 `reproduce` 里。新增能力边界护栏测试挡住回退
- **插件自带前缀被双拼**：`plus_job_unauth` 的路径自带 `/prod-api`，站点 context-path 也是 `/prod-api` 时引擎再追加一次会拼成 `/prod-api/prod-api/...` → 302 登录墙 → 假阴性。新增 `PluginBase.self_prefixes`，仅在「插件自带前缀 == 站点 context-path」时退回站点根，两者不同时仍推进
- **文档与代码漂移**：`lab/README.md` 与 `lab/server.py` 仍描述早已改名的 `file_read_time`（现为 `job_invoke_target`）与「读 2.txt」oracle；验证矩阵表头补「57 = 54 扫描插件 + 3 链步骤」的口径说明

### Changed
- **报告加列**：单目标 HTML/CSV 新增「归属」列（表头 11 → 12 列）。空结果行的 `colspan` 改为按表头列数动态校验，避免下次加列再漏改

## [1.5.5] - 2026-11-02

检出能力版：用真实组件靶场补盲测 v2 暴露的「该报的报不出来」，54 个插件中有 CONFIRMED 产出的从 29 个提升到 46 个。

### 检出能力（盲测 v3 验证）

- **JeecgBoot 整包 8 项恢复检出**：新增真实 JeecgBoot 3.6.3 漏洞演示环境（默认 safe / vuln 双模式），
  8 个 Jeecg 插件全部首次 CONFIRMED（默认口令、字典越权、任意文件读取、jmreport 上传/SQLi/未授权/报表 SSTI、queryUserByDepId SQLi）。
- **Spring 组件类判定按真实响应形态重写**（内置签名靶场已换为真实组件：Spring Cloud Gateway 3.1.0/SBA、Spring Cloud Function 3.2.2、Tomcat Spring4Shell）：
  - Actuator env 配置覆盖 RCE：真实 WritableEnvironmentEndpoint 的 POST 成功响应是写入结果映射（如 `{"ruoyi.scan.env_probe":"true"}`）或 204，不再要求 `propertySources`。
  - CVE-2022-22947 Gateway RCE：真实 `save()` 返回 201 + 空 body + `Location: /routes/{id}`；同时改为唯一探针路由 id 并在判定后 DELETE 清理，不再给目标留副作用。
  - CVE-2022-22963 SCF RCE：真实受影响版与修复版对畸形路由都返回 500，改为时序差分（`T(Thread).sleep(4000)` 延迟 ≥2.5s 且显著高于基线）。
  - CVE-2022-22965 Spring4Shell：`--exploit` 在真实 Tomcat 上写入并执行无害数字 JSP 后 CONFIRMED。
- **RuoYi 二开场景**：未授权定时任务编辑接口、代码生成模板注入在真实二开站点首次 CONFIRMED。
- **RuoYi-Cloud Nacos**：新增直连 Nacos API（8848）的验收流程，Nacos 未授权访问 / Cloud 配置泄露两插件首次 CONFIRMED。

### Fixed

- **前后端分离版登录入口识别（F10）**：nginx 只反代 `/prod-api` 时根路径 `/login` 是 SPA 页面，旧逻辑按 v4 登录导致 405 门禁失败。
  现按 API 前缀 + 验证码接口形态识别 RuoYi-Vue/Cloud（`{base}/login`）、Plus（`{base}/auth/login`，Sa-Token clientId/grantType）
  与 JeecgBoot（`{base}/sys/login`）三类登录入口；R6/R7/R9 鉴权后扫描从退出码 4 恢复为正常。
- **JeecgBoot context-path 双前缀（F11）**：API 前缀提升后插件 URL 变成 `/jeecg-boot/jeecg-boot/...`，真实 Jeecg 目标整包漏报；
  新增 `plugin_target_for()` 对 Jeecg 上下文保持站点根。同时 jmreport 列表插件支持积木报表常见的 `result.records` 包装。
- **需会话插件降级口径（F13）**：认证纪律降级前移到 CLI 打印之前，修掉「终端显示存在、report.json 显示 UNKNOWN」的自相矛盾。

### Added

- 盲测 v3 报告 `docs/blind_test_report_v3.md`：46/54 插件有 CONFIRMED（v2 为 29），v2 产出 0 丢失，B 类误报 0；
  R10/C2/D1 安全模式均 0 CONFIRMED（D1 仅默认口令真阳性）。
- 新增单测：分离版登录（F10）、Spring 真实响应形态（F12）、引擎降级口径（F13）、Jeecg 双前缀与 result 包装。

### Notes

- 剩余 8 个零产出插件均为已识别边界：recon 类 2、Shiro 指纹 1（设计上不产 CONFIRMED）、
  Windows 靶场无法验证 /etc/passwd 型文件读取 2、需 Plus 误配站 1、需 6379 无认证 Redis 1、备份靶场未建 1。
- 扫描器仍不识别自定义 context-path（如二开站点的 `/portal`），列为下一版候选。

## [1.5.4] - 2026-11-01

### 盲测 v2：两个 P0 级判定缺陷（2026-11-01）

本轮用 27 座仿真靶场做黑盒盲测，暴露并修复了两个**影响整类场景**的缺陷。
详细报告见 `docs/blind_test_report_v2.md`。

#### Fixed（盲测发现）

- **弱指纹排他加载导致整包漏扫**：`spring` 的 `root_json_keys` 特征（根路径返回
  `{"timestamp","status","error","path"}`）被算作强特征，单独命中给 0.5 置信度。
  但「返回 Spring Boot 默认错误 JSON」只说明这是个 Spring 应用 —— 它完全可能同时是
  若依 / Jeecg。于是 `cms=spring` 时只加载 `plugins.spring`，`plugins.ruoyi` /
  `plugins.jeecgboot` **整包不加载**，两类专项插件全部不跑。
  实测：两个真实存在的 SSTI（jmreport / 代码生成）被判 0 CONFIRMED。
  修法：cms 弱证据（置信度 ≤ 0.5）时保留原包并补加载三个包；强证据行为不变。
- **catch-all 路径回显被当成组件存在**：带 `/**` 兜底路由的站点，任意路径返回
  200 HTML 且正文里带着请求路径。组件探测插件拿路径名当关键字 → 100% 误判。
  最麻烦的是这类响应**每个路径长度都不同**（路径越长相），长度比对、逐字节摘要、
  归一化摘要全部失效。实测：3 条组件误报 + 60 个假备份。
  修法：新增 `is_path_echo_page()` / `_html_echoes_path()`，判据是
  「剥掉路径后剩余有效内容极少」，接入 `matcher` / `soft404` 及 3 个插件。

#### Changed（盲测发现）

- **minio_unauth**：匿名列举探 S3 根路径 `/`（返回 `<ListAllMyBucketsResult>` XML），
  不再探 `/minio/` —— 那是控制台登录页，永远不含桶列表。
  顺带把正向特征从泛用关键字 `"bucket"` 收紧成 S3 XML 结构，消除
  「控制台里出现 bucket 字样即误报」的风险。
- **rocketmq_unauth**：控制台探根路径。`rocketmq-console-ng` 是独立 Spring Boot 应用，
  官方包 `context-path` 为空，控制台就在 `/`，不在 `/rocketmq/`。
- **freemarker_ssti**：接口要求鉴权时判 UNKNOWN 而不是 SAFE。真实 JeecgBoot 返回
  `HTTP 200 + {"code":500,"message":"Token校验失败"}` —— 状态码是 200、body code 是 500、
  文案是「无权限访问」，三个特征叠在一起让通用兜底全部抓不到。
- **ruoyi_gen_rce**：对 `/tool/gen/preview` 做**差分验证**（无 payload 基线 vs 注入
  `${7*7}`），不再只探可达性。旧实现有洞没洞都返回同样的 200 HTML，一律 UNKNOWN。

#### Added（盲测方法论）

- 靶场侧：`scripts/lab.py` 统一启停 + 三级健康检查（入口码 / 后端端口 / 业务探针）、
  `lab_assets/` 真实感资产层、C4 中间件靶场 6 座（Redis / MinIO-S3 / RocketMQ / 三类 SSTI，
  全部用真实模板引擎求值），R13 WAF hold-out 验证站。
- 扫描器侧：ground truth 独立探测、三方对照（扫描器 / nuclei / 手工）、
  盲测报告与 P 类缺陷清单。

---

### Added
- **桌面端质量门禁**：ESLint `react-hooks/rules-of-hooks` 静态检查（拦截条件 Hook；v1.5.0 白屏同类问题）+ 构建产物 CDP 冒烟（真实点击「新建扫描」并遍历全部导航页，捕获运行时异常）；两项均纳入 CI
- **依赖清单一致性门禁**：`scripts/check_deps.py` 校验 requirements.txt / requirements-dev.txt 与 pyproject.toml 的依赖声明一致（测试专用依赖不得混入必装清单），已接入 CI
- **`EXIT_PARTIAL = 4`**：批量扫描时有目标未扫到时返回，区别于「一个都没扫到」（`EXIT_UNREACHABLE = 3`）
- **顶层包名冲突检测**（`lib/namespace_guard.py`）：本项目以非 src-layout 分发，site-packages 下会出现 `core` / `common` / `lib` / `cli` 等 9 个顶层名。用户项目若有同名包且排在 sys.path 前面，扫描器内部的 `from core.http import join_url` 会导入到**用户的**模块——实测轻则报难以定位的 TypeError，重则静默调用到错误实现（签名恰好兼容时）。CLI 启动时检测并给出可操作建议（独立虚拟环境等）；自查命令 `python -m lib.namespace_guard`

### Fixed
- **批量 + `--ci` 假覆盖（假覆盖级别）**：`run_mode` 的 CI 分支会 `sys.exit()`，而批量对每个目标调 `run_mode` —— 第一个目标命中高危即整批中断，后续目标根本没扫，用户拿到的是「只覆盖 1/N 目标」的报告却以为整批都扫过。改为批量路径禁用单目标 CI 退出码、整批跑完后统一判定（同步与异步两条路径均修）
- **`--serve` 默认监听 0.0.0.0**：安全工具的 Web API 默认暴露整个网段。改为默认 127.0.0.1（与 lab/ 靶场 v1.2.0 的安全收口一致），可用 `RUOYI_SCAN_HOST` 环境变量覆盖（容器/反代场景），对外监听仍可显式 `--host 0.0.0.0`；桌面端本就显式传 127.0.0.1，不受影响
- **批量模式退出码语义缺失**：全部目标不可达时退出码为 0，CI/脚本会误判为「扫描完成」。现与单目标对齐（3 = 一个都没扫到，4 = 扫到但覆盖面不全）；`-f` 不带 `-u/-m/-p/-l` 时也从 0 改为 2（参数错误）
- **依赖清单漂移**：`requirements.txt` 把测试专用的 `requests-mock` 列进「核心依赖（必装）」段，与 pyproject 已注明它只属 `[dev]` 矛盾。改为 requirements.txt 只含核心依赖、其余指向 pip extras；requirements-dev.txt 补齐原先靠 requirements.txt 间接带入的 fastapi/uvicorn/flask

### Changed
- **README**：目录树 `models.py` 位置修正（实为 `common/models.py`）并补齐 `common/` 段；末尾个人宣言移至 `AUTHOR.md`；与 nuclei/xray 对比表补 3 行诚实短板（模板存量 / 跨框架广度 / 社区规模），与「互补而非竞争」定位对齐
- **退出码文档**：统一 0/1/2/3/4 五种语义，修正 `docs/usage.md` 中「3 = 配置错误」的错误表述（配置错误是 2，3 是目标不可达）

## [Unreleased]

（暂无）

## [1.5.3] - 2026-10-31

桌面端体验测评（v1.5.2）问题修复版：P0 数据可信性 3 项、P1 核心功能 8 项、P2 一致性与体验 12 项；发布前完成一轮安全审计加固与依赖升级。

### Security
- **报告输出路径穿越**：`ReportBuilder.render_all` 的 `stem` 与批量报告路径统一经 `safe_filename` 收敛为单段文件名，并用 `safe_join` 二次确认不越出输出目录；`lib/ai_report` 的语言参数收敛为 `zh/en`，防止进入文件名
- **AI 插件落盘目录与 LLM 端点**：`ai_generator` / `ai_validate` 对 `category` 做 `ruoyi/spring/common` 白名单校验，拒绝 `../../` 等值参与插件目录拼接；LLM `base_url` 仅允许 http/https（localhost 仍可用于 Ollama）
- **nuclei DSL 移除 `eval`**：改为 AST 结构白名单 + 纯比较求值，保留 `status_code` 比较、`and/or/not`、`contains(body/header)` 语义，拒绝属性、下标、算术和任意名字
- **Webhook SSRF 收敛**：`lib/notifier` 统一校验 http/https、主机名与内嵌凭证，默认拒绝 localhost 和本机/内网/保留字面量 IP；内网 Webhook 需显式设置 `RUOYI_SCAN_ALLOW_PRIVATE_WEBHOOKS=1`
- **桌面依赖升级**：`echarts` 5.6 → 6.1（GHSA-fgmj-fm8m-jvvx）、`vite` 6.0 → 6.4.5（含 launch-editor Windows 高危）、`source-map-js` 覆盖到 1.2.2（GHSA-68fv-2mgg-jv7q）；`npm audit` 与 `pip-audit` 均无已知漏洞
- **引擎构建依赖**：`build-engine.cmd` 与 `desktop-release.yml` 显式抬高 `urllib3>=2.8.0`、`pillow>=13.0.0`、`setuptools>=84.2.1`、`certifi>=2026.10.19`，并补上 APScheduler，避免复用旧构建环境时把已知漏洞打进单文件引擎

### Fixed
- **重启后历史任务终端全是 `undefined:` / 结果明细丢失（P0）**：SQLite 事件以 `event_type/payload` 落盘，恢复时原样塞进回放列表，而 WS/前端只认 `type/data`。恢复口统一归一化为 `{type,data,task_id,timestamp}`，并按最近 N 条回放；结果接口在事件缺失时从新增的 `findings` 表兜底，三态统计不再归零，也不再给出“暂无确认项，安全”的错误结论
- **所有任务共用 `reports/api/report.*`，历史报告张冠李戴（P0）**：报告改为按 `{task_id}.{ext}` 命名；删除对共享 `report.{ext}` 的全局回退；`report_paths` 只认文件名含本 task_id 的路径。新增 `POST /api/report/{task_id}/rebuild`，旧任务可从持久化结果重建报告
- **重启后 pending/running 任务永久显示运行中**：恢复时归一化为新增的 `interrupted` 状态并回写数据库，UI 显示“任务因引擎重启中断”
- **停止/取消不生效，任务堆积后新扫描卡死（P1）**：取消改为协作式 Event，引擎在每个插件入口检查并停止启动新插件；取消立即置 cancelled 并持久化，`GET /api/scan` 统一以 `record.status` 为准（旧实现只改内存状态，列表仍显示 running）
- **不可达目标 1 分钟 0/0 无反馈（P1）**：扫描前执行 TCP + HTTP 可达性预检（配代理时跳过），失败直接 failed 并给出“目标不可达：连接 … 失败”；新增 `GET /api/system/probe` 与新建扫描“连通性”按钮
- **非法目标直接开扫（P1）**：前后端共用目标校验——仅 http/https、host/端口合法、缺协议自动补 `http://`；`file://`、畸形端口在 API 入口 422
- **离线提交永久“提交中…”/ 指纹探测卡 40s（P1）**：前端所有请求增加 AbortController 超时与可读网络错误；离线禁用提交按钮；指纹探测支持服务端 `timeout` 参数
- **定时任务陷阱（P1）**：job_id 改 UUID（不再含 `*/`）；DELETE 支持路径/查询参数两种形式，历史 id 也能删除；cron 降级在 API/UI 显式展示；APScheduler 纳入 `[schedule]` extra 与引擎打包；上一轮仍运行时跳过本轮；目标连续 3 次不可达自动暂停并可恢复
- **漏洞库 CVE 计数/筛选失真（P1）**：后端把插件元数据中的 `N/A/n/a/-` 归一化为空串，前端 `hasCve()` 统一判断，CVE 计数与筛选恢复真实值
- **SUPPORT 气泡文字不可见（P1）**：补齐 Tailwind `--color-bubbletext` 映射，改用 `text-bubbletext`
- **报告中心下载链接无反应（P1）**：弃用 `target="_blank"`，改 Tauri 原生保存对话框 + 写盘（Rust `save_report`），保存后可定位文件；HTML 报告支持应用内预览
- **P2 一致性收口**：顶栏“插件”计数与 WS 实时状态徽标；指纹未识别文案；`plugin_fallback` 负载；结果表行可点击并打开证据/复现/修复详情抽屉；总览搜索真正过滤、“最新发现”按时间倒序；任务标签 × 命中区与自动滚动；资产页 `CANCELLED` 文案；VulnDb“用筛选结果扫描”预置插件；离线侧边栏/问候语；主题编辑器与当前主题同步；快捷键列表只保留真实行为（新增 Ctrl+K 聚焦搜索）；新建扫描占位符与模式重置
- **桌面端真实走查（R9 19109）补充修复**：提交后新任务未自动选中（列表刷新竞态会把选中态改回旧任务）；旧任务“重建报告”只查 findings 表且旧事件缺 `kind/name` 字段会 500；重建报告“扫描时间”显示为 Unix 时间戳；目标校验把 `abc` 误判为 IPv6 而放行；Widgets 浮窗遮挡调度表单“添加调度”和报告预览关闭按钮

### Added
- `ScanResult` 完整字段（`fix/fix_detail/reproduce/cve/cvss/compliance`）写入结果事件、REST DTO 与持久化表，供结果详情抽屉与报告重建使用
- `findings` 表（SQLite，`CREATE TABLE IF NOT EXISTS`，无破坏性迁移）
- 定时任务独立页面（`06 定时任务`），含降级/暂停/上次执行状态
- `[schedule]` 可选依赖组（APScheduler）与引擎 PyInstaller hiddenimports

### Changed
- 报告文件命名从共享 `report.*` 改为 `{task_id}.*`；历史共享文件不再被猜测性归属
- `GET /api/scan`、`GET /api/scan/{id}/results` 的状态/明细以 `record.status` 与 findings 表为权威来源
- 桌面端版本号同步至 1.5.3

### Notes
- 升级后旧任务的共享 `report.*` 无法判断归属，报告中心会显示“重建报告”；事件仍在 500 条窗口内或 findings 已落盘的任务可恢复结果明细
- 取消为协作式：正在执行的单个插件会等到自身 HTTP 超时结束，之后线程释放

## [1.5.2] - 2026-10-28

### Fixed
- **三态纪律（真实生产形态）**：真实 RuoYi 4.7.8 未认证访问是 302→/login（跟随后 200 登录页）而非 401；7 个插件与统一兜底新增「登录墙」识别，SAFE 不再冒充"确认不存在"；真实 4.7.8 栈复测 16 条假 SAFE → 0
- **SAFE 必须带证据**：插件返回空 evidence 的 SAFE 统一降级 UNKNOWN（MinIO/RocketMQ 等中间件探测此前 SAFE 无证据）
- **批量扫描**：按文档承诺为每个目标输出独立报告（`<host_port>_<timestamp>.<ext>`），并跳过 targets.txt 中 `#` 注释；不再出现"多目标只剩一份 report.html"
- **CLI**：`--help` 与 `-h` 等价；无协议目标自动补 `http://`；登录依赖插件不再输出「SAFE + UNKNOWN」两条矛盾结论
- **真实栈靶场**：nginx 反代改用 `$http_host` + Spring forward-headers，修复 Shiro 302 丢端口导致真栈扫描全 UNKNOWN；smoke 验证码探针补 `?type=math`

### Changed
- **README/PyPI**：README 图片改为绝对地址，PyPI 项目页可正常渲染；新增终端与桌面端真实运行截图；文档口径（退出码 / 报告命名 / OCR 安装 / 靶场命令）按实际行为修正

## [1.5.1] - 2026-10-27

### Fixed
- **桌面端**：修复 v1.5.0 点击「新建扫描」必现白屏——`NewScanDialog` 中 `useRef` 位于提前 return 之后，打开弹窗时 Hook 数量变化触发 `React error #310` 并卸载整棵组件树；已将 Hook 移至提前 return 之前。新增顶层 `ErrorBoundary`：渲染异常降级为可读错误页 + 「重新加载」入口，不再整窗白屏
- **CLI**：首次使用体验修复——版本号显示、缺少目标时的报错、结论重复输出、插件显示名
- **CI/验收**：移除已改名插件（`job_invoke_target`）的过期验收基线项，`main` 与 Nightly 门禁恢复全绿（基线 1.0.4）

### Changed
- **依赖维护**：dependabot 升级 GitHub Actions 组、CodeQL Action、桌面 npm 组、Tauri Cargo 组、pip（requests / setuptools / aiohttp / redis / httpx2）

### Notes
- 桌面端白屏复现与回归：WebView2 远程调试实测 v1.5.0 报 `React #310`；修复后同一操作路径弹窗完整渲染、无异常
- 本版为补丁版本，无行为变更；建议所有 v1.5.0 桌面用户立即升级

## [1.5.0] - 2026-10-12

### Added
- **对抗型传输层（Scrapling）**：新增 `--adversarial-transport` 开关与 `[adversarial]` 可选依赖组（`pip install "ruoyi-scan[adversarial]"`）——隐身浏览器解 CF/JS 挑战 + 指纹伪装，作为 WAF 绕过的引擎级兜底；配套 `lib/scrapling_transport.py` 与 `lab/scrapling_poc/` 契约/端到端验证脚本。默认关闭；依赖需另装约 150MB 浏览器二进制，刻意不并入 `all` 组

### Changed
- **API 鉴权 fail-closed（行为变更）**：无效 scope（如 `key:raed`）由静默回退 `admin` 改为最小权限 `read`；非 ASCII `X-API-Key` 由 500 改为 401。使用无效 scope 的部署升级后权限会收紧，请核对密钥配置
- **口令字典扫描级隔离**：`--pass-level` 不再改写进程级 `settings.PASSWORD_DICT`，改为注入本次扫描的 `session.password_dict`（API/批量并发下多任务不再互相覆盖字典）
- **分布式队列可靠性**：出队改为 `BRPOPLPUSH` + 租约时间戳；Worker 崩溃后遗留任务自动重入队（载荷丢失标记 failed），`collect_results` 不再干等超时
- **插件判定系统性收紧**：以否定为判据的弱特征改为强特征与结构化校验；网络异常一律 `UNKNOWN`（三态铁律）
- **工具链**：dependabot 覆盖 `lab/` 与 pip/Actions 分组（codeql 同族防拆分）；Actions 升级 checkout v7 / setup-python v7 / codecov v7.1.1 / codeql v4；`httpx2` 开发依赖恢复；ruff / mypy 锁定版本升级

### Fixed
- **核心**：会话资源统一 `finally` 释放；验证码探测竞态、限速器令牌、软 404 与 favicon 弱命中误判、报告缓存失效、SARIF 指纹跨运行不稳定、PDF 转义、代理池实际生效、插件加载失败可观测、任务订阅原子化、链超时与 fallback 校验、跳过节点判 `UNKNOWN`
- **库**：ai_generator 覆盖保护与规则降级落盘、ci_runner 生成的 workflow 花括号与 GitLab junit 绑定、cve_sync 路径穿越、plugin_repo 全清单签名与私钥 0600、scheduler 恢复隔离与重复定时器、SIEM CEF 转义、waf_bypass 变换与共享会话、web_ui 模板花括号、js_extractor / crawler / matcher / tamper 判定修正
- **插件**：`file_read` / `file_read_download` 改用 `/etc/passwd` 行强判据；jeecgboot（默认口令/文件读取/SSTI/SQL 注入/JMReport）改结构化校验、不确定态返回 `UNKNOWN`；Spring Actuator 与 Spring Boot Admin 结构校验；CORS `*` 降级低危；MinIO / RocketMQ / Swagger / Source / TRACE / Shiro 等判定收紧；无鉴权探测改用独立会话（防认证状态泄漏）；Nacos 链按实际前缀解析；证据凭据打码；CVE 归属修正与硬编码 Cookie 清理
- **API/CLI**：报告下载 task_id 路径校验、WebSocket 订阅竞态与连接生命周期、批量扫描按目标出报告（不再只出第一个）、`--cache-clear-all` 生效、指纹探测阻塞 IO 移出事件循环
- **CI/供应链**：`github.ref_name` 注入点改用 env、nuclei 下载校验和、Pages 部署并发策略、pip 缓存、Dockerfile / .dockerignore 加固（非 root、固定 UID、密钥排除、保留 `lab/server.py`）
- **桌面端**：Tauri CSP 启用与 asset 作用域收窄（移除 `$HOME/**`）、引擎解压/清理与端口释放加固、状态竞态与主题/字体容错、无障碍与图表性能、自定义头像加载失败回退默认形象、版本号统一

### Notes
- 本版合并两条独立的全库评审修复线（10/5-10/6 与 10/11-10/12），合计处理 800+ 条发现（重叠项按更严格实现收敛）
- 验证：合并后全量测试 0 失败（含新增并发字典隔离、分布式租约恢复、验收基线等用例）；靶场回归与检出矩阵门禁通过
- `pypa/gh-action-pypi-publish@release/v1` 与 `skip-existing` 为刻意保留（文件内有注释说明）

## [1.4.3] - 2026-09-19

### Added
- **G4 RuoYi nuclei 模板包 v0.1.0**（`contrib/nuclei-templates/`）：3 个专项模板——默认管理员口令（admin/admin123）、定时任务端点未授权（/monitor/job/edit）、管理 API 未授权（/system/user/list）；全部结构化英文 matcher（状态码 + JSON 业务字段 + 否定式排除），不依赖中文文案；**签名靶场 vuln/safe 双模式实测**（vuln 4 命中 / safe 零误报，nuclei v3.11.1 官方二进制，证据见 `EVIDENCE.md`）；CI 新增 `nuclei-templates` 作业（语法校验 + 双模式功能门），Release 附 zip 发布包

- **G4 供应链信任建设**：新增 OpenSSF Scorecard workflow（每周评分 + SARIF 上传 Code Scanning + 公共徽章）；Release 增加 **SLSA 构建来源证明**（`actions/attest-build-provenance`，消费者可 `gh attestation verify` 独立验证）；RuoYi nuclei 模板包 zip 随 Release 分发（校验和一并覆盖）
- **G4 Awesome-POC 投稿材料（B 渠道，待确认投递）**：`contrib/awesome-poc/` 两篇（后台定时任务 RCE / params[dataScope] SQL 注入），POC 细节源自本项目签名靶场验证过的插件实现；同时记录：`thymeleaf_ssti.py` 的 CVE-2023-38286 归属经 NVD 核查有误（该 CVE 实为 spring-boot-admin MailNotifier 沙箱绕过），后续需修正插件元数据
- **G4 评分提升（首评 3.1 → 目标 5+）**：全部 workflow 补齐显式最小权限（Token-Permissions）；新增 CodeQL 静态分析（SAST，security-extended）；新增 Dependabot（pip + github-actions 周更）；SLSA 验签已 E2E 实证（`gh attestation verify` → SLSA v1 provenance，builder 为本仓库 release.yml）
- **插件误报基线门禁**（`tests/test_fp_baseline.py`）：把「确定不含漏洞」的良性响应喂给全部插件，断言零 CONFIRMED；另设陷阱语料，确需放宽判定的插件必须在 `KNOWN_FALSE_POSITIVES` 登记原因（技术债可见而非隐藏）。动因：实测 51 插件中 5 个（9.8%）对完全正常的 200 页面返回 CONFIRMED，而当时的测试套件对此零告警——仅约 100 处真正调用过 `verify()`
- **软 404 基线**（`lib/soft404.py`）：`Soft404Baseline` 先探测随机不存在路径建立站点基线，catch-all 路由不再把任意路径误判为「文件存在」；`backup_scan` / `source_leak` 已接入
- **检出能力矩阵**（`scripts/verification_matrix.py` → `docs/verification-matrix.md`）：按插件汇总验证级别（L3 真实软件双向验证 / L2 真实响应靶场 / L1 签名靶场 / none），证据自动提取自 lab 文档与测试源码；CI 增量门禁——none 级插件数量不得增加，矩阵文档与脚本输出强制一致
- **新增 CVE 插件**：CVE-2025-46174（重置密码页数据权限绕过，含越权场景判定与对照逻辑）、CVE-2025-70986（selectDeptTree 未授权越权读取组织架构）；均已纳入 `tests/regression_ruoyi.py`
- **目标可用性预检 + 超时熔断 + TLS 策略**：扫描前两级探测（TCP → HTTP），不可达/无响应目标秒级中止并给出可操作提示（exit=3，与 CI 模式 0/1/2 区分）；批量模式逐目标跳过并在汇总中列出；按主机共享的连续超时熔断（黑洞目标 `-p` 模式从 120 秒以上未完成降至 21 秒）；TLS 默认不校验证书（内网自签名为若依部署常态，此前该类目标所有请求降级 UNKNOWN 且无提示），`--verify-tls` 可开启严格校验；验证码 OCR 引擎改为进程级缓存（默认字典 1052 条口令，原先每个口令重建一次模型）
- **多版本矩阵工具**（`lab/version_matrix/`）：多 RuoYi 版本编译构建 + 逐插件检出对拍的本地靶场工具链

### Changed
- **插件输出通道重构**（58 文件）：插件与 core 模块的进度输出从直接 `print()` 改为 `lib.output.emit` 单一出口。CLI 模式观感与迁移前完全一致；API / 桌面端 / 测试模式自动静默（原先插件输出直接写进程 stdout 污染服务日志——实测误报基线测试向 stdout 倾倒约 2 MB 文本；静默模式下转 DEBUG 日志，`--debug` 或 `RUOYI_SCAN_DEBUG=1` 可见）。**对以 stdout 解析扫描结果的外部脚本是行为变更**：以库/API 方式调用时插件不再写 stdout
- **CI 门禁收紧**：`tests/` 与 `scripts/` 纳入 ruff lint（原先 1212 个测试完全不受 lint 约束，实测累积 16 处未用导入/顺序漂移）；覆盖率由全仓统一 70% 改为按目录棘轮（core 78 / common 84 / lib 72 / api 85 / plugins 75 / chains 95，取实测值下浮 3 点，防止低覆盖模块躲在平均值后）；`lib/output.py`、`lib/soft404.py` 纳入 mypy strict；全部 GitHub Actions 固定到 commit SHA（仅 `dtolnay/rust-toolchain@stable` 与 `pypa/gh-action-pypi-publish@release/v1` 保留浮动并注明理由）；main 分支启用保护（必过状态检查 + 禁强推/删除，管理员直推不受限）
- **目录扫描输出降噪**：目标不可用时同一失败原因只提示一次（原先 696 条路径刷出 541 行），失败原因与数量写入结果 evidence

### Notes
- **上游收录尝试存档（避免重复踩坑）**：nuclei-templates PR #17192 被以 *duplicate + unvalidated* 关闭——理由（原文要点）：① 若依指纹检测已存在于 fingerprinthub；② 定时任务未授权模板实网 0 命中（缺流行度证明）；③ 标 PR:H 但利用需 admin 会话（严重度虚高）；④ matcher 仅中文。**结论**：授权配置类模板不符合上游收录标准，策略转为「自建模板包 + Awesome-POC 等中文社区渠道」；仅当出现 CVE/CNVD 编号的若依漏洞时再考虑上游提交，且须遵守：英文结构 matcher、严重度如实、附实网证明

## [1.4.2] - 2026-09-15

### Fixed
- **指纹误判修复**: 软 404 站点（任意路径返回同页面）导致指纹误判——`core/fingerprint.py` 增加软 404 探测判定，`lab/fp_lab/server.py` 补软 404 签名，假阳测试判定补全
- **CLI 修复**: `-f` 批量模式校验分支补齐 RED/RESET 颜色导入（NameError）
- **CI**: PyPI 发布加 `skip-existing`——tag 重跑幂等，修复 v1.4.1 发布链两次因 `400 File already exists` 标红（产物无损，重复上传被 PyPI 拒绝）；忽略测试运行产物 data/acceptance_report*.json
- **文档版本号同步遗漏**: v1.4.1 发版只同步了 README.md——README_EN / docs/USAGE 停留在 1.4.0，本次全部对齐；CHANGELOG 补录 v1.4.1 段

## [1.4.1] - 2026-09-10

### Added
- **桌面端正式发布**: 桌面端全量入库 + exe 发布链路（PyInstaller 引擎 / Tauri NSIS / CI 单 exe 构建与冒烟）；单 exe 架构——引擎编译期嵌入壳内，免安装双击即用；GitHub Release 新增 desktop 产物（setup.exe + portable exe + desktop checksums）
- **G4 文档站落地**: mkdocs-material + GitHub Pages 自动部署（docs 站 URL 全量小写化重构 + 交叉引用修正）
- 社交预览图（GitHub Social Preview，1280x640）；README 新增桌面端章节 + 6 张界面截图 + 与通用扫描器的差异化对比表

### Fixed
- 桌面端：推送前全量测试修复（卸载残留引擎缓存 + 事件双推去重）；CI 单 exe 冒烟时序竞态（JobObject 挂接诊断 + 轮询等待回收）；三态统计补齐 SAFE / UNKNOWN 维度
- CI：引擎冒烟残留污染 portable 冒烟——双进程清理 + 阶段前置守卫
- 版本号同步（README 项目定位段 + whl 安装示例；README_EN / docs/USAGE 漏同步已在 1.4.2 补齐）

## [1.4.0] - 2026-09-09

### Added
- **G1 CNVD 源 + 离线 CVE 库**: `lib/cve_sync.py` 查询链扩展为 NVD → GHSA → **CNVD（无官方 API，网页抓取 best-effort，反爬静默降级）→ 离线库（内网兜底）**；新增 `data/cve_offline.json` 随包分发（20 条精选组件 CVE，scripts/build_offline_cve.py 从 component_cve_map 自动生成，--merge 保留手工 CNVD 别名）；新增 `--cve-offline <component>` 内网排查命令；**修复 package-data 只分发 *.txt 导致 component_cve_map.json 未随 wheel 发布的 bug**（安装版组件检测 CVE 比对此前空转）
- **G1 深扫爬虫增强**: `lib/auth_surface.py` 爬虫分支升级为 `crawl_with_js_urls` + `JSExtractor`——RuoYi-Vue/Plus 为 SPA，管理 API 路径多藏于 JS 包，纯 HTML 爬取覆盖不足，现从 JS 包提取 API 路径（来源标记 js）并入盘点
- **G5 合规报告模板引擎**: 新增 `lib/report_docx_template.py`——安服公司用自己的 docx 报告模板（公司抬头/Logo/整改声明），扫描后一键出交付物；占位符 `{{target}}/{{scan_date}}/{{total}}/{{high}}` 等标量注入 + `{{vuln_table}}`（定点插入漏洞明细表，低层 XML）+ `{{vuln_details}}`（逐漏洞详述）；`--report-template <path>` 一键启用，`fail_on_unresolved` 模板校验模式
- **G3 AI 闭环 v2**:
  - **生成即验证（差异化核心）**: 新增 `lib/ai_validate.py`——AI 生成插件先在签名靶场跑三态：vuln 模式 CONFIRMED 且 safe 模式不误报才允许入库（pass）；safe 模式误报触发红线直接拒绝入库并删除（fail）；靶场未覆盖该签名的转入 `plugins/_quarantine/` 隔离目录待人工复核（unverified）。`--ai-validate`（无参=生成后自动验证；带路径=对已有插件独立验证）
  - **UNKNOWN 智能降噪**: 新增 `lib/ai_triage.py`——`--ai-triage` 对无法判定结果按插件聚类分流（suspected_waf / network_error / captcha_or_auth / needs_manual_review 固定标签），LLM 可选（无 Key 规则降级）；**三态纪律红线：AI 只能输出分流标签，输出三态判定一律拒绝并降级**，输出必带免责声明
  - **本地模型支持（Ollama）**: 自定义 `RUOYI_AI_BASE_URL`（如 http://127.0.0.1:11434/v1）时无 API Key 也走 LLM 主路径（OpenAI 兼容端点不校验 Key），内网离线场景可用
- **G5 整改复测工作流**: 新增 `lib/remediation.py`——`--remediation <baseline.json>` 复测后与基线对比出**整改验证报告**（CLOSED 已闭环 / OPEN 未整改 / NEW 复测新发现 + 整改完成率 + 结论），复用 D20 指纹对比；JSON + docx 双交付物
- **G5 等保映射报告级章节**: HTML 与 docx 报告新增「合规映射」章节（等保 2.0 条款命中表 + OWASP Top 10 类别命中表，条款以编号呈现便于对照 GB/T 22239-2019 核实）——从附表升级为报告级章节；数据源为 CONFIRMED 结果 compliance 字段的聚合（`ReportBuilder.compliance_summary()`）

## [1.3.0] - 2026-09-08

### Added
- 新增 `ROADMAP.md` 发展路线图（G1-G5 + v2.0 愿景）：检测深度 / 工程债清偿 / AI 闭环 v2 / 生态社区 / 合规交付五大方向，含三条底线、度量仪表盘与落地机制；README 文档表同步入口
- **G1 认证后深度扫描（`--auth-surface`）**: 新增 `lib/auth_surface.py`——登录态接口资产盘点（若依管理端点字典 + /prod-api 前缀变体 + 登录态页面提取 + 可选浅层爬虫）+ 越权矩阵（匿名重放判未授权访问 / 低权重放判垂直越权，三态纪律与全局一致）；`--surface-account` 提供低权账号对比、`--surface-output` 输出资产清单 JSON；双路自动登录（token 型 `/prod-api/auth/login` 优先，回退标准 `/login` 链路）
- **G1 lab 认证区签名靶场**: `lab/server.py` 新增 `/prod-api/auth/login`（按账号发 admin/user 权限 token）+ `/prod-api/system/user/list` + `/prod-api/system/role/list` 垂直越权签名（vuln 低权可读 / safe 403），配套 13 个测试（单测 + 进程内真实 HTTP 集成，vuln/safe 双模式对拍）
- **G1 组件检测扩展 5 → 20**：新增 druid / xxl-job / solr / rabbitmq / elasticsearch / kibana / tomcat / jetty / shenyu / jenkins / eureka / minio / grafana / sentinel / consul 数据驱动探测器（`_COMPONENT_SPECS` 规格表，存在性/版本提取/三态判定与手写探测器纪律一致）；`data/component_cve_map.json` 同步扩充（kibana CVE-2019-7600、grafana CVE-2021-43798、tomcat Ghostcat/PUT、jenkins CVE-2024-23897、shenyu CVE-2021-37580、jetty CVE-2021-34428 等）
- **G1 CVE 双源**：`lib/cve_sync.py` 增加 GHSA（GitHub Advisory Database）回退源——NVD 未收录/不可达时按 CVE 编号查询，`RUOYI_SCAN_GHSA_TOKEN` 环境变量可提速；`CVEInfo` 增加 `source` 字段
- **G1 变体矩阵补全**：`core/ruoyi_versions.py` 新增 `RUOYI_VARIANT_INFO` 变体元数据表（7 变体的鉴权方式 / API 前缀 / 版本指纹来源）与 `get_variant_info` / `get_variant_api_prefixes` 接口；`detect_version` 支持变体感知的指纹来源优先级（向后兼容）

### Fixed
- **G2 Windows 可移植性修复（CI matrix 首跑即暴露）**: `main.py` 未强制 stdout 编码，英文 Windows（cp1252 控制台）下 banner/帮助信息中的中文触发 `UnicodeEncodeError` 使 CLI 直接崩溃退出码 1（中文系统 GBK 碰巧能编所以此前未发现）——新增 `common/console.py` `force_utf8_stdio()`，main.py 与 regression 脚本统一接入（`errors=replace`，任何终端最多乱码显示绝不中断）；补 cp1252 环境回归测试
- **G2 Windows 兼容修复**: `tests/test_report_xlsx.py` 8 处 `load_workbook` 未释放 workbook 句柄（openpyxl 内部循环引用 + close() 非 read_only 模式为 no-op），Linux 上删除打开中的文件无感、Windows 上 TemporaryDirectory 清理必报 WinError 32——断言后统一 `del` + `gc.collect()` 强制释放（5 轮稳定性验证通过）
- **CI lint 转绿**: 修复 ruff format 漂移（10 个文件 docstring 后空行重排）；lint 工具版本固定（ruff==0.16.2 / mypy==2.1.0，CI 与 pyproject dev 依赖同步），杜绝格式化工具版本演进导致的漂移复发
- **Nightly 验收修复**: 靶场容器 `docker run` 补传 `LAB_HOST=0.0.0.0`——v1.2.0 安全收口后靶场默认绑定 127.0.0.1，容器内绑定回环导致 Docker 端口映射不可达，自 8/25 起每晚启动超时；失败自动建 issue 覆盖靶场启动失败场景（旧条件在该场景下永不触发），并显式声明 `issues: write` 权限
- mypy `python_version` 目标 3.8 → 3.10（mypy 2.x 最低支持 3.10，仅影响类型分析，运行时仍支持 3.8+）
- **版本号同步修复**: `config/settings.py` VERSION 停留在 1.2.2（v1.2.3/v1.2.4 发版漏改，banner 显示旧版本号）——本次起 VERSION/pyproject/README/USAGE 四处一并对齐

### Changed
- **G2 mypy 债务清偿四批完成（350 → 0）**: core/ 25 文件全部 strict 清零（函数签名、容器泛型、Optional 注解、`cast` 消除 Any 传播、dataclass 重复字段去重、`http_code` 变量改名消除类型冲突、lib ComponentDetector/OriginIPFinder 公共类补签名）；**CI 软门禁转硬——`mypy core/ --strict` 回归任何类型错误即失败**（棘轮步骤完成使命移除），common/ + core/ 全量 strict 硬门禁就位
- **G2 CI Windows matrix**: unit 作业矩阵增加 `windows-latest`（pytest-timeout Windows 侧自动切 thread 方法），防 GBK 编码 / 路径分隔符回归；Codecov 上传收敛至 ubuntu+py3.11 组合
- **Release 发布门禁**: tag 推送先等待同一提交的 CI 全绿再构建上传（ci.yml 增加 `tags: v*` 触发），防止带病发布
- **G2 mypy 债务清偿第三批（report 系列 3 模块）**: core/ 的 report_xlsx / report / report_docx 共 ~120 个 strict 错误清零（全部渲染函数签名、ReportBuilder/MultiTargetReport 方法注解、缓存字段 Optional、`aggregate` 鸭子类型边界 `cast`、python-docx 未注解方法定向 ignore）；棘轮门禁扩至 **19 个文件**，core/ 整体错误 229 → **106**（三批累计 350 → 106，已还债 70%）
- **G2 mypy 债务清偿第二批（7 模块）**: core/ 的 ruoyi_versions / captcha_solver / auth_chain / storage / chain / session / report_sarif 共 82 个 strict 错误清零（方法签名、Optional/容器注解、OCR 返回值 str 化、`http_code` 变量改名消除与验证码变量的类型冲突）；棘轮门禁列表同步扩列，core/ 整体错误 311 → **229**
- **G2 mypy 债务清偿第一批（9 模块）**: core/ 的 http / waf_features / fingerprint_features / cache / dedup / report_pdf / engine / router / portscan 共 27 个类型错误清零（补函数签名注解、容器泛型参数、`cast` 消除 Any 传播）；CI 新增 mypy 棘轮硬门禁（已清零模块列表回归任何类型错误即失败，只增不减）
- 文档数字对齐实际状态：插件 51 个（ruoyi 18 / spring 14 / common 11 / jeecgboot 8）、测试 51 文件 1000+ 用例、lib 33 模块；`.idea/` 加入 .gitignore；CHANGELOG 版本对比链接补全

## [1.2.4] - 2026-09-07

### Added
- Release 流水线接入 PyPI（OIDC 受信任发布，`pypa/gh-action-pypi-publish`），tag 推送自动双发 GitHub Release + PyPI
- README / README_EN 快速开始改为 `pip install ruoyi-scan` 优先（Release wheel 下载降级为离线方式）

## [1.2.3] - 2026-09-07

### Added
- 扫描结束输出仓库引导（降低点星摩擦）：终端提示 + HTML 报告页脚 Star 链接
- 新增 `--no-cta` 参数与 `RUOYI_SCAN_NO_CTA` 环境变量关闭引导；非终端（管道/CI）自动静默
- 新增 `lib/star_cta.py` 及配套单元测试与调用链集成测试

## [1.2.2] - 2026-08-25

### Fixed

- **字典未随包分发**: wheel 缺少 `data/*.txt`（`data/` 无 `__init__.py` + 未配置 `package-data`），安装版 Druid 爆破/口令字典全部降级为"无法判定"；已将其作为包随 wheel 分发（实测：安装版成功执行 `ruoyi:123456` 弱口令检测）
- **冒烟门禁增强**: 新增字典文件存在性检查（`PASSWORD_DICT` / `RUOYI_DICT`），杜绝该类问题再次发布

## [1.2.1] - 2026-08-25

### Fixed

- **Release 阻断修复（Critical）**: wheel 打包缺失 `common` / `cli` 包，安装后 CLI 无法启动（`ModuleNotFoundError: No module named 'common'`）— v1.1.0 / v1.2.0 安装包均受影响；本版补齐 `pyproject.toml` include 清单并重新发布
- **构建警告清理**: `project.license` 改用 SPDX 表达式（`license = "MIT"`），消除 setuptools 弃用警告

## [1.2.0] - 2026-08-25

### Added

- **P0 版本矩阵**: 新增若依版本兼容性矩阵文档 `docs/version-matrix.md`
- **P0 Cloud 路由**: `core/router.py` 添加 `ruoyi-cloud` → `plugins.ruoyi` 路由映射
- **P0 Cloud 里程碑**: `core/ruoyi_versions.py` 添加 RuoYi-Cloud 版本里程碑和特征路径

- 方向 1-5: README 文档同步 + 依赖规范化 + pyproject.toml 现代打包 + PyPI 发布工作流 + CI 代码质量门禁
- 方向 6: 社区治理文档（CONTRIBUTING / SECURITY / CHANGELOG + Issue/PR 模板）
- **E1-E9 生态与 AI 升级**: 若依 5 变体识别（Vue3 / App / Plus / Cloud-Plus）+ 组件版本检测（fastjson / SpringBoot / Shiro / Nacos / Log4j → CVE 映射）+ nuclei 模板兼容 + 模板仓库分发 + AI POC 生成 + 团队版 API
- **F2 模板仓库上线**: ruoyi-scan-templates 官方分发源 + GitHub API 回退
- **F3 贡献者 SOP**: issue / PR 模板 + README 贡献区块
- **F4 nightly 真实靶场验收**: 基线对拍 + 自动建 issue
- **F5 拓展框架实证**: JeecgBoot 插件包（首个非若依框架）
- **F6/F7 变体与中间件**: RuoYi-Plus 变体专项 + 中间件未授权包
- **文档**: README 演示动图 + 扫描模式速览（-p vs -u）+ 双语 SEO 优化

### Security

- **W1 插件供应链**: 远程安装强制 Ed25519 验签（fail-closed）+ manifest 路径穿越 / zip-slip 防护 + cryptography 硬性依赖
- **W1 签名发布**: manifest 由 CI 自动签名（私钥存 `$RUNNER_TEMP` 用后即删，禁止手工提交）
- **W2 鉴权**: API Key 改为 `hmac.compare_digest` 常量时间比较；禁止 `?api_key=` URL 传输，仅接受 `X-API-Key` 头
- **W2 WebSocket**: `/ws/scan/{task_id}` 增加与 REST 一致的鉴权（无 Key 仅本地；有 Key 走子协议头），修复 BaseHTTPMiddleware 不拦截 WS 的鉴权绕过
- **W2 暴露面**: 带洞靶场（lab / spring / real-spring）默认绑定 127.0.0.1，Docker 内以 `LAB_HOST` 覆盖；Grafana / Prometheus 宿主端口收口 127.0.0.1；靶场启动增加安全横幅提示
- **W2 权限**: 三级权限矩阵 read / scan / admin，权限不足返回 403
- **测试**: 新增 5 个安全回归用例（WS 鉴权 4 + URL 传密钥拒绝 1），完整套件 1185 全绿
- **文档**: 新增 `docs/security_report.md` 最终安全报告，并归档至模板仓库 ruoyi-scan-templates

### Changed

- **F8/F9 Release 规范化**: checksums.txt 供应链完整性 + mypy 债务起步
- **CI 全绿**: ruff lint/format 门禁（27 处修复）+ nightly 心跳超时修复

## [1.1.0] - 2026-08-07

### Added

- **P0 重构**: main.py 从 1426 行拆分为 389 行（CLI）+ cli/runner.py + 6 个子模块
- **CLI 模块化**: 新增 cli/chain_runner.py, passive_runner.py, plugin_runner.py, serve_runner.py, tool_runner.py, dispatcher.py
- **D10-D37**: 27 个深化方向全部完成，累计 887 测试通过
- **D16**: Docker Compose + Prometheus + Grafana 监控栈
- **D18**: 38 个 POC 新增详细修复信息（代码 diff / 升级命令）
- **D24**: 38 个 POC 新增漏洞复现命令（curl / Python PoC）
- **D19**: 4 个扫描模板（quick / deep / compliance / dengbao）
- **D27**: YAML 配置文件支持（CLI 参数覆盖优先级）
- **D23**: 国际化支持（中文/英文报告切换）
- **D25**: 插件 SDK（模板生成 + 验证）
- **D28**: CI/CD 集成（严重性阈值退出 + 流水线模板）
- **D29**: 离线漏洞知识库（HTML Wiki + JSON API）
- **D30**: OAST 带外检测（自建回调服务器 + 6 种 payload 模板）
- **D31**: 业务逻辑漏洞检测（IDOR / 越权 / 参数篡改 / 竞争条件）
- **D32**: CVE 同步（NVD REST API + 24h TTL 缓存 + CWE 合规映射）
- **D33**: SIEM 集成（ECS / CEF / LEEF / JSON 4 格式 + Syslog）
- **D34**: 异步扫描引擎（aiohttp）
- **D35**: Web UI 控制台（FastAPI + WebSocket）
- **D36**: 分布式任务队列（Redis Master-Worker）
- **D37**: 结果缓存（SQLite TTL + WAL 优化）
- **P1 entry_points 注册**: 第三方插件通过 pip install 自动注册
- **P1 --async 接线**: 批量扫描异步引擎（ThreadPoolExecutor + aiohttp）
- **P1 pytest-benchmark**: 性能基准测试框架
- **shiro_rememberme 插件完善**: CVE-2016-4437 完整检测逻辑 + 修复详情 + 复现命令
- **GitHub Release 自动构建**: tag 触发 wheel + sdist 发布
- **英文 README**: README_EN.md 完整翻译
- **API 文档**: docs/api.md + OpenAPI 3.0 规范
- **插件开发教程**: docs/plugin_dev.md
- **用户指南**: docs/usage.md 完整安装配置说明

### Changed

- CLI 参数从 21 个扩展到 80+ 个（15 个功能组）
- 报告格式从 4 种扩展到 7 种（新增 PDF / Word / Excel / SARIF）
- 插件数量从 20 扩展到 38（16 ruoyi + 14 spring + 8 common）
- 仓库迁移至 xiabai2008/ruoyi-scan
- ruff format 全量格式化（185 文件）

### Fixed

- 修复 CLI 子模块循环依赖（lazy import 解决 chain_runner / passive_runner / runner 互引）
- 修复 test_d8_cli.py 导入错误（_parse_report_formats 迁移至 cli/runner）
- 修复 D9 Web API CI 挂起（_DaemonThreadPoolExecutor + atexit os._exit）
- 修复 387 个 ruff lint 错误 + 42 个 ruff format 格式问题
- 修复 CI 中 pytest 缺失、httpx2 依赖、crt.sh 真实网络请求等问题
- 修复 Signature Labs E2E 靶场缺失 11 个插件签名
- 修复验证码接口在 CI 无 OCR 依赖时导致 UNKNOWN 判定
- 修复 shiro_rememberme 插件 TODO 占位符未填写导致测试失败

## [1.0.0] - 2026-07-16

### Added

- 首次发布
- 20 个 POC 插件（若依 + Spring 专项）
- 三态判定引擎（CONFIRMED / SAFE / UNKNOWN）
- WAF 绕过（11 种策略）
- 漏洞利用链（DAG 拓扑编排）
- 多格式报告（HTML / JSON / CSV）
- 批量扫描与汇总
- 签名靶场（Flask lab）
- 887 单元测试 + 回归测试

[Unreleased]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.4.2...HEAD
[1.4.2]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.2.4...v1.3.0
[1.2.4]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/xiabai2008/Ruoyi-Scan/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/xiabai2008/Ruoyi-Scan/releases/tag/v1.0.0
