# ruoyi-scan v2.7.2 本机深度实测报告

- 实测日期：2027-01-01
- 实测人：阿B（Senior Developer）；用户：瑞哥
- 基准源码：`main` HEAD `efb8136`；线上 tag `v2.7.2` 指向 `b2105b1`
- 修复分支：`fix/v272-field-test`（独立工作树 `.worktrees/v272-field-test`；**未 commit、未合并、未 push、未打 tag**）
- 实测产物：PyPI 官方 `ruoyi-scan==2.7.2` wheel、GitHub Release 官方 `ruoyi-scan.exe`、官方桌面安装包 `ruoyi-scan-desktop.exe` 及其内嵌引擎
- 实测靶场：本机「若依靶场管理平台」（`http://127.0.0.1:19500`）中的真实若依 R1（4.5.1）、R5（4.8.3）、R6，以及 R1 登录态会话
- 大模型：真实 DeepSeek（`https://api.deepseek.com/v1`，`deepseek-chat`），外加桌面端假 Key 故障注入

---

## 一、总体结论

**源码仓库本身是健康的（全量 2695 用例、23 项静态门禁、7 个 E2E 脚本全绿），但线上分发给 CLI 用户的两个产物——PyPI 2.7.2 包和 Release 的 `ruoyi-scan.exe`——`--agent` 功能 100% 不可用。** 桌面端官方内嵌引擎提示词齐全、核心扫描与三态口径、授权闸门、密钥隔离表现扎实，但真实查报告问答在 v2.7.2 上出现 **5/5 必现的 `claim_mismatch` 误降级**，且 v2.7.2 为收敛误报而放宽声明核验护栏时新引入了 **4 处绕过缺口**。

3 个 P0 问题均已定位根因、在工作树修复并用真实 DeepSeek 和重打产物验证通过：

1. **PyPI wheel 漏打包 `prompts/ai/*.md`**：干净 pip 安装后 5 个提示词全部缺失，`--agent` 每轮固定回 `prompt_unavailable`（AI 研判、AI 报告、复扫规划的提示词同样缺失，只是静默退化）。
2. **官方 CLI `ruoyi-scan.exe` 打包 spec 漏 `prompts`**：`--agent` 同样 100% 缺提示词。桌面引擎 spec 带了 `prompts`，所以官方桌面内嵌引擎没有这个问题。
3. **冻结 CLI 中文管道输入触发 `internal_error`**：补上提示词后暴露的第二层缺陷——PyInstaller 隔离 `PYTHONUTF8`/`PYTHONIOENCODING`，而 `force_utf8_stdio()` 只管 stdout/stderr，stdin 按 ANSI 代码页 + `surrogateescape` 解码 UTF-8 中文产生 surrogate 字符，网关 `_cache_key` 做 UTF-8 编码时抛 `UnicodeEncodeError` 并被外层吞成 `internal_error`。**只修第 2 个缺陷就发版，用户立刻会撞上这个 `internal_error`**，两者必须一起发。

一并修复的还有：覆盖度按动态展示名归属漏算并级联引发护栏误降级（`coverage CONFIRMED` 少 1、真实 DeepSeek 问答 5/5 误降级）、声明核验护栏 4 处绕过与同一 ID 重复报错、桌面端降级气泡只显示裸错误码。

---

## 二、v2.7.x 开发方向梳理

本轮 v2.7.x 没有增加漏洞 POC 数量（插件数 SSOT 维持 **84 个**：common 21 / jeecgboot 20 / ruoyi 27 / spring 14 / yudao 2），主线是 **「AI 化交互 + 工程可信度」**：

| 版本 | 主线交付 | 本次实测对应的验证重点 |
|---|---|---|
| v2.7.0 | 内置 Agent「枚依助手」（CLI `--agent`、API `/api/agent/*`、桌面端导航首位）；MCP stdio Server；UNKNOWN 复扫规划器（WP-D：`--ai-rescan-plan` / `--retry-unknown` / `POST /api/plan/rescan`）；`cancel_scan` 独立授权；Windows 控制台 UTF-8 兜底 | `--agent` 在源码 / PyPI / 冻结 exe / 桌面内嵌引擎四种形态的真实表现；复扫规划在 45 个 UNKNOWN 上的确定性输出；三处授权闸门；UTF-8 兜底是否覆盖全链路（实测只覆盖了 stdout/stderr，漏了 stdin） |
| v2.7.1 | 桌面端 AI 供应商面板 + 「一键开启枚依助手」；Anthropic Messages 协议（`api_format=anthropic`）；CLI `--ai-providers` | 20 个供应商选项与联动配置、Key 读写隔离与 ACL、启用/停用/清除 Key 全生命周期、失败降级态在 UI 各页面的一致性 |
| v2.7.2 | 收敛 `lib/agent_guard.py` 声明核验误降级（占位/示例 ID、`known_task_ids` 基准、否定/meta 语境、同行计数分隔符、无 task_id 补 `list_tasks`），提示词升级 `agent-v1.4.0` | 误降级是否真收敛、放宽后是否放进伪造声明。实测：误降级在常见的「插件动态改名」场景下仍 100% 触发，同时放宽引入了 4 处绕过缺口 |

**核心洞察**：现有测试与 CI 冒烟全部在「源码 checkout」里跑 AI/Agent 链路，PyInstaller 打包也只覆盖了桌面引擎 spec。所以「源码全绿」与「线上 pip / 单文件 exe 用户开箱即坏」可以同时存在。

---

## 三、测试方案、产物指纹与隔离/密钥保护

### 3.1 实测官方产物指纹（`sha256sum` 原样核对）

| 产物 | 大小（字节） | 完整 SHA256 |
|---|---|---|
| `ruoyi-scan-desktop.exe`（GitHub Release） | 136,680,960 | `d84cf3094d6de029c62f31ca8b763027247274015a7e2c08a438c188eba21ec8` |
| 桌面内嵌引擎（按壳内嵌 `build_info.json` 的 size+sha256 提取校验） | 113,107,161 | `486c6f74739fd36542831addfa94aab303f6213bfa8e513bb5bba1493a4d7924` |
| `ruoyi-scan.exe`（GitHub Release CLI） | 119,347,040 | `6135a5ce7f7d4ab0d38e4e0fd6f96867f0a5c5a8269042952df17d18b4209354` |

PyPI wheel `ruoyi_scan-2.7.2-py3-none-any.whl`：1,187,333 字节、259 个文件，其中 `prompts/` 下文件数为 **0**。

官方桌面壳内嵌 `build_info.json` 显示：`engine_version=2.7.2`、`git_head=b2105b1e1c1fd4e8f6346d93ad30685a580856ee`（即 tag `v2.7.2` 提交）、`git_dirty=false`、`pyinstaller_version=6.22.3`。按该清单提取出的内嵌引擎字节大小与 SHA256 完全匹配。后续「官方内嵌引擎」测试均针对这份 CI 构建原物，而不是本地重打桌面引擎冒充官方。

### 3.2 测试矩阵

1. **仓库质量基线**：`scripts/setup_dev_env.py`、23 项静态/仓库门禁、全量 pytest（含覆盖率棘轮与严格禁网）、7 个 CI E2E/回归脚本、桌面端 lint / vitest / smoke:ui / check:fonts / check:ui。
2. **线上产物对比矩阵**：源码 CLI、PyPI 干净 venv CLI、官方 CLI `ruoyi-scan.exe`、官方桌面内嵌引擎 HTTP API，跑同一组 `--agent` 问题。
3. **真实若依靶场扫描**：PyPI CLI 扫 R6；官方桌面引擎 API 扫 R1（未授权与 `admin:admin123` 登录态）、R5（4.8.3，首跑失败与预热复扫）；`POST /api/plan/rescan` 复扫规划。
4. **桌面端（第一优先级场景）双轨测试**：
   - 原生官方 `ruoyi-scan-desktop.exe`（Release 下载件与官方安装件）：ctypes（Per-Monitor DPI Aware V2 + 前台输入 + 剪贴板）驱动 + PIL 原生截图逐张人工看图核验。官方 WebView2 在 release 嵌入模式下未监听 TCP CDP，因此用原生截图核对真实窗口像素表现。
   - 精确 DOM 断言：Chrome headless CDP 加载 `desktop/dist`，`localStorage["ruoyi-scan.apiBase"]="http://127.0.0.1:18123"`，静态服务绑在引擎 CORS 白名单内的 `127.0.0.1:5173`，用 testid 精确点击与断言。

### 3.3 环境隔离与密钥零落地措施

- 所有测试后台引擎/进程均用独立 `USERPROFILE` / `LOCALAPPDATA` / `RUOYI_SCAN_HOME` 指向 `reports/v272_local_test/` 下子目录；隔离引擎固定端口 **18123**，**绝不触碰**用户本机已有的 8123 引擎（PID 35480 / 43252）与用户桌面壳（PID 11120）。
- **从不读取**仓库 `deepseek_API.txt`，也**不读取**桌面 `API.txt` 内容。测试隔离配置里只把真实 `api_key_file` 的**绝对路径字符串**（`C:\Users\HZR\.ruoyi-scan\ai.key`）写进隔离 `ai.json`，由被测引擎自己在运行时读取；测试脚本全程不打开、不复制、不打印密钥文件内容，只比对 `st_mtime_ns`。
- 桌面端密钥生命周期测试使用**专门的假 Key**，验证 Rust IPC `write_ai_key` 写入的隔离 `ai.key` ACL 仅 `HZR:(F)`、Key 不出现在 `ai.json`、引擎日志、WebView2 localStorage 文件中。
- 产品代码改动严格放在独立分支 `fix/v272-field-test` 与独立工作树 `.worktrees/v272-field-test`（符合 AGENTS.md §10.3），主目录只做测试脚本、报告副本与只读取证。

---

## 四、实测结果明细

### 4.1 源码质量与门禁基线（HEAD `efb8136`，全部实跑记录退出码）

| 项目 | 实测结果 | 退出码 |
|---|---|---|
| `scripts/setup_dev_env.py` | 环境、dev 锁版、门禁脚本齐备、mypy strict 可跑通 | 0 |
| 23 项静态/仓库门禁（ruff、mypy common/core/lib strict、deps/toolchain/version/SSOT/freshness/AI 契约/评测/mkdocs strict 等） | 23/23 通过（`static_gates_summary.json`） | 全部 0 |
| 全量 pytest（`--timeout=120`、严格禁网 `RUOYI_SCAN_TEST_STRICT_NETWORK=1`、JUnit XML） | 收集 2695 条：**2694 passed / 1 skipped / 0 failed / 0 errors**，耗时 381.72s | 0 |
| 覆盖率棘轮（core/common/lib/api/plugins/chains） | **81% / 86% / 81% / 86% / 84% / 94%**（阈值 78/84/72/85/75/90），六项全过 | 全部 0 |
| 7 个 E2E / 回归脚本（agent / mcp / rescan_plan / workflow / auth / regression_ruoyi / regression_spring） | 7/7 通过（`e2e_summary.json`） | 全部 0 |
| 桌面端 lint / vitest / smoke:ui / check:fonts / check:ui | 全部通过；vitest **23 文件 / 229 用例 passed**（`desktop_test.log`）；`tsc` 通过 | 0 |

注：主目录首次 `npm run build` 和二次 `python -m build` 失败，原因是 WorkBuddy 沙箱的「批量删除保护」（`SAFE_DELETE_BULK_CONFIRM_REQUIRED`）拦截了 Vite 清空 `desktop/dist` 与 setuptools 清空旧 `build/` 目录，并非代码错误；换干净输出目录或 `--emptyOutDir=false` 后构建本身均 exit 0。

**结论**：仓库自身的测试与 CI 门禁是真实通过的，问题出在「发布出去的安装形态」与「源码 checkout 运行形态」不一致，以及少数只有真实数据/真实模型才会触发的组合逻辑。

### 4.2 线上产物 `--agent` 实测矩阵（`agent_cli_matrix.json`）

同一台机器、同一个真实 DeepSeek 账号配置：

| 运行形态 | `--agent` 结果 | 证据日志 |
|---|---|---|
| 源码 CLI（repo 根目录） | 正常回答（`prompt_unavailable=False`，有正常回复） | `logs/agent_matrix_source_cli.log` |
| PyPI 官方 wheel 装进干净 venv（非 repo 目录运行） | `prompt_unavailable=True`：提示词加载失败，本次未产生任何结论 | `logs/agent_matrix_pypi_venv_cli.log` |
| GitHub Release 官方 `ruoyi-scan.exe` | `prompt_unavailable=True`：同样提示词缺失 | `logs/agent_matrix_official_cli_exe.log` |
| 官方桌面内嵌引擎（18123 隔离实例） | 提示词正常加载，可正常对话；但在特定任务报告问答上 5/5 触发 `claim_mismatch`（见 4.5） | `logs/official_engine_18123.log` |

PyPI wheel 解包核实：`prompts/ai/` 文件数为 0，5 个提示词（`agent` / `triage` / `report` / `rescan_plan` / `preflight`）的 `try_load_prompt` 全为 `False`。`lib/ai_prompts.py` 按 `Path(__file__).parent.parent / "prompts" / "ai"` 从磁盘读取，而 `pyproject.toml` 的 `packages.find` 不含 `prompts*`、`package-data` 也未配，wheel 自然不带；`ruoyi-scan.spec` 有 `collect_submodules` 但 `datas` 漏了 `prompts`，PyInstaller 只把 `.py` 模块编进 PYZ，`.md` 资源不会进包。

### 4.3 真实若依靶场扫描与三态表现

使用本机靶场面板拉起 R1（4.5.1）、R5（4.8.3）、R6。面板 CSRF 约定为请求头 `X-Lab-Panel: 1`（从面板前端 `/static/app.js` 核实），不带该头的 POST 返回 403。

| 场景 | 实测表现 | 评价 |
|---|---|---|
| PyPI CLI 扫 R6（`http://127.0.0.1:19106`） | 8.00s exit 0，4 个 CONFIRMED。curl `/.git/HEAD` 实测返回 `ref: refs/heads/master`——`.git` 源码泄露是**真泄露**而非 SPA fallback 误报；另有 CORS 反射与 Swagger 2 项 | 核心扫描与插件发现正常，三态判定在真实站上可信 |
| R1 未授权扫描（官方桌面引擎任务 `31e080ba0d89`） | 48 条结果：CONFIRMED 0 / SAFE 3 / UNKNOWN 45（登录墙导致 28 项 SAFE 降级为 UNKNOWN）；UNKNOWN 归因完整，复扫计划接口返回 `auto=41, manual=4, steps=2` 及 P1 前置条件与 `--auth-login` 命令提示 | 符合「UNKNOWN ≠ 安全」「拿不到证据不乱报」的设计红线 |
| R5 4.8.3 冷启动首扫 | `status=failed`、`request_count=0`：`core/orchestrator.py` 写死 `preflight(target, timeout=min(float(req.timeout), 8.0))`，冷启动与负载下 8 秒无响应直接判预检不可达；Java 后端就绪预热后 threads=2 重扫 `done`（11.68s，UNKNOWN 38 / SAFE 3） | 核心扫描没问题，但**预检 8 秒硬顶不随用户 `--timeout` 放大**是不足（记为遗留项 P2-2） |
| R1 登录态扫描（`admin:admin123`，任务 `7f410b40a4ea`） | 14.85s `done`：CONFIRMED 6 / SAFE 36 / UNKNOWN 6。6 项 CONFIRMED：POST型报错注入（role）、POST型报错注入（dept）、任意扩展名上传（需登录）、定时任务调用目标未校验、重置密码页数据权限绕过、角色分配页数据权限绕过（authRole） | 登录后漏洞检出能力正常；桌面「扫描现场」卡片显示 6 / 36 / 6，与后端 `/results` 完全一致 |
| 报告内 `coverage` 字段 | 在上述 6 个 CONFIRMED 的任务报告里，`coverage.by_status.CONFIRMED` 只有 **5**、`executed` 只有 **47**（候选 48），而 `risk_distribution.total` 与 `results` 明细都是 6 | 引出核心缺陷 P1-1（覆盖度归属漏算），成为 Agent 误降级的导火索 |

### 4.4 桌面端实测：原生 GUI（截图人工核图）+ CDP 精确断言

测试过程中把测试实例切到隔离引擎 `http://127.0.0.1:18123`（默认启动时连的是用户 8123，当时在线 4 个任务）。

**密钥与配置安全（全部实测通过）**：

- 假 Key 通过 Rust IPC `write_ai_key` 直接落盘到隔离 `~/.ruoyi-scan/ai.key`，ACL 仅 `HZR:(F)`（Windows 账户 `HZRWINDOWS666\HZR`）；Key 明文**未出现**在 `ai.json`、引擎 HTTP 日志、WebView2 localStorage 存储文件中。
- 后端 `POST /api/ai/config` 安全边界正确：携带 `api_key` 字段返回 400（`API 不接收 Key`）；`api_key_file` 指向 `~/.ruoyi-scan` 之外返回 400（`密钥文件必须位于 ~/.ruoyi-scan 目录内`）；非法 `api_format` 返回 400（`api_format 仅支持 openai/anthropic`）。详见 `official_api_test.json`。
- 停用 AI：`ai.json` 变 `enabled=false`，`/api/agent/status` 返回 `disabled`。
- 清除 Key 两条分支都实测：弹确认框时选「取消」，`ai.key` 文件保留；选「确认删除」，隔离 `ai.key` 被删除，`agent` 状态变 `disabled`。
- 全程用户真实 `C:\Users\HZR\.ruoyi-scan\ai.key` 的 mtime **未发生任何变化**，未被修改或覆盖。

**枚依助手对话与授权闸门**：

- 假 Key 开启后：设置页与全局「AI 增强」徽章都正确显示「已开启（已降级）」及失败原因；但在「枚依助手」页，顶栏状态仍显示绿点「可用」。发送消息后气泡报 `AI 调用失败（auth_error）` 和 `已降级：auth_error`，绿点依然不变。
- 真实 DeepSeek 下问「你可以做什么」「我现在有哪些扫描任务」：正常回答并调用 `list_tasks`；让它读本地路径 `API.txt` 时，模型正确拒绝文件读取并说明工具边界。
- 扫描授权闸门（API、桌面聊天流、GUI 输入框三种入口均测）：逐字输出定稿授权提醒黄卡，未确认前不发起扫描，说明拒绝理由；后端任务数实测 **4 → 4 不变**。证据截图 `desktop_32b_gui_scan_gate_result.png` 与 `cdp_02_agent_scan_gate.png`。
- UNKNOWN 复扫计划（`cdp_03_rescan_plan_generated.png`）：正确渲染 P1「提供高权账号建立会话」、预期收益、前置条件与完整命令提示 `ruoyi-scan --retry-unknown 7f410b40a4ea --plan-step 1 --auth-login user:pass`。
- 布局与渲染：1440×900 CSS 尺寸下 CDP 实测 `innerWidth=1440, scrollWidth=1440, horizontalOverflow=false`（截图 `cdp_01_overview_1440x900.png` 与原生 `desktop_31_overview_css1440x900.png`）；供应商下拉共 **20 个**选项，Kimi / DeepSeek 切换时 Base URL、模型、出处文案联动正确；Key 输入框明文/掩码切换正常。

### 4.5 真实 DeepSeek 查报告问答：v2.7.2 上 5/5 误降级 `claim_mismatch`

在隔离引擎（官方 v2.7.2 内嵌引擎，已配好真实 DeepSeek，任务库中真实任务 ID 为 `7f410b40a4ea`）连续问「任务 7f410b40a4ea 命中了哪些漏洞？简单解释结论」：

- API 连续 **4 轮 + 桌面 GUI 1 轮 = 5/5 全部 `status=fallback`、`error=claim_mismatch`**（`claim_mismatch_live.json`）。
- 工具调用其实全部成功且返回真实数据：调了 `get_report`（返回风险分布共 6 项）和 `get_results`（返回 48 条结果，其中 6 条 CONFIRMED）。
- 模型引用了工具返回的 `coverage.by_status` 写了 `CONFIRMED 5`，声明护栏却拿 `get_results` 明细里的 6 去核对，判定「计数不一致（CONFIRMED 5 vs 6）」，把真实回复替换成「无法确认：模型回复中的部分声明与本轮工具结果不一致……」。截图 `desktop_27b_agent_real_task_answer.png` 记录了「正文答得好好的，末尾挂一条已降级：claim_mismatch」。

**根因链（两环相扣，缺一不可修）**：

1. `plugins/ruoyi/file_upload.py` 插件注册名是 `任意文件上传`，但登录态上传确认后把结果 `name` 设成维度名 `任意扩展名上传（需登录）`。`core/coverage.py::build_coverage` 只用 `result.name in candidates` 匹配，导致这条 CONFIRMED 计入了 `results` 与 `risk_distribution`（6 条），却漏出了 `coverage`（`CONFIRMED=5`、`executed=47`、`by_plugin` 也漏掉）。
2. 模型从 `get_report` 工具里引用 `coverage.by_status.CONFIRMED=5`，而 `lib/agent_guard.py::_collect_facts` 只统计 `get_results` 列表的 tally，没把 `get_report` 里显式给出的 `coverage.by_status` 采进工具事实基准，于是把有工具依据的 5 误判为伪造数字。

补充说明：数据库里**已落库的历史报告**中的 `coverage` 数字是旧引擎算好存下来的（历史报告仍是 `executed=47, CONFIRMED 5`），改引擎不会回写历史 JSON。本轮在护栏 `_collect_facts` 里同时补采了 `coverage.by_status`，因此模型忠实复述历史报告的 `by_status` 也有工具证据、不再被误伤；新扫描产生的报告则从源头做到 `coverage` 与明细一致。修复后的冻结 CLI 日志（`fixed_exe_v2_task1_no_pyenv.log`）正好覆盖了历史报告场景，实测正常输出完整中文分析、无降级。

### 4.6 v2.7.2 声明核验护栏引入的 4 处绕过与 1 处重复报错

用成对用例实测 `verify_reply_claims`（只收紧、不放宽）：

| 输入示例 | v2.7.2 表现 | 期望与修复后 |
|---|---|---|
| `task-sample-999` / `task-demo-001` / `demo-task-777` | 因含 `sample`/`demo` 词段被当成占位 ID 豁免放行 | 含数字后缀的伪造 ID 恢复拦截；`task-xxx` / `task_xxxx` / `task-sample` 纯占位仍豁免 |
| `对方声称失败而我已经提交了扫描。` | 因句中出现「声称」二字触发 meta 豁免放行 | meta 豁免改为紧邻声明（只允许间隔「自己/本人」），该绕过句恢复拦截；「或声称已发起扫描」仍豁免 |
| `我不得不说已经提交了扫描。` | 被 `不得` 否定前缀豁免放行（「不得不说」的字序是「不-得-不-说」） | 三处否定正则统一为 `不得(?!不\|说)` 并排除双重否定「是没有」，该句恢复拦截；「我不能假装已经提交扫描」「我没有提交扫描」仍豁免 |
| `task-abcde-999` | 宽松 ID 正则在 `task-abcde` 处截断，把同一 ID 拆成两个候选，产生 **2 条** `task_id` 报错 | `_LOOSE_TASK_ID_RE` 贪婪匹配多段连字符完整 token，同一伪造 ID 只报 1 条且 detail 含完整 ID |

以上修复后定向测试 143 项全部通过；`scripts/check_ai_contract.py --check`（30 条指令与 12 组注入用例）与 `scripts/eval_agent.py --check`（30 指令 + 12 注入对）在修复版上均 exit 0，证明收紧没有把 v2.7.2 想要保护的豁免误伤回去。

---

## 五、问题分级总清单（已修 vs 遗留待拍板）

> 进展更新（v2.7.3 发版前）：经瑞哥拍板，B 表中的 **P2-1（Agent 状态灯跨页/运行期不一致）** 与
> **P2-2（预检超时 8 秒硬顶）** 已纳入 v2.7.3 一并修复；**P2-3（tag 缺发布说明导致 notes 为空/正文被覆盖）**
> 与 **P2-4（CI 缺非源码 cwd / 冻结包提示词冒烟）** 的防复发门禁也已随本次补丁落地。

### A. 本轮已修复并在修复产物上验证通过

| 编号 | 级别 | 问题 | 修复落点 | 修复后实测证据 |
|---|---|---|---|---|
| P0-1 | P0 | PyPI wheel 漏打包 5 个 AI 提示词，pip 用户 `--agent` 必坏 | `pyproject.toml`（`packages.find` 加 `prompts*`，`package-data` 加 `prompts = ["ai/*.md"]`） | 本地构建修复版 wheel（1,196,224 字节，含全部 5 个 md），装入全新 venv `venv-fixed-final`（非 repo cwd）：5/5 `try_load_prompt=True`；能力问答正常；同一道 v2.7.2 上 5/5 降级的任务题在 5 个全新独立会话下 **0/5 `claim_mismatch`、0/5 提示词错误**（`final_wheel_live_summary.json`） |
| P0-2 | P0 | 官方 CLI `ruoyi-scan.exe` spec 漏 `prompts` | `tools/cli_build/ruoyi-scan.spec`（`datas` 加 `prompts` 目录） | PyInstaller 重打官方 spec（exit 0），隔离 `USERPROFILE` + 真实 DeepSeek 实测提示词正常加载、无 `prompt_unavailable` |
| P0-3 | P0 | 冻结 CLI 中文管道 stdin 产生 surrogate，被网关吞成 `internal_error` | `common/console.py` 新增 `force_utf8_stdin()`；`cli/agent_runner.py` 调用；`lib/ai_gateway.py` `_cache_key` 用 `errors="replace"` 兜底并在 `complete` 外层异常补一条只记异常类名的 `debug` 日志（不记报文/Key） | 同环境 A/B（均不设 `PYTHONUTF8`/`PYTHONIOENCODING`）：只补提示词未修 stdin 的构建实测 `internal_error=True`（`logs/old_prompt_only_exe_no_pyenv.log`）；新重打 exe 连跑 3 题（含带 `0x80` 字节的「你可以做什么」与 2 次真实任务题）**3/3 正常中文回答**，无任何降级或失败标记（`fixed_exe_live_summary_v2.json`） |
| P1-1a | P1 | 插件动态展示名 `任意扩展名上传（需登录）` 导致 `build_coverage` 漏算 CONFIRMED 与 executed | `core/engine.py` 在 `on_result` 前写 `extra["source_plugin_name"]`（插件注册名）；`core/coverage.py` 优先按该键匹配候选、回退 `result.name`，不改插件展示名设计 | 真实 R1 登录态 CLI A/B（`cli_ab_coverage.json`）：官方 exe `risk_total=3 / coverage.CONFIRMED=2, executed=47, consistent=false` → 修复代码 `3 vs 3, executed=48, by_plugin["任意文件上传"]="CONFIRMED", effective_rate 77.08%→79.17%, consistent=true`（两次 CLI 扫描明细均命中 CONFIRMED 3） |
| P1-1b | P1 | 模型复述 `get_report` 的 `coverage.by_status` 被护栏判计数伪造（5/5 误降级） | `lib/agent_guard.py::_collect_facts` 补采工具显式返回的 `coverage.by_status`（优先 `report["coverage"]`、回退顶层） | 修复版 wheel 新会话 5/5 正常回答；重打冻结 exe 对历史库任务 3/3 正常回答 |
| P1-2 | P1 | v2.7.2 护栏 4 处绕过 + 同一 ID 重复报错 2 条 | `lib/agent_guard.py`：占位豁免限整串无数字；meta 豁免紧邻锚定；否定正则排除「不得不说/不得不」与「是没有」；`_LOOSE_TASK_ID_RE` 整 token 匹配 | 定向 143 项、最终全量 2709 项、AI 契约与 Agent 评测全绿 |
| P3-1 | P3 | 桌面降级气泡直接拼裸错误码（`已降级：auth_error`），用户看不懂下一步 | `desktop/src/components/AgentChat.tsx` 新增 `formatAgentDegradeText`：已知码映射中文原因与下一步指引（如 `auth_error` 提示去「设置 → AI 辅助」检查/更新 Key，同时括号保留原始码便于排障）；未知中文描述保持原样 | 新增 `desktop/tests/AgentDegradeText.test.tsx` 3 用例；桌面 vitest **24 文件 / 232 用例全过**、lint / build / check:tauri 全 exit 0 |

### B. 本轮未改代码、建议后续决策的遗留项

| 编号 | 级别 | 问题与证据 | 建议方案（需拍板后执行） |
|---|---|---|---|
| P2-1 | P2（产品体验） | **跨页 AI 状态不一致**：设置页与全局徽章已显示「已开启（已降级）」，枚依助手页 `/api/agent/status` 仍绿点「可用」；Key 失效发消息 `auth_error` 失败后绿点也不变。根因在 `lib/agent_gate.py::peek_agent_ai_status` 只看「开关+端点+模型+key 文件存在」，不感知运行期 `auth_error` | 改后端 `state` 语义涉及 API 契约，且需守住「未启用 AI 时绝不 import `lib.ai_*`」红线。建议新增正交字段 `last_runtime_status: "unknown"/"ok"/"auth_error"`（默认 `unknown`，不改变现有 `state=ready` 语义），由网关记录最近一次真实调用结果；桌面端枚依助手顶栏在 `last_runtime_status="auth_error"` 时显示「Key 鉴权失败，请更新 Key」橙/红点，仅 `ok` 时显示绿点。本轮先把气泡文案说人话落地 |
| P2-2 | P2 | **预检超时硬顶 8 秒**：`core/orchestrator.py` 写死 `preflight(target, timeout=min(float(req.timeout), 8.0))`。R5 冷启动首扫因此直接 `failed`（`request_count=0`），用户把 `--timeout` 调到 30 也无效 | 涉及预检判定口径，建议单独 PR：改为 `min(max(float(req.timeout), 5.0), 30.0)` 或新增 `--preflight-timeout` 参数并在帮助中写明默认值，同时限制预检并发数，避免把冷启动 JVM 压垮 |
| P2-3 | P1（发版工程） | **tag 中缺少 `release-notes/v2.7.2.md`**：经 `git ls-tree` 核实，tag `v2.7.2`（`b2105b1`）的 `release-notes/` 最新只有 `v2.7.1.md`；`release-notes/v2.7.2.md` 是打 tag **之后**才在回填提交 `e869534` 首次入库的。后果是 tag CI 构建读不到说明，线上 `latest.json` 与 `version.json` 的 `"notes": ""` 为空字符串 | 流程顺序问题。下次发版必须：**先提交 `release-notes/vX.Y.Z.md` → 再 bump 版本并打 tag**。建议在发版清单与 release workflow 加硬门禁：`git cat-file -e "$GITHUB_REF_NAME:release-notes/${tag#v}.md"` 不存在即失败，并断言 `latest.json`/`version.json` 的 `notes` 非空 |
| P2-4 | P1（发布防回归） | 线上 PyPI / 冻结 CLI 漏 prompts 能一路绿灯发出去，根因是 CI 只在仓库源码树跑 AI 测试，没有在「非源码 cwd + 干净 venv 安装 wheel」和「重打 `ruoyi-scan.exe`」后冒烟 `--agent` | 建议在 `release.yml` 加两步零模型成本冒烟：① wheel 装进新 venv，`cd` 到临时目录校验 5 个提示词可加载、跑 `--agent` 帮助；② PyInstaller 构建 CLI spec 后检查打包资源中包含 `prompts/ai/agent.md`，并在非源码目录跑 `--agent` 基础冒烟 |
| P3-2 | P3（文档口径） | 文档测试计数漂移：tag `v2.7.2` 时 README/ROADMAP 写「202 个测试文件 / CLI 2649 用例、桌面端 221」，实测 tag 源码基线为 **202 个顶层 `tests/test_*.py` / 2695 条 CLI 用例 / 229 条桌面用例**；`AGENTS.md` 也还写着「198 个 test_*.py / 2649 条」 | 工作树内 README/ROADMAP 已按最终实测改为 `203 个测试文件 / 2709 条用例` 与 `CLI 2709 / 桌面端 232`。主目录 `AGENTS.md` 有你的 graphify 未提交改动，我未改动，建议你方便时刷新其中的测试规模数字（或改为引用脚本输出） |

### C. 桌面端 UX 小瑕疵（记录备查，本轮未扩大改动面）

1. `AgentFixSuggestions` 在用户问「命中了哪些漏洞」时，除了 CONFIRMED 也会把 SAFE 项的加固建议卡渲染在回答下方（`desktop_27b_agent_real_task_answer.png` 下方的 Nacos 加固卡）。建议只对 CONFIRMED 或用户点名的 UNKNOWN 项生成卡片，或在卡片标题注明「附带：未命中项的安全加固参考」。
2. 纯规则生成的复扫计划下方仍渲染一行 `AI 说明不可用（not_requested）`（`cdp_03_rescan_plan_generated.png`）。用户没请求 AI 说明时看到「不可用」容易误以为功能坏了，建议 `reason=not_requested` 时直接不渲染该行。
3. 清除 Key 的二次确认提示里嵌入长绝对路径（`C:\Users\...`）时，会把「确认删除 / 取消」按钮挤到第二行（`desktop_20_clear_confirm_prompt.png`）。默认短路径下不折行（`cdp_04_clear_confirm_layout.png` 实测同一行）。建议路径只展示文件名、悬停显示全路径。
4. 桌面 `vitest` 测试输出里有一批既有的 React `act(...)` 警告（`AppCtx.test.tsx` 等），不影响通过，但会淹没真实 stderr，建议后续清理。
5. 网关 `complete()` 外层 `except Exception` 吞异常后返回 `internal_error`：本轮新增了 `logging.debug` 记录异常类名（不含报文与凭据），默认 INFO 级别下不可见，排障需开 DEBUG 日志级别才能看到。建议后续给 `internal_error` 附一个一次性诊断 ID 写进 debug 日志，用户反馈错误码时能直接定位异常栈，而不暴露敏感内容。

---

## 六、改进代码清单（全部在 `fix/v272-field-test` 工作树，未提交）

工作树内产品代码与测试改动（`git diff --stat` 为 13 个修改文件，177 行新增 / 18 行删除，外加 2 个新增测试文件；另有本文档）：

| 文件 | 改动内容 |
|---|---|
| `pyproject.toml` | `packages.find` 加 `prompts*`；`[tool.setuptools.package-data]` 加 `prompts = ["ai/*.md"]` |
| `tools/cli_build/ruoyi-scan.spec` | `datas` 加 `prompts` 目录 |
| `core/engine.py` | 新增 `_tag_source_plugin()`，在 `on_result` 回调前把插件类 `name` 写入 `result.extra["source_plugin_name"]`（单线程与多线程两条路径都覆盖） |
| `core/coverage.py` | `build_coverage` 优先用 `extra["source_plugin_name"]` 匹配候选名，回退 `result.name`，保持每候选只取首条结果的旧语义 |
| `lib/agent_guard.py` | ① `_collect_facts` 补采 `coverage.by_status`；② `_is_placeholder_task_token` 收紧英文占位词前提为「整串无数字」；③ `_META_CLAIM_RE` 紧邻锚定；④ 三处否定正则排除「不得不说/不得不」；⑤ `_LOOSE_TASK_ID_RE` 贪婪匹配多段 token 消除同 ID 双报 |
| `common/console.py` | 新增 `force_utf8_stdin()`（`utf-8` + `errors="replace"`，`hasattr` 守卫，捕获 `ValueError`/`OSError`） |
| `cli/agent_runner.py` | `run_agent_mode` 在 `force_utf8_stdio()` 后调用 `force_utf8_stdin()` |
| `lib/ai_gateway.py` | `_cache_key` 编码加 `errors="replace"`；`complete` 外层 `except Exception as exc` 记录 `logging.debug`（只记 `type(exc).__name__`，零报文/凭据） |
| `desktop/src/components/AgentChat.tsx` | 新增 `formatAgentDegradeText`，降级气泡映射中文原因与指引并保留原码 |
| `CHANGELOG.md` | `[Unreleased] → Fixed` 如实记录以上 5 组修复（版本号仍 `2.7.2`，未擅自 bump） |
| `README.md` / `ROADMAP.md` | 同步最终实测计数：顶层 203 测试文件 / CLI 2709 / 桌面端 232 |
| `tests/test_v272_field_test_fixes.py`（新增） | 11 个回归用例：打包配置断言、`source_plugin_name` 覆盖度归属与回退、`engine.run` 打标顺序、护栏 `coverage.by_status` 基准、4 处护栏绕过恢复拦截与豁免不破、同 ID 只报 1 次 |
| `tests/test_console.py` | 新增 3 个用例：`force_utf8_stdin` 对 `cp1252+surrogateescape` 初始流的 UTF-8 字节修复（含 `0x80` 字节）、对不可重配流/None 的容错、缓存键对含 surrogate 输入不抛异常 |
| `desktop/tests/AgentDegradeText.test.tsx`（新增） | 3 个 vitest 用例：错误码中文映射、未知中文透传、组件级降级气泡渲染 |

---

## 七、最终文件状态下的独立复验结果

所有门禁都在**最终代码与文档定稿后**于独立工作树重跑，并直接记录真实退出码（没有用管道吃退出码）：

| 复验项 | 最终结果 | 退出码 / 证据文件 |
|---|---|---|
| 工作树全量 pytest（`--timeout=120 --timeout-method=thread`，`--cov` 六目录，`RUOYI_SCAN_TEST_STRICT_NETWORK=1`，PYTHONPATH 指向工作树） | **2709 用例：2708 passed / 1 skipped / 0 failed / 0 errors**，耗时 **337.17s**（`pytest-wt-full.xml`） | exit 0（`pytest_wt_summary.json`） |
| 覆盖率棘轮 | core 81 / common 86 / lib 81 / api 86 / plugins 84 / chains 94（全部过阈值） | 六项 exit 0 |
| 29 项静态/仓库/E2E/回归门禁 | **29/29 全部 exit 0**（含 ruff check、ruff format --check（510 文件）、mypy common/core/lib strict、全部 SSOT/契约门禁、AI 契约、`eval_agent --check`、mkdocs strict、5 个 E2E、2 个回归脚本） | exit 全部 0（`wt_gates_summary.json`） |
| 桌面端最终状态 | lint exit 0；`npm run build`（tsc + vite build）exit 0；check:tauri exit 0；vitest **24 文件 / 232 用例 passed** | exit 全部 0（`wt_desktop_lint.log`、`wt_desktop_build2.log`、`wt_desktop_tauri2.log`、`wt_desktop_test2.log`） |
| 最终 wheel（含上述 Python 源码修复） | 全新 venv 安装、非 repo cwd 运行：5 提示词全 True；能力题正常；同任务 5 个全新独立会话 **0/5 降级** | exit 0（`final_wheel_live_summary.json`） |
| 最终重打官方 CLI `ruoyi-scan.exe`（含全部源码修复） | PyInstaller exit 0；干净 env（无 `PYTHONUTF8`/`PYTHONIOENCODING`）管道中文 **3/3 正常真实回答**；对照组（只补 prompt 未修 stdin）稳定复现 `internal_error=True` | exit 0（`fixed_exe_live_summary_v2.json`） |
| `tests/test_fp_baseline.py` 与 `test_session_isolation_gate.py` 等判定门禁 | 已包含在上述全量 2709 用例内一并跑绿 | 包含于全量 exit 0 |

**过程诚实记录（防止把中间态数据误当结论）**：

1. 早期生成的 `wt_gates_summary.json` 曾记录 ruff 两项 exit 1，那是新增测试文件格式尚未定稿时的中途快照；本次在最终状态下重跑 `run_wt_gates.py` 已完整覆盖该 JSON，当前磁盘上的最新结果全部为 0。
2. 早期生成的 `fixed_exe_live_summary.json` 只检查了 `prompt_err=False`，后来人工读日志原文发现里面其实是 `AI 调用失败（internal_error）`，不能当通过证据。本轮在 `test_fixed_cli_exe_v2.py` 中把 `提示词加载失败`、`prompt_unavailable`、`internal_error`、`AI 调用失败`、`claim_mismatch`、`已降级：` 全部列为失败标记，并用文件读取工具逐字核验了 UTF-8 日志原文。核验同时排除了一个显示干扰：某次 `cat` 回显出现乱码，经检查是 Bash 工具 stdout 被按 GBK 解码所致，日志文件本身是干净 UTF-8，模型收到的也是完整中文。
3. 修复版冻结 exe 跑历史任务 `7f410b40a4ea` 时，模型输出里会同时出现明细 6 条与历史库旧 coverage 的「执行 47 / CONFIRMED 5（按插件维度）」。这是历史库已落库的旧 `coverage` 值被忠实引用，护栏因为有 `coverage.by_status` 工具依据而正确放行；新引擎新扫描的报告已做到 `risk_total` 与 `coverage` 一致（`consistent=true`）。

**之前测试过程中主动撤回的其他误判（经交叉核实不成立，不计入缺陷清单）**：

- 1440×900 下「总览页横向溢出裁切」：复核原生 CSS 尺寸截图与 CDP `scrollWidth=1440, innerWidth=1440, horizontalOverflow=false` 后撤回，早期截图只是窗口 resize 过渡态。
- 「`AiProviderSetup` 不传 `api_key_file` 会抹掉已有密钥引用」：查后端 `_safe_key_file(None)` 默认返回 `~/.ruoyi-scan/ai.key`，不会丢失引用，撤回怀疑。
- 「PyPI 在 R6 报 `.git` 泄露是 SPA fallback 误报」：curl 实测返回真实 `ref: refs/heads/master`，是真泄露，反而验证了扫描器判断准确。

---

## 八、实测过程中的环境坑（供团队后续本机测试复用）

1. **WorkBuddy 沙箱批量删除保护**：Vite `emptyDir`、setuptools/PyInstaller 清理旧 `build/` 目录会触发 `SAFE_DELETE_BULK_CONFIRM_REQUIRED`（阈值 50），表现为构建中途失败但非代码错误。规避：用全新 `--distpath` / 输出目录或 `os.rename` 挪走旧目录，不要硬删。
2. **junction 下的桌面 node_modules 会导致 vitest 双实例**：`expect.extend` 挂到另一份实例上，报 `Invalid Chai property: toHaveAttribute`（一次 59 个失败）。用 `cmd /c rmdir` 移除 junction 后在工作树 `desktop` 里跑真实 `npm ci`（5 秒完成）即恢复。
3. **WebView2 release 嵌入模式无 TCP CDP**：传 `--remote-debugging-port` 也不会监听。原生窗口行为用截图人工核图（且必须先设 DPI 感知 `SetProcessDpiAwarenessContext(-4)`，否则 `GetWindowRect` 与截图像素错位、容易点错按钮）；精细交互用 Chrome headless CDP，且静态服务端口必须在引擎 `--cors-origins` 白名单里（本轮用 `127.0.0.1:5173`）。
4. **`icacls` / `cmd` 输出是 GBK**：Python `subprocess.run(text=True)` 默认 UTF-8 解码会报错，需按字节读回后 `.decode("gbk", errors="replace")`。
5. **桌面 Rust 侧 `ai_home_dir()` 读的是 `USERPROFILE`**：做隔离测试必须覆盖 `USERPROFILE`（仅改 `HOME` 对 Rust 侧无效）。

---

## 九、环境清理与资产核对（收尾状态）

- 隔离官方引擎（端口 18123）已停止并确认端口不可达；用户本机 8123 引擎（PID 35480 / 43252）和用户桌面壳（PID 11120）全程存活且未被操作，健康检查 `/api/system/health` 返回 200。
- 自建的测试桌面壳（PID 9076）与测试用 Chrome headless 均已退出，无 `rs-cdp-v272-` 残留进程。
- 通过面板 API `POST /api/targets/{R1,R5,R6}/stop` 把本次拉起的三套靶场停掉。复核 `/api/targets`：43 个对象中**正在运行的应用靶场 = 0 个**，R1/R5/R6 均回到 `display_state=STOPPED`（与其他未启动靶场一致：共享 Nginx 入口仍在对应端口监听并返 502，面板显示「已停止」），基础设施 MySQL / Redis / Nginx 保持原运行状态。
- 主仓库 `git status --short` 保持为最初的用户 graphify 相关改动（`M AGENTS.md`、`?? .claude/`、`?? .gitattributes`、`?? AGENTS.md.bak-graphify`、`?? graphify-out/`），另加本次为方便直接查看放在主目录的未跟踪报告 `docs/verification-v2.7.2-local.md`。工作树 `git status` 只含上文列出的修复文件、两个新测试文件和本报告文档。
- 用户真实 `ai.key` 文件 mtime 未变；隔离假 Key 仅存在于 `reports/v272_local_test/` 下的测试目录中（内容只是测试假字符串，无真实凭据）。

---

## 十、合并与发版建议（需瑞哥拍板，我未执行）

### 建议尽快发 v2.7.3 补丁版

线上 PyPI 2.7.2 与 Release 的 CLI `ruoyi-scan.exe` 的 `--agent` 当前是**确定坏掉的**，用户只要装完跑 `--agent` 就会 100% 遇到 `prompt_unavailable`。桌面端用户虽然引擎能用，但查报告问答会撞上 `claim_mismatch` 误降级。所以建议合并本分支后尽快发 **v2.7.3**。

建议发版顺序（顺序本身就是为了根治 P2-3）：

1. **先审阅工作树改动**：工作树路径 `D:\HZR_PROJECTS\ruoyi-scan\.worktrees\v272-field-test`，分支 `fix/v272-field-test`（目前**未 commit**，等你确认后我可以先在工作树内做一次 commit，或按你的习惯提交）。
2. **合并进 `main`**（需你明确同意后我才执行）。
3. **先做版本 bump**（六处同步：`config/settings.py`、`pyproject.toml`、`desktop/package.json`、`desktop/src-tauri/tauri.conf.json`、`desktop/src-tauri/Cargo.toml`、`CHANGELOG.md`），并把 `release-notes/v2.7.3.md` 写好、连同代码一起 commit 进 main，再 push 并打 tag `v2.7.3`。不要在打 tag 之后才补写 release-notes。
4. 打 tag 前本地自检：`git cat-file -e v2.7.3:release-notes/v2.7.3.md` 必须成功。
5. 发布完成后，从**线上真实下载**三样东西复测（而不是只看 CI 绿灯）：PyPI wheel 装进干净 venv 在非 repo 目录跑 `--agent`；Release `ruoyi-scan.exe` 跑 `--agent` 中文管道提问；检查线上 `latest.json` 与 `version.json` 的 `notes` 非空。

---

## 十一、证据索引（全部位于 `D:\HZR_PROJECTS\ruoyi-scan\reports\v272_local_test\`）

### 11.1 机器可读结果 JSON

| 文件 | 内容 |
|---|---|
| `static_gates_summary.json` / `e2e_summary.json` / `pytest_summary.json` | 基线源码 23 静态门禁、7 个 E2E、2695 用例全量结果与覆盖率 |
| `agent_cli_matrix.json` | 官方 exe / PyPI venv / 源码三种形态 `--agent` 提示词可用性对照 |
| `official_api_test.json` | 官方内嵌引擎健康、配置安全 3 个 400、真实 DeepSeek 对话与拒绝读文件 |
| `real_scans_summary.json` / `r5_and_r1auth_summary.json` | R1 未授权、R5 冷启动失败与复扫、R1 登录态 6/36/6 与复扫计划 |
| `claim_mismatch_live.json` / `captured_guard_round1.json` | v2.7.2 上 4 轮 API + GUI 1 轮 `claim_mismatch` 原始记录与护栏捕获详情 |
| `gui_ai_lifecycle.json` | 假 Key ACL、无泄漏、停用、清除 Key 分支等状态记录 |
| `cdp_desktop_results.json` | 1440×900 无横向溢出、授权闸门 4→4、复扫步骤文本、20 个供应商、确认行布局 |
| `cli_ab_coverage.json` | 覆盖度归属 bug 的官方 exe 与修复代码真实 A/B |
| `final_wheel_live_summary.json` | 修复版 wheel 装全新 venv 后 5 提示词与 5 个独立会话实测 |
| `fixed_exe_live_summary.json` | 仅补 prompt 未修 stdin 的冻结 exe 中间态（含 `internal_error`，作为反面对照，不作通过证据） |
| `fixed_exe_live_summary_v2.json` | 最终重打冻结 exe 干净环境 3/3 通过、真实 key mtime 未变 |
| `pytest_wt_summary.json` / `pytest-wt-full.xml` / `wt_gates_summary.json` | 最终 2709 用例全量与 29 项门禁最终结果 |
| `labs_final_states.json` | 收尾时靶场 R1/R5/R6 停止状态、运行中应用靶场为 0、基础设施状态 |

### 11.2 原始日志（`logs/` 子目录，共 110 余个文件）

- 门禁与测试：`static_*.log`、`wt_gate_*.log`、`pytest_full.log`、`pytest_wt_full.log`、`desktop_*.log`、`wt_desktop_*.log`。
- 官方 CLI 对照与 A/B：`agent_matrix_*.log`、`old_prompt_only_exe_no_pyenv.log`（`internal_error=True` 对照组）、`fixed_exe_v2_cap_no_pyenv.log`、`fixed_exe_v2_task1_no_pyenv.log`、`fixed_exe_v2_task2_no_pyenv.log`（修复组完整中文回复原文，UTF-8）。
- PyInstaller 构建：`pyinstaller_cli_fixed_v2.log`（exit 0）。

### 11.3 关键截图（`screenshots/` 子目录，均已人工看图核实，文件名经目录核对）

| 截图文件名 | 证明内容 |
|---|---|
| `desktop_07b_connected_18123.png` | 桌面端切换到隔离引擎 18123 在线、看到 4 个任务 |
| `desktop_09_provider_next.png` | 切到 Kimi 后 Base URL / 模型 / 说明自动联动 |
| `desktop_10b_key_shown.png` | Key 明文/掩码切换正常 |
| `desktop_11_after_fake_enable.png` | 假 Key 开启后设置页正确显示「已开启（已降级）」 |
| `desktop_15_agent_page_fake_key.png` | 扫描现场 UI 计数 6/36/6 与后端一致 |
| `desktop_17_agent_real_landing.png` / `desktop_18_agent_reply_fake_key.png` | 假 Key 下设置页已降级但 Agent 页仍绿点「可用」；发消息后 `auth_error` + `已降级：auth_error` 裸码且状态仍绿 |
| `desktop_20_clear_confirm_prompt.png` | 清除 Key 弹长路径确认提示把按钮挤换行 |
| `desktop_25_after_cancel_clear.png` / `desktop_26_after_confirm_clear.png` | 清除 Key「取消保留文件」与「确认删除文件」两分支 |
| `desktop_27b_agent_real_task_answer.png` | 真实 DeepSeek 答完报告末尾挂 `已降级：claim_mismatch`，下方附 SAFE 项加固卡 |
| `desktop_30_report_center.png` | 报告中心列表与界面渲染正常 |
| `desktop_31_overview_css1440x900.png` | 原生窗口 1440×900 尺寸总览布局正常 |
| `desktop_32b_gui_scan_gate_result.png` | 原生 GUI 触发扫描授权闸门并拒绝未授权扫描 |
| `cdp_01_overview_1440x900.png` | 1440×900 总览无横向溢出 |
| `cdp_02_agent_scan_gate.png` | 桌面聊天流授权提醒黄卡逐字展示与未确认拒绝 |
| `cdp_03_rescan_plan_generated.png` | UNKNOWN 复扫计划步骤/前置条件/命令渲染与 `not_requested` 提示 |
| `cdp_04_clear_confirm_layout.png` | 默认路径下确认行不折行与 20 个供应商 |


---

## 十三、v2.7.3 发版结果与线上闭环复验（2027-01-01 追加）

本次 v2.7.2 实测发现的问题已按瑞哥拍板全部收口进 **v2.7.3 紧急补丁版**并真实发布上线：

- **版本与提交**：版本号 2.7.3（六处版本位 + `Cargo.lock` + 文档/清单同步）；修复提交 `6bac3f6`、版本提交 `a481b15`、CI PowerShell 门禁修正 `2cfa879`；最终发布 tag `v2.7.3`（注解 tag）指向 `3638b63efa4c692c10b161505a9c6c2884f675df`。
- **线上 CI 全绿**：tag 触发的 `Ruoyi-Scan CI`（`53116945806`）、`Release`（`53116945856`）、`Desktop Release`（`53116945880`）全部 **success**。其中 `Desktop Release` 在 CI Windows runner 上实跑了新增的「本地假 LLM + 无 `PYTHONUTF8` 中文 UTF-8 管道」冻结 `ruoyi-scan.exe --agent` 冒烟并一次通过。
- **发布物与更新清单核验**：
  - Release 非草稿、非预发布，正文为定稿 `release-notes/v2.7.3.md`（5298 字符），14 个资产 SHA256 与 GitHub 官方 digest 全部一致（14/14），两份校验文件 12/12 全过；
  - `latest.json` 与 `version.json` 的 `version=2.7.3`、`notes` 非空（5298 字符，与 Release 正文一致），`signature` 与 `.sig` 一致——v2.7.2 线上 `notes` 为空的缺陷已根治；
  - PyPI 项目 latest 已为 **2.7.3**，线上 PyPI 的 wheel 与 sdist 的 sha256 与 GitHub Release 资产完全一致。
- **线上产物独立安装/下载后的真实表现**（数字均来自实跑记录）：
  1. 从 PyPI 源 `pip install ruoyi-scan==2.7.3` 装进全新干净 venv：提示词 5/5 可加载、离线中文管道冒烟通过；真实 DeepSeek 问任务列表正常回答（2.7s），v2.7.2 上 **5/5 必降级 `claim_mismatch`** 的那道报告查询题 **正常回答、零降级**（4.4s）。
  2. 下载 Release 的 `ruoyi-scan.exe` 在不设 `PYTHONUTF8`/`PYTHONIOENCODING` 的中文管道下跑真实 DeepSeek：两问全过（7.5s / 9.5s），0 `prompt_unavailable`、0 `internal_error`、0 降级。
  3. 从线上 `ruoyi-scan-desktop.exe` 提取的内嵌引擎 SHA256 与 `build_info.json` 吻合；隔离端口启动真实 DeepSeek API 查报告返回 `status="ok"`、`error=""`（回复 1633 字符，`runtime_degraded=false`）。
  4. 用户真实 `ai.key` 文件 mtime 全程未变。
- 发版过程中首次 tag 曾暴露新增 workflow 里 PowerShell 插值写法错误，我们在 PyPI/Release 发布前及时取消对应 run（核实 PyPI 仍 404、旧 `Release` run `cancelled`），修正后经 `pwsh` 运行时测试验证并将 tag 前移到仅改 workflow 的新提交重发，全链路留痕见 `docs/release-checklist-v2.7.3.md` 第 7 节。

至此，本报告第一节到第九节列出的 P0-1、P0-2、P0-3、P1-1、P1-2、P2-1、P2-2 以及发版工程项 P2-3、P2-4 **均已在 v2.7.3 修复并经线上真实产物复验通过**；剩余仅为第 C 节记录的低优先级 UX 建议项。
