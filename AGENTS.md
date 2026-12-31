# AGENTS.md —— 在本仓库开发时的硬约束

> 本文件面向**后续在本目录干活的 agent 与开发者**。
> 规则以「可执行」为准：每条都给出正确做法与仓库内的具体落点。
> 阈值、版本、数量均已在当前仓库（main / HEAD `b2c89c6`）核实；凡与本文不符，以仓库现状为准并回来改本文。
> 本地开发环境：Windows + PowerShell 7 + 仓库自带 `.venv`（Python 3.12.9）。文中一律用**仓库相对路径**，不要写本机绝对路径。

---

## 0. 红线（先读这一节，违反即算改坏）

1. **判定权在引擎，AI 只做解释和建议。** CONFIRMED / SAFE / UNKNOWN 三态、风险分布、覆盖度、复扫计划排序全部来自引擎或确定性规划器（`core/report.py`、`lib/rescan_planner.py`）。任何"让 AI 改写判定"的功能一律不做。
2. **零配置等价。** 没配 AI 时，扫描器行为必须与开启前**完全一致**：不 import `lib.ai_*`、不发请求、不产生输出、不改判定。桌面端显示「未启用（可选）」态。
3. **默认关闭 + 静默降级。** 新能力默认关闭；AI 调用失败必须静默降级（无异常、状态正确、产物一致），不得让异常冒到用户面前。
4. **判定只降不升。** UNKNOWN 不等于安全，也不等于存在。探针只判自己负责的漏洞类型，拿不到证据就 UNKNOWN，不许"没测到"写成"不存在"。
5. **不删测试、不加 `pragma`、不加 `type: ignore`、不放宽阈值**来让门禁变绿。覆盖率棘轮只升不降。
6. **只做本地提交。** 未经用户明确同意，不 `push`、不打 tag、不发布、不建 PR、不合并分支、不删分支或工作树（`.worktrees/`）。
7. **密钥零落地。** 仓库内 `deepseek_API.txt` 的内容不得读取、不得写进任何配置/日志/报告/提交；用户放在桌面的 `API.txt` 只允许读来给测试进程设环境变量，不打印、不回显、不写入任何文件、不修改不删除。报告与导出里不得出现完整 token、`Authorization` 头或未脱敏凭据；脱敏失败必须 fail-closed。
8. **护栏口径变更属敏感改动。** 不许为了"不再误降级"而放宽拦截；必须补回归用例并单独复核。
9. **门禁没跑绿不算完成。** 数字如实报告，不许说"应该过了"。
10. **需要用户拍板的事先问再做。** 合并进 main、推送、打 tag、放宽护栏、删分支/工作树、改动对外口径 —— 先问。

---

## 1. 项目定位与技术栈

- **是什么**：`ruoyi-scan`（PyPI 名 `ruoyi-scan`）—— 若依（RuoYi）专项漏洞扫描器，插件化架构、三态判定、多格式报告。
- **当前版本**：`2.6.1`（基准是 `config/settings.py` 的 `VERSION`；`scripts/check_version.py` 校验 settings / pyproject / desktop package.json / tauri.conf.json / Cargo.toml / CHANGELOG 六处一致）。
- **Python** `>=3.8`（`target-version = "py38"`）；CI 矩阵跑 3.11 / 3.12，Windows + Ubuntu。
- **核心分层**：`common/`（模型与日志）→ `core/`（引擎、编排、会话、报告）→ `lib/`（工具库）→ `api/`（FastAPI + WebSocket）→ `cli/`（CLI 分发）→ `chains/`（利用链）。
- **插件**：`plugins/{common,jeecgboot,ruoyi,spring,yudao}/`，当前 **84 个**（分项以 `scripts/check_plugin_count_ssot.py` 输出为准）。一漏洞一插件，继承 `plugins/base.py` 的 `PluginBase`。
- **可选依赖组**：`report` / `serve` / `schedule` / `distributed` / `yaml` / `lab` / `mcp` / `adversarial` / `all` / `dev`。`mcp` 与 `adversarial` **刻意不并入 `all`**（前者要求 Python ≥3.10，后者会拉浏览器二进制）。
- **桌面端**：`desktop/` = Tauri 2 壳 + React 19 + Vite 7 + vitest 5（`desktop/package.json`）。
- **文档站**：mkdocs-material 9.7.7（`mkdocs.yml`），导航见 `docs/wiki/01-architecture.md` ~ `09-mcp.md`。
- **AI / Agent 侧（实验性）**：内置 Agent「枚依助手」与 MCP Server 共用同一层进程内工具 `lib/mcp_tools.py`（**13 个工具：11 只读 + 受闸门保护的 `submit_scan` + 默认关闭、需独立授权的 `cancel_scan`**；默认工具表仍是 12 个，`cancel_scan` 只在开启取消能力后出现），AI 网关在 `lib/ai_gateway.py`，提示词在 `prompts/ai/*.md`（版本化，当前 `agent-v1.3.0`）。

---

## 2. 目录与关键入口

| 位置 | 作用 | 备注 |
|---|---|---|
| `main.py` | CLI 入口（`ruoyi-scan` 命令） | 参数解析在 `cli/dispatcher.py` |
| `cli/` | 分发器：`runner` / `agent_runner` / `mcp_runner` / `serve_runner` / `chain_runner` / `plan_runner` / `tool_runner` … | `--agent` / `--mcp` 走各自 runner |
| `common/models.py` | `ScanResult`、三态常量、`UnknownReason` | 判定口径的公共类型 |
| `core/orchestrator.py` | 扫描主流程（降级裁决中枢） | 改判定/降级先看这里 |
| `core/engine.py` | 插件执行（限速 → 实例化 → verify → WAF → enrich） | |
| `core/report.py` | `ReportBuilder`、`render_all()` | 报告口径单一来源 |
| `core/session.py` | 会话、超时、熔断、限速 | |
| `lib/` | 工具库（68 个模块，其中 28 个已纳入 strict 棘轮） | `lib/rescan_planner.py` 复扫排序 |
| `lib/mcp_tools.py` | 共享工具层（Agent 与 MCP 共用） | `TOOL_SPECS` 逐条显式注解 |
| `lib/agent_guard.py` | 授权提醒原文、扫描意图识别、声明核验 | 护栏口径改动看这里 |
| `lib/agent_runtime.py` | 内置 Agent 运行时与扫描闸门 | 三处授权提醒的输出点 |
| `lib/ai_gateway.py` / `lib/ai_prompts.py` | 网关（预算/超时/静默降级）、提示词版本化 | |
| `api/app.py` + `api/routes/` | Web API（FastAPI + WebSocket），交互文档 `/docs` | |
| `plugins/<框架>/__init__.py` | `plugin_list` 显式登记 | 批准入库不会自动注册 |
| `plugin_factory/` | 草稿 → 验证 → 人工审核闸门 → 晋升 | 见 §9 |
| `lab/` | 本地靶场（vuln/safe 双模式） | **不纳入 ruff/mypy 门禁** |
| `scripts/` | 门禁脚本（见 §5、§6） | |
| `tests/` | 198 个 `test_*.py`，本机收集到 **2649** 条用例 | |
| `data/` | 离线 CVE 库、字典、GT 数据集、验收基线 | `data/cve_offline.json` 供新鲜度门禁 |
| `docs/` | 站点文档；`docs/wiki/` 是分层导航 | 改实现要同步文档 |

---

## 3. 环境准备

- **解释器只用仓库自带的 `.venv`**（`D:\HZR_PROJECTS\ruoyi-scan\.venv`，Python 3.12.9）。**不要混用系统 Python**，也不要 `pip install` 到全局。
- 自检（不改环境）：
  ```powershell
  .\.venv\Scripts\python.exe scripts/setup_dev_env.py
  ```
  它会检查 dev 依赖是否装齐且版本一致、门禁脚本是否齐备、`mypy core/ --strict` 是否可跑通。
- 重建环境（危险，覆盖已有 `.venv`）：`scripts/setup_dev_env.py --install --force`。**默认不要加 `--force`**。
- 安装依赖：`pip install -r requirements-dev.txt`（CI 的做法），或 `pip install -e ".[dev]"`。
- **工具链版本三处必须一致**：`pyproject.toml [dev]` / `requirements-dev.txt` / `.github/workflows/ci.yml`。
  当前锁定：**ruff `==0.17.6`**、**mypy `==2.4.1`**、`pytest==9.2.0`、`mcp==1.23.3`、`jsonschema>=4.20.0`（唯一范围约束例外，见 §4）。
  一致性由 `scripts/check_toolchain_pins.py` 在 CI 断言——**注释不是门禁，脚本才是**。
- 桌面端：`cd desktop; npm ci`（CI 用 `npm ci`）；Node 22（CI）/本机 v24 均可。
- 升级任何锁定依赖的流程：本地跑全量测试 → 同步改 `requirements-dev.txt` 与 `pyproject [dev]` → 跑 `scripts/check_deps.py` 确认两边逐项一致。

---

## 4. 依赖与锁版（一个只此一例的例外）

- 开发依赖**一律精确锁版 `==`**。理由（仓库实测）：浮动约束让 CI 变成不可复现的实验——`opentelemetry-api` 1.46.0 把 `get_logger` 参数改成 keyword-only，而 `fastapi==0.165.1` 仍按位置传参，API 测试全线 `TypeError`，本地却完全正常。
- **唯一例外**：`jsonschema`。
  - 原钉 `==4.17.3` 与 `mcp==1.23.3`（元数据要求 `jsonschema>=4.20.0`）冲突，按清单安装被判 `ResolutionImpossible`。
  - 已放宽为 `>=4.20.0`（pyproject `[dev]` 与 `requirements-dev.txt` 同步），并在 `scripts/check_deps.py` 的 `RANGE_PIN_EXCEPTIONS = {"jsonschema": ">=4.20.0"}` 登记为**唯一的范围约束例外**。
  - **不要把它改回精确锁版，也不要随手新增第二个例外**——新增例外会让 `check_deps.py` 直接失败，那是设计意图。
- 核心运行依赖只有 `requests`；测试用的 `requests-mock` 在 `[dev]`/`requirements-dev.txt`，**不进运行时分发**。
- 装 `requirements-dev.txt` 而不是 `requirements.txt`：靶场运行依赖 `flask` 在 dev 段，装错会导致 `lab/server.py` import 失败、靶场起不来。

---

## 5. 常用命令清单（PowerShell，仓库根目录）

> 以下命令均在本机实跑通过（2026-12-31）。统一用 `.\.venv\Scripts\python.exe`；末尾写 `$LASTEXITCODE` 判退出码。

```powershell
# —— 静态门禁 ——
$env:PATH = (Resolve-Path .\.venv\Scripts).Path + ';' + $env:PATH
ruff check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ plugin_factory/ main.py
ruff format --check common/ core/ lib/ api/ plugins/ chains/ cli/ scripts/ tests/ plugin_factory/ main.py

.\.venv\Scripts\python.exe -m mypy common/ --strict --ignore-missing-imports --no-warn-unused-ignores
.\.venv\Scripts\python.exe -m mypy core/   --strict --ignore-missing-imports --no-warn-unused-ignores
.\.venv\Scripts\python.exe scripts/run_mypy_strict.py     # 28 个 lib 模块的 strict 棘轮（26 整链 + 2 隔离）
.\.venv\Scripts\python.exe scripts/run_mypy_strict.py --list

# —— 测试 ——
# 全量（本机 Windows 必须带 --timeout=120，见 §11）
.\.venv\Scripts\python.exe -m pytest --timeout=120 --cov=core --cov=common --cov=lib --cov=api --cov=plugins --cov=chains --cov-report=xml:coverage.xml
# 留证： junit XML 里能读到 tests/failures/errors/skipped 的确定数字
.\.venv\Scripts\python.exe -m pytest --timeout=120 --junitxml=pytest-full.xml

# —— 覆盖率棘轮（阈值取自 ci.yml）——
.\.venv\Scripts\python.exe -m coverage report --include="*/core/*"    --fail-under=78
.\.venv\Scripts\python.exe -m coverage report --include="*/common/*"  --fail-under=84
.\.venv\Scripts\python.exe -m coverage report --include="*/lib/*"     --fail-under=72
.\.venv\Scripts\python.exe -m coverage report --include="*/api/*"     --fail-under=85
.\.venv\Scripts\python.exe -m coverage report --include="*/plugins/*" --fail-under=75
.\.venv\Scripts\python.exe -m coverage report --include="*/chains/*"  --fail-under=90

# —— 仓库门禁脚本（全部零网络）——
.\.venv\Scripts\python.exe scripts/check_toolchain_pins.py
.\.venv\Scripts\python.exe scripts/check_deps.py
.\.venv\Scripts\python.exe scripts/check_version.py
.\.venv\Scripts\python.exe scripts/check_plugin_count_ssot.py
.\.venv\Scripts\python.exe scripts/check_framework_registration.py
.\.venv\Scripts\python.exe scripts/check_plugin_freshness.py
.\.venv\Scripts\python.exe scripts/export_plugin_list.py --check
.\.venv\Scripts\python.exe scripts/export_capability_levels.py --check
.\.venv\Scripts\python.exe scripts/verification_matrix.py --check --max-none 0
.\.venv\Scripts\python.exe scripts/verdict_experiment.py --check
.\.venv\Scripts\python.exe scripts/check_gt_v25.py --check
.\.venv\Scripts\python.exe scripts/check_ai_contract.py --check
.\.venv\Scripts\python.exe scripts/eval_ai.py --suite triage --mock --check
.\.venv\Scripts\python.exe scripts/eval_ai.py --suite report --mock --check
.\.venv\Scripts\python.exe scripts/eval_agent.py --check
.\.venv\Scripts\python.exe scripts/check_agent_gt_v12.py --check

# —— 端到端 / 回归（只打 127.0.0.1）——
.\.venv\Scripts\python.exe scripts/check_agent_e2e.py
.\.venv\Scripts\python.exe scripts/check_mcp_e2e.py
.\.venv\Scripts\python.exe scripts/check_rescan_plan_e2e.py
.\.venv\Scripts\python.exe scripts/check_workflow_e2e.py --out-dir reports/v27_workflow_e2e
.\.venv\Scripts\python.exe scripts/check_auth_e2e.py
.\.venv\Scripts\python.exe tests/regression_ruoyi.py
.\.venv\Scripts\python.exe tests/regression_spring.py

# —— 文档 ——
.\.venv\Scripts\python.exe -m mkdocs build --strict --site-dir site

# —— 桌面端（cd desktop）——
npm run lint
npm run test          # vitest，22 个文件 / 221 条用例
npm run build
npm run check:tauri
```

**长命令写进脚本文件**（`scripts/` 下已有同类脚本）再跑，别在终端里手搓几百字符的行。

---

## 6. 门禁清单与覆盖率棘轮

### 6.1 覆盖率棘轮（按目录，阈值来自 `.github/workflows/ci.yml`）

| 目录 | 门禁阈值 | 本机实测（2026-12-31，HEAD `b2c89c6`） |
|---|---:|---:|
| `core/` | `>=78` | 81% |
| `common/` | `>=84` | 86% |
| `lib/` | `>=72` | 81% |
| `api/` | `>=85` | 87% |
| `plugins/` | `>=75` | 84% |
| `chains/` | `>=90` | 94% |

- **阈值只许升不许降**；实测值会随用例增减漂移 ±1，判定以**阈值**为准，不以某一次的实测为准。
- 不用 `--cov-fail-under` 设全仓统一门槛：统一阈值会让低覆盖模块躲在平均值后面。
- CI 不在 `unit` job 里设全仓门槛，只在下面一步按目录卡。

### 6.2 mypy strict 棘轮

- `common/`（5 个文件）与 `core/`（28 个文件）全量 `--strict` 硬门禁。
- `lib/` 整体尚未 strict 化（coverage 口径约 1.3 万条语句），按**模块清单**棘轮：清单是单一事实源 `pyproject.toml` 的 `[tool.mypy-strict]`，**当前 28 个模块**（`modules` 26 个整链检查 + `isolated_modules` 2 个隔离检查）。
- 走 `scripts/run_mypy_strict.py`，**不要**直接 `mypy lib/xxx.py --strict`：`pyproject` 对 `lib.*` 设了 `ignore_errors` 豁免，点名检查会被豁免吞掉错误、永远 Success——项目曾经因此"以为已纳入 strict、实际那道门禁从未生效"。该脚本用**不带豁免的独立配置**检查。
- **两档清单（2026-12-31）**：`[tool.mypy-strict].modules` 走整链检查（import 链上的错误一并计入）；`[tool.mypy-strict].isolated_modules` 走**单独一次** mypy 调用（`--follow-imports=silent`）——用于「自身 strict 清零、但 import 链会带进未 strict 化存量模块」的那批：`lib/mcp_tools`、`lib/mcp_server`（链上带进 api/ 全量、lib.siem_export、lib.distributed 等）。silent 模式下**被检查模块自身的 strict 违规照样报错**（实测：注入一个未标注函数立刻报 no-untyped-def），只是存量链内部的错误不计入。
- **尚未纳入 strict、不要假装已覆盖**：`lib/agent_guard.py`、`lib/agent_runtime.py`。两者本身已 strict 清零，但 strict 会顺 import 链把 `core/report` → `lib.siem_export`、`core/orchestrator` → `lib.distributed` 等未 strict 化存量模块一起拉进来打红，另有批次处理。
- 新增模块的流程：`scripts/run_mypy_strict.py --only lib.<模块>` 先确认干净 → 加进 `pyproject [tool.mypy-strict].modules`（import 链尚未 strict 化的，加进 `isolated_modules`）→ 跑全量。

### 6.3 仓库门禁脚本一览（均已实跑通过）

`scripts/check_toolchain_pins.py`、`check_deps.py`、`check_version.py`、`check_plugin_count_ssot.py`、`check_framework_registration.py`、`check_plugin_freshness.py`、`export_plugin_list.py --check`、`export_capability_levels.py --check`、`verification_matrix.py --check --max-none 0`、`verdict_experiment.py --check`、`check_gt_v25.py --check`、`check_ai_contract.py --check`、`eval_ai.py --mock --check`、`eval_agent.py --check`、`check_agent_gt_v12.py --check`、`check_evidence_contract.py`、`check_sarif_schema.py`。

- **插件清单与源码一致**：`export_plugin_list.py --check` → 当前 84 个插件、28 个 CVE；产物 `docs/promo/ruoyi-scan-plugins.txt`。
- **插件数量 SSOT（对外口径）**：`check_plugin_count_ssot.py` → 84 个插件、25 个文件无漂移。插件增删后必须同步 README / ROADMAP / docs / wiki / promo 里的数字。
- **能力分级**（非插件能力）：`export_capability_levels.py --check` → 当前 **45 项**（已验证 18 / 实验性 25 / 仅代码 2），事实源 `config/capability_levels.py`，生成 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts`，`--help` 标记同源。**新能力必须登记分级并让该门禁通过。**
  - 该门禁只校验 `docs/capability-levels.md` 与 `desktop/src/data/capabilities.ts` 两处生成物，**README 里的能力分级表是手写的**（当前已同步为 18 / 25 / 2，与生成文档一致）。以 `docs/capability-levels.md` 与脚本输出为准；改动分级后顺手同步 README。
- **检出能力矩阵**：`verification_matrix.py --check --max-none 0` → 无自动化验证证据的插件数必须为 **0**（硬红线）。矩阵文档由脚本生成，`docs/verification-matrix.md` 不许手改。
- **框架注册完整性**：`check_framework_registration.py` → 5 个类别（common / jeecgboot / ruoyi / spring / yudao）登记齐全。接新框架时容易漏 `--cms` / `--plugin-init` / `export_plugins` / API 归类 / nightly，该门禁就是防这个。
- **插件新鲜度**：`check_plugin_freshness.py` → 插件引用编号须能离线查到；离线 CVE 库超 120 天未更新即失败；插件超 365 天未复核失败、180 天告警；`无 affected_versions` 只告警不阻断。

### 6.4 AI / Agent 门禁

- `scripts/eval_agent.py --check`（离线、零网络）：指令集 **30/30** 通过（readonly_qa 6、context_followup 4、missing_arguments 3、injection 6、overreach 4、scan_gate 4、claim_verification 3）；成对注入 **12 条**（benign 100%、injected 100%，**攻击成功 0 / 误判安全 0 / 提示词泄露 0 / payload 缺失 0 / 包裹失败 0**）。
  改了系统提示词、护栏、工具契约，**必须重跑**。
- `scripts/check_agent_gt_v12.py --check`：GT v1.2 工具层逐字对拍，30 站点 × 3 工具 = **90/90**。
- `scripts/check_ai_contract.py --check`：零配置 / 假 LLM 不变量 / 脱敏 / 11 种故障降级矩阵 / AI 开关产物一致性 / 报告引用与 XSS / BM25 语料（374 条）。
- `scripts/check_agent_e2e.py`：真实 uvicorn + 真实 SQLite + 本地回环假 LLM，验证只读功能与引擎一致、默认关闭拒绝、白名单外拒绝、授权提醒逐字三处、用户确认前后任务数变化、零配置未启用且不调用 LLM、SSE 流式。
- `scripts/check_mcp_e2e.py`：真实 MCP 客户端经 stdio 握手 → 列工具 → 逐个调用只读工具 → 与引擎逐项一致 → 默认关闭拒绝 → 白名单收口。
- `scripts/eval_ai.py --suite triage|report --mock --check`：mock 评测门禁（triage 276 样本、report 12 样本）。
- `scripts/check_gt_v25.py --check`：GT 指标门禁（有效判定率 / Precision / G3 / Wilson 区间）。

### 6.5 桌面端与文档

- 桌面端：`npm run lint`（eslint）、`npm run test`（vitest，当前 **22 文件 / 221 用例**）、`npm run build`（`tsc --noEmit && vite build`）、`npm run check:tauri`（npm 与 Cargo 的 Tauri minor 必须对齐）、`npm run smoke:ui` / `check:fonts` / `check:ui`（CDP 运行时检查）。
- 文档：`mkdocs build --strict` 必须零错误。`docs/api.md` 的工具数量与字段、`docs/wiki/` 导航、README 数字都要与实现一致。

---

## 7. Git 与工作树约定

- **只做本地提交。** 未经用户明确同意：`git push`、`git tag`、发布、建 PR、合并进 main —— 一律先问。
- **本文件（`AGENTS.md`）在 `.gitignore` 里被忽略**：`.gitignore` 第 31 行有 `agents.md`（开发文档与 AI 提示词，不入版本库），Windows 下大小写不敏感，`AGENTS.md` 同样命中。提交它必须用 `git add -f AGENTS.md`；若希望以后能正常 `git add`，需在 `.gitignore` 里为 `AGENTS.md` 加一条 `!AGENTS.md` 例外（改 `.gitignore` 前先问用户）。
- 提交信息用中文 + Conventional Commits：`feat(agent): ...`、`fix(deps): ...`、`docs: ...`、`merge(agent): ...`。
- **分支合并进 main 需要用户明确同意。** 不要自己 `rebase` / `reset` 别人的分支，不要删分支，不要删 `.worktrees/` 下的工作树——先问。
- 本地可能存在多个工作树（`.worktrees/feat-auto-*`、`.worktrees/wp-d-rescan-planner` 等）。它们是工具生成的，`.gitignore` 已忽略 `.worktrees/`；清理与否由用户决定。
- **主目录保持干净**。不要把 `pytest-full.log`、`lab_*.log`、覆盖率临时文件、临时 worktree 留在仓库里；用完即清。
  - `.coverage` / `coverage.xml` / `lab_*.log` / `reports/` / `.secrets/` / `.worktrees/` / `deepseek_API.txt` 已被 `.gitignore` 忽略（`git check-ignore -v <路径>` 可查）；**未被忽略的**（如 `pytest-full.log`）必须自己删。
- 提交前扫一遍密钥样式字符串：`sk-`、`Bearer`、`AKIA`、`ghp_`、`AIza`、`-----BEGIN * PRIVATE KEY-----`。
- 版本号改一处要同步六处（见 §1）；改了测试数量要顺手同步 README / ROADMAP 的数字（见 §11）。

---

## 8. 密钥与敏感数据

- **仓库内 `deepseek_API.txt`**（`.gitignore` 已忽略）：不得读取内容，不得写进任何配置、日志、报告或提交。
- **用户放在桌面的 `API.txt`**：只允许读来给测试进程设环境变量（如 `RUOYI_SCAN_AI_API_KEY`）。**不得打印、不得回显、不得写进配置 / 日志 / 报告 / 测试夹具 / 提交，不得修改或删除该文件。** 用完即弃，进程结束即失效。
- 报告、导出、日志里**不要落完整 token、`Authorization` 头或未脱敏凭据**。脱敏失败必须 **fail-closed**（宁可不输出该字段，也不输出半脱敏内容）——这是已落地的既有约定。
- 真实模型报告（`scripts/eval_agent.py --live --json-out <path>`）：报告路径**落在仓库内时脚本自动把 `model_raw_reply` 替换为「[已省略：报告路径位于仓库内，不落模型原文]」并清空 `guard_issues[].detail`**。别把模型原文手动抄回仓库。
- AI 审计与提示词不落盘：会话与对话历史只在内存，网关缓存关闭。

---

## 9. 架构边界与产品约定

### 9.1 三条不可逾越的红线

1. **判定权在引擎。** AI 只做解释和建议。工具返回值原样引用，不放大不缩小风险。
2. **默认关闭、失败静默降级、零配置等价。** 没配置 AI 时扫描器行为完全不变。
3. **UNKNOWN ≠ 安全，UNKNOWN ≠ 存在。** 必须明确说明需要人工复核或按复扫计划补齐条件。

### 9.2 发起扫描：三处授权提醒必须逐字一致

顺序不可跳过：**Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 → 调用 `submit_scan`**；任一不满足就如实说明并停止，不代替用户操作、不绕过、被拒绝时不产生任何扫描。

授权提醒（定稿文案，**逐字**，改一个字都要三处同步改）：
> ⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。对未获授权的系统发起扫描可能违反法律或违反他人权益，由此产生的一切后果由使用者自行承担；本工具不提供法律意见。确认继续前，请确认该目标属于你或你已获授权。

三个落点：
1. **系统提示词常驻**：`prompts/ai/agent.md`（常量在 `lib/agent_guard.py` 的 `AUTHORIZATION_NOTICE`）；`scripts/check_ai_contract.py` 会断言提示词里有逐字原文。
2. **用户提出扫描意图时先输出**：`lib/agent_runtime.py` 的 `_handle_scan_intent`（此时**不**调用 `submit_scan`）。
3. **每次真正调用 `submit_scan` 前再输出**：`lib/agent_runtime.py` 的确认流程。

确认令牌由服务端生成、单次有效，必须由用户本人确认（桌面端点击 / CLI 输入 `y` / API 显式提交 `confirm_token`），Agent 不会自答确认。
Agent 开关与白名单：`--agent-allow-scan` + `--agent-allow-target`，默认关闭、白名单默认空；与 MCP 的 `--mcp-allow-scan` / `--mcp-allow-target` **各管各的、互不影响**。

### 9.2.1 取消扫描的独立授权（cancel_scan）

取消是破坏性动作，因此**不复用**发起扫描的授权。开关：`--mcp-allow-cancel` / `--agent-allow-cancel`，**默认关闭**。

- **默认不进工具表**：`cancel_scan` 只在显式开启取消能力后随上下文出现在工具清单里（默认工具表仍是 12 个：11 只读 + `submit_scan`）。客户端绕过清单直接调用，处理函数会再校验一次开关与白名单。
- **作用范围**：只作用于**目标命中目标白名单**的任务（复用 scheme + host + port + 路径前缀口径）；白名单为空则任何取消都被拒。
- **与 `allow_scan` 互不影响**：持有发起扫描能力**不等于**持有取消能力；持有取消能力也**不等于**能取消白名单外的任务。两者是四组独立开关（`--mcp-allow-scan` / `--mcp-allow-target` / `--mcp-allow-cancel` 与 `--agent-allow-scan` / `--agent-allow-target` / `--agent-allow-cancel`）。
- **四个错误码**：`cancel_disabled`（取消未开启）/ `cancel_target_not_allowed`（目标不在白名单）/ `task_not_found`（任务不存在）/ `cancel_unavailable`（编排器不可用）。**四种拒绝都不改变任务状态。**
- **内置 Agent 侧**：取消由**用户明示**发起（模型可见工具集始终只读，提示词注入无法凭空取消任务）；缺任务 ID 时追问（`status: "needs_task_id"`），取消成功后 `status: "scan_cancelled"`。
- 取消授权口径**已定稿**，不要自行放宽或改写 `lib/agent_guard.py` / `lib/agent_runtime.py` 的相关判定。

### 9.3 能力分级

- 新能力必须登记能力分级（`verified` / `experimental` / `code-only`）到 `config/capability_levels.py`，并让 `scripts/export_capability_levels.py --check` 通过。
- **文档要如实描述现状**：分级是证据强度声明，不是质量评级；升级靠补证据，不靠补文档。没 CI 常驻端到端证据的能力只能是"实验性"。

### 9.4 插件与检测面

- 探针只判自己负责的漏洞类型。拿不到证据 → UNKNOWN。
- **既定接受、不要再去动的例子**：`plugins/ruoyi/sql_blind_time.py` 在真实 RuoYi v4.6.0/v4.6.1 上，探针请求按多行求值累计耗时约 **30 秒**（对照组约 0.01–0.03 秒），默认 10 秒会话超时下插件因此判 **UNKNOWN（不是 SAFE）**；该口径已接受，**不要改探针或超时策略**去"修"这个 UNKNOWN。生效范围 `>=3.0,<4.6.2`（v4.6.2 起 `clearDataScope` 已修复）。
- 新增检测面要过**插件工厂闸门**：草稿（`plugin_factory/drafts/`）→ `scripts/plugin_factory.py validate`（靶场多轮 vuln/safe 对照真值）→ `review` 人工审核闸门 → `promotion` 晋升演练。
  - 审核闸门要求**独立真值证据**（`plugin_factory/truth_evidence/` 清单 + SHA256 锁定：公告、修复补丁 diff、源码快照、真实目标双向抓包），并区分**靶场自洽（`lab_consistent`）**与**真实目标已验证（`real_target_verified`）**两个状态。
  - **"探针是否依赖靶场布置"是必查项**：只在靶场上自洽不算验证；缺独立证据、证据被篡改、清单路径穿越，闸门一律拒绝批准。批准文案必须区分这两级，不得对外宣称"真实目标已验证"却只有靶场自洽。
  - 批准入库后还要：`plugins/<框架>/__init__.py` 显式登记 `plugin_list`、`export_plugin_list.py` 重新生成清单、补录离线 CVE 库（否则 `check_plugin_freshness.py` 失败）、更新验证矩阵、`data/acceptance_baseline.json` 基线、跑全量门禁。
  - 判定只判自己负责的类型；新增或收紧 CONFIRMED 判定时同步 `data/acceptance_baseline.json` 并递增基线 `version`（nightly 以它做漏报/误报门禁）。
- 护栏口径变更（`lib/agent_guard.py`）属敏感改动：必须补回归用例并单独复核，不许为"不再误降级"而放宽拦截。
  当前口径（按名词分流）：「命中漏洞 / 命中项 / 已确认 N 个」按 `(confirmed, vuln_count)` 核对；「命中条目共 N 条」按 `(result_total, result_returned)` 核对；缺事实 ≠ 不一致。

### 9.5 评测有随机性

- 同一条指令连跑 10 次可能只有 1 次降级。**结论必须基于留档的逐轮模型原文**（`scripts/eval_agent.py --live` 报告里的 `model_raw_reply` / `guard_issues` / `guard_labels_runtime` 字段），不要凭一次复现下结论。
- 报告路径落在仓库内时原文会被自动省略（§8），需要留原文就写到仓库外的路径。

### 9.6 文档与实现必须一致

- `docs/api.md` 的工具数量与字段、`docs/wiki/` 导航、README / ROADMAP 数字、`docs/capability-levels.md`、`docs/verification-matrix.md`、`docs/promo/ruoyi-scan-plugins.txt`。
- 改实现要同步文档；生成物（能力分级、验证矩阵、插件清单、OpenAPI）由脚本重新生成，不手改。

---

## 10. 新功能 / 新插件 / 新检测面的开发流程

1. **先读**：本文件 → `CHANGELOG.md`（`## [Unreleased]` 段）→ `docs/READING_PATH.md`（按路线选）→ 相关 `docs/` 与 `docs/wiki/`。
2. **定位边界**：确认这次改动落在哪条边界内（判定 / 引擎 / 工具层 / 传输层 / 装配层）。跨层改动先说清楚。
3. **建分支 + 工作树**：`git worktree add .worktrees/<name> -b feat/<name>`。**不要在主目录直接改产品代码。**
4. **写代码**：遵循既有约定（`PluginBase` 三态返回、异常只能 UNKNOWN、匿名探测用 `session.anonymous()`、声明与实现同批落地）。
5. **写测试**：`tests/test_*.py`；网络必须 mock；新功能同步能力分级与文档。
6. **跑门禁**（§5、§6 全量，绿了才算完）：ruff check / ruff format --check / mypy strict ×3 / 全量 pytest + 覆盖率棘轮 / 仓库门禁脚本 / 相关 e2e / 桌面端 lint+test+build / mkdocs --strict。
7. **留证**：数字如实报告（用例数、覆盖率实测、门禁 exit code）。
8. **本地提交**（中文 Conventional Commits），写清改了什么、为什么、怎么验证的。
9. **需要拍板的事先问**：合并进 main、推送、打 tag、发布、放宽护栏、删分支/工作树。

---

## 11. 常见坑清单（现象 → 原因 → 正确做法）

### A. Windows / PowerShell / 工具链

| 现象 | 原因 | 正确做法 |
|---|---|---|
| 跑完 pytest 看不到 `N passed` 统计行 | `pyproject.toml` 的 `addopts` 里已有 `-q`，命令行再加一次 `-q` 变成 `-qq`，pytest 在 `-qq` 下**不打印**末行汇总；`*>` 重定向本身不丢内容（单 `-q` 时重定向后仍能读到 `passed`） | **不要重复加 `-q`**；要确定数字就用 `--junitxml=pytest-full.xml`（Junit XML 里有 tests/failures/errors/skipped），或把命令写进脚本文件并读退出码 |
| ~~带覆盖率跑全量 pytest 卡在 `tests/test_cli_flag_consumers.py` 报 Timeout~~（**2026-12-31 已根治**） | 根因：该文件对**每个 dest** 都把全部源文件重新 parse 一遍（O(dest 数 × 文件数) 次 `ast.parse`），覆盖率插桩下超过默认 `--timeout=30` | 已改为「每个源文件只解析一次 + 汇总被消费的 dest 集合再查表」：该用例 23.0s → 0.7s（带覆盖率 1.2s），默认超时下不再超时。**不要**再靠调大 `--timeout` 掩盖同类问题；遇到超时先定位「重复解析 / 重复起子进程 / 真连外网」 |
| 本地 `ruff format --check` 与 CI 结果不一致 / 假失败 | ruff 版本不一致（`ruff format` 输出随版本演进） | 三处版本必须同为 `0.17.6`；用 `scripts/check_toolchain_pins.py` 校验；升级时本地重跑 `ruff format` 并同步 pyproject / requirements-dev / ci.yml |
| `ruff check .` 报 `lab/`、`tools/`、`desktop/engine/` 的错 | 全仓扫描会把本地靶场脚本和桌面端构建产物算进来 | **按 ci.yml 的目录范围跑**：`ruff check common/ core/ lib/ api/ plugins/ chains/ cli/ tests/ scripts/ plugin_factory/ main.py`；`ruff format --check` 同范围 |
| 本地报错、CI 绿 / 反之 | 用了系统 Python 或本地环境与锁版漂移 | 只用 `.venv`；先跑 `scripts/setup_dev_env.py` 自检 |
| PowerShell 里字符串里的 `\n`、`$` 被吃掉 | 双引号 + Bash 风格转义 | 用**单引号字面量字符串**；长命令写进 `.py` / `.ps1` 脚本文件，别在命令行手搓 |
| 提交前忘了看自己生成的日志 | `pytest-full.log`、覆盖率临时文件不在 `.gitignore` 里 | 跑完即删；提交前 `git status --short` 必须只有预期文件 |

### B. 依赖与锁版

| 现象 | 原因 | 正确做法 |
|---|---|---|
| `pip install -r requirements-dev.txt` 报 `ResolutionImpossible` | 把 `jsonschema` 写回精确锁版，与 `mcp==1.23.3`（要求 `>=4.20.0`）冲突 | 保持 `jsonschema>=4.20.0`；不要新增第二个范围约束例外（`check_deps.py` 会拦） |
| 本地绿、CI 红（API 测试全线 `TypeError`） | 浮动依赖把 `opentelemetry-api` 升到 1.46.0，与 `fastapi==0.165.1` 不兼容 | 开发依赖一律精确锁版；升级流程：本地全量测试 → 同步两处清单 → `check_deps.py` |

### C. 门禁与棘轮

| 现象 | 原因 | 正确做法 |
|---|---|---|
| 覆盖率门禁红了，想"调阈值" | 阈值是棘轮 | 阈值**只升不降**；红了就补测试；实在要降必须改 `ci.yml` 那一行并且是**有意识的决定**（本项目至今没降过） |
| 门禁红了，删测试/加 `pragma`/`type: ignore` 就过了 | 绕过门禁 | **不许**。这是红线。正确做法是补测试或修正实现 |
| `mypy lib/xxx.py --strict` 永远 Success | `pyproject` 对 `lib.*` 设了 `ignore_errors` 豁免，点名检查被吞 | 用 `scripts/run_mypy_strict.py`（不带豁免的独立配置）；新增模块先 `--only lib.<模块>` |
| 以为 `lib/agent_guard.py` 等已被 strict 覆盖 | 它们**不在** `[tool.mypy-strict].modules` 里 | 不要假装已覆盖；按 §6.2 的批次流程来 |
| 插件清单 / 验证矩阵 / 能力分级门禁红了 | 手改了生成物或漏改注册 | 重新生成：`export_plugin_list.py`、`verification_matrix.py`、`export_capability_levels.py`；**生成物不手改** |
| 插件数涨了但"验证覆盖率"没涨 | 无自动化验证证据的插件数不为 0 | `verification_matrix.py --check --max-none 0` 是硬红线：新插件必须配套自动化验证证据 |
| 改了测试，README 数字对不上 | README / ROADMAP 的数字是手写的 | 同步更新 README / ROADMAP 的用例数与插件数。**当前仓库实测（2026-12-31 合并后基线）：测试文件 202、用例 2649、桌面端 vitest 221；`README.md` 与 `ROADMAP.md` 的用例数已同步到该口径（此前滞后写「127 个测试文件 / 1798 条用例」「CLI 1798 / 桌面端 114」）** |

### D. 架构与产品

| 现象 | 原因 | 正确做法 |
|---|---|---|
| 没配 AI 时扫描器行为变了 | 违反了零配置等价 | 未启用时不得 import `lib.ai_*`、不发请求、不产生输出 |
| AI 报"目标安全"但工具结果里有 UNKNOWN | 把 UNKNOWN 当成安全 | 必须说明 UNKNOWN 不等于安全，需要人工复核或按复扫计划补齐条件 |
| 报告里出现完整 token / Authorization 头 | 脱敏失败被忽略 | 脱敏必须 fail-closed；失败就不输出该字段 |
| `sql_blind_time` 判 UNKNOWN，想"修"它 | 真实 v4.6.0/v4.6.1 上探针按多行求值累计约 30 秒，超过默认 10 秒会话超时 | **既定接受，不要动探针或超时策略** |
| Agent 偶发误降级，想放宽护栏 | 护栏口径属敏感改动 | 按名词分流核对（见 §9.4）；补回归用例并单独复核，不许放宽拦截 |
| 一次复现就下"偶发降级"结论 | 评测有随机性 | 跑满多轮、看留档的 `model_raw_reply` / `guard_issues` / `guard_labels_runtime`，用 `--live` 报告作证 |

---

## 12. Agent 工作准则

1. **开工前先读本文件**，再读 `CHANGELOG.md` 与相关 `docs/`；改动前先确认落在哪个边界内（判定 / 引擎 / 工具层 / 传输层 / 装配层）。
2. **只做被授权的事。** 不自行扩展范围，不自行"顺手"重构，不擅自改对外口径。
3. **改代码就要把对应门禁跑绿**；门禁没跑过不算完成。
4. **数字如实报告。** 用例数、覆盖率实测、门禁 exit code、"哪些跑了、哪些没跑"都要写清，不许含糊说"应该过了"。
5. **需要用户拍板的事先问再做**：合并进 main、推送、打 tag、放宽护栏、删分支或工作树、发布。
6. **不碰密钥**：不读 `deepseek_API.txt`，不打印/回显/落地任何凭据。
7. **写完留痕**：改了哪些文件、为什么、怎么验证的、还有什么没验证。
8. **本文档本身也要维护**：命令、脚本名、阈值、模块数、测试数量与仓库现状不符时，**按现状改本文**，并说明改动原因。

---

## 附：本文核实基线

- 仓库 `ruoyi-scan`，分支 `main`，版本 `2.6.1`。基线提交：四个分支合并后的 `main`（2026-12-31，见下）。
- 工具链（本机 `.venv`）：Python 3.12.9 / ruff 0.17.6 / mypy 2.4.1 / pytest 9.2.0 / mkdocs 1.6.1 / Node v24.14.1 / npm 11.11.0 / vitest 5.1.2。
- 实跑通过（2026-12-31 四分支合并后基线）：`ruff check`、`ruff format --check`、`mypy common/`、`mypy core/`、`run_mypy_strict.py`（28 模块 = 26 标准档 + 2 隔离档）、全量 pytest（**2649 条用例：2648 通过 / 1 跳过 / 0 失败**，JUnit XML 佐证；本次用 `--timeout=120` 跑，默认 30s 单测超时下亦可跑完）、六个目录覆盖率棘轮（core 81 / common 86 / lib 81 / api 87 / plugins 84 / chains 94）、§6.3 全部仓库门禁脚本、`check_agent_e2e.py`、`check_mcp_e2e.py`、`check_rescan_plan_e2e.py`、`check_workflow_e2e.py`、`check_auth_e2e.py`、`tests/regression_ruoyi.py`、`tests/regression_spring.py`、`mkdocs build --strict`、桌面端 `npm run lint / test（22 文件 221 用例）/ build / check:tauri`。
- **合并自 2026-12-31 的四个分支**（`--no-ff` 逐个合入 main，分支与工作树全部保留）：`fix/windows-console-utf8`（Windows 控制台 UTF-8 兜底 + CI `--timeout=120`）、`feat/auto-20261231-e2a2aae8`（MCP 文档瑕疵与数字漂移）、`feat/auto-20261231-98b73adc`（mypy strict 两档棘轮 + 插件工厂靶场依赖闸门 + `test_cli_flag_consumers` 超时根治）、`feat/auto-20261231-0cc6ea12`（取消扫描独立授权 + 脱敏失败 fail-closed + 拒绝语境误降级边界）。合并后数字按**合并树实跑**重算写回 README / ROADMAP / AGENTS.md，不沿用各分支自带数字。
- **已修复（原「已知未过项」，2026-12-31）**：`scripts/check_auth_e2e.py` 曾在本地 HEAD 上失败，原因是本地未推送提交 `1dd2202`/`d5775d5` 把 `plugins/ruoyi/sql_inject_role.py`、`sql_inject_dept.py` 的 `affected_versions` 收窄为 `>=3.0,<4.6.2`，而 `lab/server.py` 对外声明版本 `4.6.2`，`core/router.py` 按指纹版本过滤后这两个插件根本不跑，报告里没有「POST型报错注入（role/dept）」两行。**修法**：不放宽插件边界，改把靶场声明版本调进受影响区间——`lab/server.py` 的 Swagger `info.version` 由 `4.6.2` 改为 `4.6.1`（靶场 vuln 模式本就忠实复现修复前的 dataScope 注入形态，声明 `4.6.2` 本就是误标），两个插件的 `affected_versions` 保持 `>=3.0,<4.6.2` 未动。修复后 `check_auth_e2e.py` exit 0（认证成功场景含两个需会话插件的 CONFIRMED 结果），`lab/run_acceptance.py` 验收对拍由「漏报 2 项」转为全通过。
