# Ruoyi-Scan 代码质量评估报告（2026-12）

> 评估日期：2026-12-31
> 评估对象：ruoyi-scan **v2.6.1**，HEAD `6fbc204`（`feat(mcp): WP-G MCP Server`）
> 工作区状态：评估开始前已有 3 个未提交修改（`pyproject.toml`、`requirements-dev.txt`、`scripts/check_deps.py`，内容为 jsonschema 由 `==4.17.3` 放宽为 `>=4.20.0` 以兼容 `mcp==1.23.3`）；`scripts/check_deps.py` 实测通过。本报告为只读评估，未修改任何源码，仅新增本文件。
> 评估环境：Windows + 仓库自带 `.venv`（Python 3.12.9；ruff 0.17.6 / mypy 2.4.1 / pytest 9.2.0，均与 `pyproject.toml` 锁版一致）；桌面端 Node 依赖已安装（vitest 5.1.2）。
> 评估方法：AST 静态度量（规模/函数跨度/异常模式/注解覆盖）+ 全量测试实跑 + ruff/mypy 实跑 + 仓库内 `coverage.xml` 解析 + 关键源码人工抽查 + CI 配置核对。所有数字均可按第 1.3 节复现。
> 历史对照：`docs/research_20261116_effect_quality_roadmap.md`（v1.6，2026-11-16）。

---

## 0. 一句话结论

**综合评级 A−（优秀，显著高于一般单人维护安全工具的工程水平）。**

这不是一个"脚本堆功能"的项目，而是一个有架构纪律、质量门禁和证据文化的工程化产品。最突出的能力是把扫描器最容易出问题的"误报/漏报"用**三态判定（CONFIRMED / SAFE / UNKNOWN）+ 结构化原因码 + 编排器统一降级裁决 + 靶场真值验证 + 架构棘轮测试**系统性地约束住了。

主要债务集中在三点，且项目已用"只减不增"的棘轮机制把它们管控起来、未任其恶化：

1. **复杂度集中**：`core/orchestrator.py` 2179 行、`_run()` 310 行等 16 个超 150 行的存量巨函数（已登记上限，禁止继续变长）；
2. **类型覆盖不均**：`common/`、`core/` 已 strict，`lib/` 仅 26/65 模块进入 strict 棘轮，`api/` 整体被 mypy 豁免；
3. **部分安全敏感模块测试偏薄**：被动代理 `proxy_server.py` 覆盖率 0%，两个 2025 新越权 CVE 插件约 37–41%，外部插件加载、通知、分布式等模块低于 60%。

---

## 1. 评估范围、方法与复现

### 1.1 度量口径

- Python 规模统计目录：`core/ common/ cli/ lib/ plugins/ chains/ api/ config/ plugin_factory/ scripts/ tests/` 加根目录 `main.py`；排除 `__pycache__`、`.venv*`、`build/ dist/`、`.worktrees/`、`site/`、缓存目录，以及 `plugin_factory/{drafts,truth_evidence,evidence,staging}` 等证据/草稿目录。行数为物理行（含空行与注释）。
- "最长函数"按 AST 节点 `end_lineno - lineno + 1` 计算（含嵌套函数与方法），因此与 `tests/test_architecture.py` 的棘轮口径一致。
- 测试数有两个口径：AST 扫描 `test_*.py` 中 `test_` 开头的函数/方法（**2169 个**）；pytest 实际收集项（参数化展开后约 **2417 项**，本次实跑进度字符为 2416 个 `.` + 1 个 `s`，无 F/E）。
- 覆盖率数字来自仓库根目录已提交的 `coverage.xml`（生成于 2026-12-30 前后，与当前 HEAD 同期；CI `--cov` 口径，语句覆盖率 81.51%）。**本次本地全量 pytest 未带 `--cov`**，故覆盖率不是本次实跑产物。

### 1.2 评估局限

- 未对桌面端 Rust 壳与前端做逐行安全审计，仅核对了进程模型、通信方式与测试结果。
- 未运行需要真实靶场（ruoyi-lab）的签名 E2E 与验收脚本；这部分以 CI 配置、`lab/`、`plugin_factory/evidence/` 中的证据记录为依据。
- 覆盖率只反映"执行到"，不反映断言质量；断言质量通过抽查契约测试与插件测试人工判断。
- 工作区存在未提交的依赖锁版修改，结论针对"当前工作树 + HEAD"。

### 1.3 复现命令（PowerShell，仓库根目录）

```powershell
# 1) Lint 与格式
.venv\Scripts\python.exe -m ruff check core common cli lib plugins chains api config main.py
.venv\Scripts\python.exe -m ruff format --check common core lib api plugins chains cli scripts tests plugin_factory main.py

# 2) 类型检查（CI 口径带 --no-warn-unused-ignores）
.venv\Scripts\python.exe -m mypy common core --strict --ignore-missing-imports --no-warn-unused-ignores
.venv\Scripts\python.exe scripts\run_mypy_strict.py

# 3) Python 全量测试（本次实跑退出码 0；约数分钟，含 8 个 benchmark）
.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider

# 4) 桌面端测试
cd desktop; npm test; cd ..

# 5) 依赖一致性
.venv\Scripts\python.exe scripts\check_deps.py

# 6) 覆盖率报告解析（coverage.xml 已在仓库根目录）
#    用 coverage report 或任意 Cobertura 解析器按包/文件聚合
```

规模/AST 度量使用一次性脚本（统计物理行、AST 函数跨度、`ExceptHandler` 模式、注解覆盖、`requests.*` 直连点），脚本位于系统临时目录、不在仓库内；度量定义见 1.1，可按相同口径重写复现。

---

## 2. 总体评分

| 维度 | 评级 | 关键依据 |
|---|---|---|
| 架构与模块边界 | **A−** | 入口/编排/引擎/能力/插件/基础六层清晰，九阶段流水线；扣在 orchestrator 上帝类与 core↔lib 双向依赖 |
| 判定正确性与纪律 | **A** | 三态模型 + 14 种原因码 + 统一降级阶段 + 受保护接口二次取证 + 靶场 GT/真值证据 |
| 测试与质量门禁 | **A** | 2417 项 Python 测试 + 201 项桌面测试全绿；架构棘轮、覆盖率棘轮、禁网护栏、签名 E2E |
| 代码风格与一致性 | **A** | ruff 0 问题、476 文件 format 全过；命名/注释/中文文档风格统一 |
| 类型安全 | **B** | common/core 100% 函数含注解且 strict；lib 仅 26/65 入棘轮；api 整体豁免；3 处失效 ignore |
| 可维护性/复杂度 | **B** | 16 个登记巨函数、`ScanRequest` 约 50 字段、CLI 60+ 参数；但阶段拆分与注释质量高，"长而不绕" |
| 文档与知识沉淀 | **A** | 9 章 wiki、每版 release notes、决策注释含靶场版本与日期、46 个维护脚本 |
| 自身安全（扫描器安全） | **A−** | 默认回环绑定、多 Key 分级、Ed25519 插件验签、路径穿越防护、凭证脱敏、AI 注入隔离；TLS 默认不校验需知悉 |
| 依赖与供应链 | **A−** | 运行时核心仅依赖 requests；dev 精确锁版 + 一致性脚本 + dependabot + Scorecard；当前有未提交锁版改动 |
| 桌面端/前端 | **B+** | React 19 + Vite 7 + TS + Tauri 2 现代栈，201 测试全过；E2E 一次性探针脚本较多、jsdom 环境重建有性能警告 |

---

## 3. 规模与结构度量

### 3.1 代码规模（物理行）

| 目录 | 文件数 | 总行数 | 职责 |
|---|---:|---:|---|
| `tests/` | 190 | 43,568 | 单元/契约/API/E2E 测试与 fixture |
| `lib/` | 65 | 25,775 | 能力中台（AI、侦察、绕过、报告加工、分布式、MCP 等） |
| `plugins/` | 95 | 19,410 | 84 个注册插件 + 基类 + chain 步骤 |
| `scripts/` | 46 | 13,996 | 门禁/验收/发布/证据脚本 |
| `core/` | 28 | 12,165 | 编排器、引擎、会话、指纹、加载器、报告、存储 |
| `plugin_factory/` | 13 | 4,504 | 插件草稿→真值验证→人工审核→晋升流水线 |
| `cli/` | 14 | 3,189 | 参数分发与各模式 runner |
| `api/` | 16 | 2,566 | FastAPI 路由、WS、DTO、鉴权 |
| `chains/` | 6 | 996 | DAG 攻击链引擎 + 3 条内置链 |
| `config/` | 4 | 721 | 全局设置、AI 默认值、能力分级 |
| `common/` | 5 | 502 | 核心数据模型、日志、控制台、路径安全 |
| `main.py` | 1 | 967 | CLI 入口与参数解析 |
| **合计** | **483** | **128,359** | （不含 `tools/`、`lab/`、桌面端与前端） |

桌面端：`desktop/src` 47 个 TS/TSX 约 8,597 行；`desktop/tests` 21 个测试文件；Rust 壳 `desktop/src-tauri/src` 2 个文件 494 行（另有 `build.rs`）。

插件口径：各包 `__init__.py` 显式 `plugin_list` 登记 **84 个**（ruoyi 27 / spring 14 / common 21 / jeecgboot 20 / yudao 2）；AST 扫描到 91 个 `PluginBase` 子类，差额为 chain 步骤插件与包内中间基类。

### 3.2 最大的 20 个源文件（行数，排除 tests/scripts/plugin_factory）

| 行数 | 文件 |
|---:|---|
| 2179 | `core/orchestrator.py` |
| 1176 | `core/login_chain.py` |
| 1117 | `core/report.py` |
| 1017 | `cli/runner.py` |
| 952 | `lib/distributed.py` |
| 926 | `lib/ai_config.py` |
| 865 | `lib/waf_bypass.py` |
| 865 | `lib/ai_report.py` |
| 852 | `lib/component_detect.py` |
| 811 | `lib/mcp_tools.py` |
| 808 | `lib/cve_sync.py` |
| 807 | `lib/logic_scan.py` |
| 772 | `lib/nuclei_loader.py` |
| 762 | `lib/ai_triage.py` |
| 758 | `core/storage.py` |
| 751 | `plugins/common/business_data_scope.py` |
| 707 | `lib/ai_gateway.py` |
| 699 | `chains/engine.py` |
| 683 | `lib/matcher.py` |
| 650 | `core/fingerprint.py` |

### 3.3 最长的 20 个函数/方法（AST 行跨度）

| 跨度 | 位置 | 函数 |
|---:|---|---|
| 310 | `core/orchestrator.py:720` | `ScanOrchestrator._run` |
| 279 | `core/report.py:537` | `ReportBuilder.to_html` |
| 238 | `core/report_docx.py:181` | `render_docx` |
| 228 | `plugins/ruoyi/default_password.py:186` | `DefaultPasswordPlugin.verify` |
| 228 | `lib/vuln_wiki.py:95` | `render_wiki_html` |
| 219 | `cli/runner.py:489` | `run_mode` |
| 217 | `core/engine.py:128` | `ScanEngine.run` |
| 207 | `plugins/ruoyi/job_rce.py:203` | `JobRcePlugin.verify` |
| 206 | `core/report_pdf.py:56` | `render_pdf` |
| 194 | `cli/runner.py:293` | `_cli_event_handler` |
| 167 | `plugins/ruoyi/cve_2025_70986_select_dept_tree.py:140` | `verify` |
| 160 | `plugins/ruoyi/sql_inject_role.py:67` | `verify` |
| 158 | `plugins/ruoyi/job_invoke_target.py:142` | `verify` |
| 153 | `cli/runner.py:837` | `run_mode_batch` |
| 151 | `core/orchestrator.py:1971` | `_run_recon` |
| 149 | `plugins/ruoyi/sql_inject_dept.py:67` | `verify` |
| 147 | `cli/dispatcher.py:138` | `dispatch` |
| 146 | `lib/auth_inject.py:200` | `auto_login` |
| 143 | `plugins/ruoyi/sql_blind_time.py:108` | `verify` |
| 143 | `core/orchestrator.py:1323` | `_stage_capabilities` |

> 注：`main.py:build_parser`（397 行）未进入本次 AST 扫描目录，但同样登记在架构棘轮表中。

---

## 4. 质量门禁实测

### 4.1 测试：Python 与桌面端均全绿

- **Python 全量**：`pytest tests -q` 退出码 **0**；进度行 2416 个 `.` + 1 个 `s`，**无 F/E**（日志末尾的汇总行因输出重定向与 benchmark 表格交织未完整落盘，但进度字符与退出码可确定结果）。含 8 个 pytest-benchmark 基准用例（不影响通过/失败）。
- **桌面端**：`desktop/` 下 `npm test`（vitest run）**21 个测试文件 / 201 个用例全部通过**，耗时约 4.8s。vitest 提示 jsdom 每文件重建环境（环境累计 32.8s），建议后续按官方提示启用 `pool: 'vmThreads'` 或评估 `isolate: false`。
- 测试资产：184 个 `test_*.py`、2169 个测试函数；另有 `tests/regression_ruoyi.py`、`tests/regression_spring.py` 独立回归脚本与 `scripts/` 下 40+ 验收/契约脚本。

### 4.2 Lint / Format / 类型检查

| 检查 | 命令口径 | 结果 |
|---|---|---|
| Ruff lint | `ruff check core common cli lib plugins chains api config main.py` | **All checks passed**（规则 E/F/W/I/N，行长 120） |
| Ruff format | `ruff format --check ...` | **476 files already formatted** |
| mypy common+core | `mypy common core --strict --ignore-missing-imports --no-warn-unused-ignores` | 通过（CI 口径） |
| mypy lib 棘轮 | `python scripts/run_mypy_strict.py` | **Success: no issues found in 26 source files** |
| 注解覆盖（AST） | core 357/357、common 13/13 函数至少含一处参数或返回注解 | 100%（"至少部分注解"口径，非全签名） |

类型侧发现的具体瑕疵：

- 不带 `--no-warn-unused-ignores` 对 `core/` 跑 strict 时，`core/report_docx.py:328 / :353 / :382` 三处 `# type: ignore[no-untyped-call]` 被判定为 **unused ignore**。CI 因显式追加 `--no-warn-unused-ignores`（`.github/workflows/ci.yml:69-70`）而保持绿色。这三处均为 `doc.add_page_break()` 调用；清理前应确认在运行时 extras 允许的 `python-docx>=1.1` 与 dev 锁版 `1.2.0` 下行为一致，避免按单一版本删除后在另一版本重新冒出 `no-untyped-call`。
- `api/` 在 `pyproject.toml` 的 mypy 配置中整体 `ignore_errors = true`（约 234-236 行）；`lib/` 65 个模块仅 `[tool.mypy-strict].modules` 清单中的 26 个受 strict 硬门禁（`pyproject.toml:260-288`）。

### 4.3 覆盖率与棘轮

仓库内 `coverage.xml`（Cobertura）：**语句覆盖率 81.51%**（21,484 / 26,358 行）。

CI 不设全仓统一阈值，而是按目录棘轮（`.github/workflows/ci.yml:197-209`，阈值取当时实测下浮 3 个点，只许升不许降）：

| 目录 | CI 阈值 | 备注 |
|---|---:|---|
| `core/` | ≥78% | 编排/引擎核心 |
| `common/` | ≥84% | 数据模型 |
| `lib/` | ≥72% | 能力中台，体量大 |
| `api/` | ≥85% | HTTP/WS 层 |
| `plugins/` | ≥75% | 84 个插件 |
| `chains/` | ≥90% | DAG 引擎与链定义 |

覆盖率最低的文件（coverage.xml，语句数 ≥40 的文件，完整清单见第 9 节）集中在：被动代理、RCE/越权类插件、通知、URL 预检、插件加载、分布式、认证注入、调度、端口扫描、业务逻辑扫描。

### 4.4 依赖一致性

- 运行时核心依赖**仅 `requests>=2.34.2`**（`pyproject.toml:41-44`、`requirements.txt:27`）；报告（reportlab/python-docx/openpyxl）、服务（fastapi/uvicorn）、调度（apscheduler）、分布式（redis）、YAML、MCP、对抗传输（scrapling）全部为可选 extras，且注释明确说明 mcp/adversarial 不并入 `all` 的原因（Python 版本门槛与重依赖）。
- `scripts/check_deps.py` 实测通过：`requirements.txt` 与 pyproject 核心一致、`requirements-dev.txt` 19 项与 `[dev]` 一致（jsonschema 按当前工作区修改使用范围约束）、extras 列表完整。
- dev 依赖精确锁版并在注释中记录了真实 CI 事故（opentelemetry-api 与 fastapi 参数不兼容、ruff 版本漂移导致 format 红灯、mypy 豁免吞错等），知识沉淀到位。

### 4.5 CI/CD 与门禁体系

`.github/workflows/` 共 **8 个工作流**：`ci.yml`、`codeql.yml`、`security-scan.yml`、`scorecard.yml`、`release.yml`、`desktop-release.yml`、`docs-site.yml`、`nightly-acceptance.yml`。

`ci.yml` 的主要门禁（按执行顺序）：

1. **Lint & Type Check**：ruff check + ruff format --check + mypy common/core strict + lib strict 棘轮；
2. **一致性脚本群**：框架注册、插件数量 SSOT、能力分级生成物、版本号五处一致、依赖一致、插件新鲜度/离线 CVE 覆盖；
3. **AI 契约门禁**（独立 job）：零配置、假 LLM 不变量、脱敏、降级矩阵、产物一致性、报告 XSS、BM25 评测，外加 `eval_ai.py --mock --check`；
4. **单元 + 回归矩阵**：ubuntu/windows × Python 3.11/3.12，开启 `RUOYI_SCAN_TEST_STRICT_NETWORK=1` 禁网护栏，覆盖率按目录棘轮，随后跑两个 regression 脚本与三态实验可复现检查；
5. **签名靶场 E2E**：vuln 模式 ruoyi + spring 双靶场，要求全部 CONFIRMED（结构性非 CONFIRMED 插件用显式 allow 名单豁免并注明原因）；
6. 另有 SARIF schema 校验、MCP 真实客户端 E2E、复扫计划 E2E、报告格式专项、WAF 专项、编排器/API/WS 专项等分片 job。

---

## 5. 主要优点（附证据）

1. **三态判定是真正的架构核心，而非文案。**
   - 统一模型 `ScanResult`（`common/models.py:238`），`status` 默认 UNKNOWN；`UnknownReason` 定义 14 个原因码（`models.py:13-37`），序列化时为 UNKNOWN 自动注入 `next_action` / `next_action_flag`（`models.py:293-298`），告诉用户补什么条件可判（如 `--auth-login`、`--oast`、`--time-based`）。
   - 编排器设独立降级阶段 `_stage_degrade`（`core/orchestrator.py:1496`）：401/403/429 的 SAFE 强制升 UNKNOWN、无证据 SAFE 降级、登录墙/全站拦截降级、需会话插件降级、归属标注、原因码回填。
   - 插件层同样克制：默认口令插件在登录链成功后，还必须用独立会话访问 `/system/user/list` 等受保护接口拿到 `rows/total/data` 才判 CONFIRMED（`plugins/ruoyi/default_password.py:90-130,204-238`）；token/cookie 只记录"存在"与长度，绝不写入证据或 extra。

2. **架构规则测试化，口头传承变成 CI 断言。**
   - `tests/test_architecture.py`：依赖方向（common 不得依赖任何上层；core/lib/plugins/chains 不得依赖 cli/api，`:39-45,110-117`）；巨函数棘轮（16 个存量函数登记精确行数上限，新增/变长即失败，拆分后必须删表，`:19-36,120-138`）；`--help` 必须覆盖每个长选项（`:141` 起）。
   - 插件数量、版本号、依赖、能力分级、框架注册、插件新鲜度均有 SSOT 脚本门禁，且注释记录了"56/54/59 三种口径混用"等真实漂移事故。

3. **测试金字塔完整，并有"反作弊"设计。**
   - 禁网护栏严格档让漏 mock、真连外网的"伪单元测试"直接失败（`ci.yml:184-189`）；
   - 契约测试锁定插件能力声明（如 `tests/test_plugin_contracts.py` 对 WAF 绕过类型、`vuln_type`、`verify_with_bypass` 的全量断言）；
   - 插件入库走 `plugin_factory/`：确定性模板/AI 草稿 → 隔离沙箱 → vuln/safe 多轮（≥3）对拍 → NVD 公告/补丁 diff/源码快照/双向抓包的 SHA256 真值证据 → 人工 `--approve --confirm` 双确认 → 临时 git 副本 8 步 31 项门禁演练后才晋升，AI 产物永不直写 `plugins/`。

4. **扫描器自身安全默认值到位。**
   - API 默认仅绑定 `127.0.0.1`，对外需显式 `--host 0.0.0.0`（`main.py:496-503`）；API Key 支持 `key:read,scan,admin` 分级并用 `hmac.compare_digest` 比较；
   - 报告文件名经 `common/paths.py` 的 `safe_filename/safe_join` 防路径穿越；
   - 第三方插件仓库强制 Ed25519 验签（`lib/plugin_repo.py`）；
   - AI 输入用 `<untrusted_target_data>` 包裹做提示注入隔离，默认全关、数据默认 redacted、有 token 预算/调用上限/审计 JSONL/缓存/`--ai-disabled` kill switch；
   - 桌面端引擎子进程挂 Windows JobObject（`KILL_ON_JOB_CLOSE`），壳崩溃时进程树自动回收；引擎按校验和自解压升级。

5. **依赖极简、供应链克制。**
   - 核心运行时只依赖 requests，攻击面与安装成本极低；重依赖（playwright 系对抗传输、MCP SDK、Redis）全部显式 extras 且不进 `all`，并解释了 Python 3.8/3.9 兼容约束；
   - dev 依赖精确锁版，`scripts/check_deps.py` 强制 pyproject/requirements 一致；仓库接入 dependabot、CodeQL、OpenSSF Scorecard 工作流。

6. **文档与决策注释质量高。**
   - `docs/wiki/` 9 章覆盖架构、入口、核心、插件链、lib、API、桌面部署、依赖、MCP；
   - 关键代码注释记录"哪个坑、在哪天、哪个靶场版本实测"（如 `default_password.py:176-180,245-248` 记录 Cloud `/auth/login` 与表单/JSON 提交不匹配导致的假阴性），使历史决策可追溯；
   - README 明确声明能力边界（模板存量、跨框架广度、社区规模三项落后于 nuclei），不做虚假承诺。

---

## 6. 问题与风险（按优先级）

### P1 — 复杂度集中：上帝文件与巨函数（棘轮管控中，债务未偿还）

- `core/orchestrator.py` 2179 行，`ScanOrchestrator._run()` 310 行（`orchestrator.py:720`）；`core/report.py` 1117 行、`to_html()` 279 行；`cli/runner.py` 1017 行、`run_mode()` 219 行；`core/login_chain.py` 1176 行。
- 16 个函数超过 150 行红线并登记在 `LEGACY_LONG_FUNCTIONS`（`tests/test_architecture.py:19-36`），上限等于登记时行数——**机制只防增长，不驱动拆分**。
- `ScanRequest` 约 50 个字段（`orchestrator.py:302-396`），CLI 60+ 参数（`main.py:334-701`，`build_parser` 397 行）。新人生成一次扫描需在 main → dispatcher → runner → orchestrator 四层间跳转。
- 缓解因素：`_run()` 主体是线性阶段编排，阶段实现已抽为 `_stage_portscan/_stage_recon/_stage_session/_stage_oast/_stage_reachability/_stage_fingerprint/_stage_capabilities/_stage_load_plugins/_stage_degrade/_stage_report`，注释解释了资源生命周期与事件顺序，**"长但结构清晰"**，实际理解成本低于行数表象。
- 结构性隐患：wiki 已承认 `core/` 与 `lib/` 存在双向依赖；架构测试只禁止下层依赖 cli/api 与 common 依赖一切，**未约束 core↔lib 循环**，长期可能演变为缠结。

### P2 — 类型安全覆盖不均，版本承诺与 CI 矩阵不一致

- `api/` 整体 mypy 豁免（`pyproject.toml:234-236`）。API 是对外契约层，虽有 Pydantic DTO 兜底，但路由、WS、鉴权中间件逻辑无静态检查。
- `lib/` 65 个模块仅 26 个进入 strict 棘轮；`lib.*` 的 `ignore_errors = true` 曾导致"点名 strict 检查实际空转"的历史缺陷（`pyproject.toml:245-259` 注释有完整记录），现由独立配置的 `run_mypy_strict.py` 解决，但覆盖面仍有限。
- 3 处失效 `# type: ignore`（见 4.2）。
- `pyproject.toml` 声明 `requires-python = ">=3.8"`，README 徽章同为 3.8+，但 CI 矩阵只测 **3.11/3.12**（`ci.yml:173`），mypy 目标版本为 3.10（`pyproject.toml:202`）。**3.8/3.9 运行时兼容性没有 CI 验证**；v3.0 预告已声明将下限提到 3.10（`main.py:758`），当前处于"承诺 3.8、实测 3.11+"的口径差。

### P3 — 部分安全敏感模块覆盖率偏低

整体 81.5% 良好，但按文件看，低覆盖恰与高风险区域重合（coverage.xml，语句数 ≥40）：

| 文件（逻辑路径） | 覆盖率 | 风险点 |
|---|---:|---|
| `core/proxy_server.py` | **0.0%**（0/153） | 被动代理模式无测试 |
| `plugins/ruoyi/job_invoke_target.py` | 33.1%（42/127） | 定时任务调用目标 RCE 类 |
| `plugins/ruoyi/cve_2025_46174_resetpwd_scope.py` | 37.4%（43/115） | 2025 越权 CVE |
| `plugins/ruoyi/cve_2025_46175_authrole_scope.py` | 41.1%（46/112） | 2025 越权 CVE |
| `lib/notifier.py` | 45.5%（111/244） | 通知 webhook（含 URL 校验） |
| `core/http.py` | 45.7%（42/92） | URL 归一化/预检（部分或由集成测试经其他模块覆盖，此为单文件口径） |
| `core/loader.py` | 47.5%（66/139） | 外部插件/entry point 加载 |
| `lib/scrapling_transport.py` | 49.6%（65/131） | 对抗传输兜底 |
| `plugins/ruoyi/plus_auth_login.py` | 52.5%（31/59） | 认证探测 |
| `lib/distributed.py` | 53.4%（217/406） | Redis 分布式（已标记 v3.0 弃用） |
| `lib/auth_inject.py` | 55.6%（100/180） | 认证信息注入 |
| `plugins/ruoyi/cve_2025_14856_cache_ssti.py` | 56.7%（38/67） | 最新入库 SSTI 插件 |
| `lib/scheduler.py` | 60.1%（158/263） | cron/every 定时 |
| `core/portscan.py` | 60.7%（51/84） | 端口扫描 |
| `lib/logic_scan.py` | 61.9%（190/307） | 业务逻辑/竞争条件 |

> 说明：覆盖率只统计"被执行"，且 `coverage.xml` 为 CI 分片合并口径的可能性存在；上表用于定位补测试的优先级，不代表这些模块"不可用"——其中插件类模块通常另有契约测试与靶场验收脚本覆盖。

### P4 — 异常处理面较宽，静默 `pass` 可能掩盖编程错误

- 运行时目录（core/lib/cli/plugins/api/chains/common）统计：裸 `except:` **0 个**；`except Exception/BaseException` **478 个**（其中 `Exception` 477、`BaseException` 1）；except 体仅 `pass`/`...` 的 **57 个**。
- 抽查表明多数宽捕获是合理的：不可信 HTTP 响应解析（如 `core/basepath.py:94,130` 的特征探测失败返回 False）、验证码识别、资源清理、事件回调隔离（`orchestrator.py:745-748`）。项目也明确区分传输异常与编程错误（`default_password.py:263-266` 注释"仅捕获传输异常：编程错误不再被静默分类为网络异常 UNKNOWN"）。
- 问题在于风格不统一：部分兜底有 `logger.debug(..., exc_info=True)`，部分完全静默；57 个静默点在现场排障时可能丢失根因。建议沿用项目自身的棘轮文化，增加"静默 except 数量只减不增"的架构测试，并要求探测型兜底至少留 debug 日志。

### P5 — 工程卫生、供应链与其他

- **根目录产物杂乱**：20+ 个 `lab_*.log` 与 `outputs/ artifacts/ .v26test/ .screenshots/` 等本地产物（均未被 git 跟踪，不影响仓库体积，但影响本地浏览与新人理解）；`desktop-e2e/` 中约 20 个一次性 `probe_*.py` / `manual_*.py` 与正式 `harness.py`、`regress.py` 混放，建议归档到 `desktop-e2e/archive/`。
- **巴士因子 = 1**：提交高度集中于单一维护者（git shortlog 中 xiabai2008/xiabai2004/XIABAI/柒遂枚依 多身份合计约 478 次，dependabot 49 次）。文档与注释显著缓解了知识独占，但核心评审与发布仍依赖一人。
- **TLS 默认不校验**：`settings.VERIFY_TLS=False`、`--verify-tls` 才开启（`main.py:88-92`）。对内网自签名靶场是合理取舍，但经代理或公网目标使用时存在中间人风险；建议在 README 安全章节与首次扫描提示中更显著地说明该取舍。
- **工作区未提交修改**：jsonschema 锁版放宽（`==4.17.3` → `>=4.20.0`）与项目"dev 精确锁版"原则存在张力，虽然是 mcp 依赖的必要妥协且 `check_deps.py` 已同步，仍建议尽快提交并在 CHANGELOG/发布说明中留痕。
- **前端测试环境性能**：vitest jsdom 每文件重建（见 4.1），属优化项而非缺陷。

---

## 7. 改进路线图（按性价比排序）

### 立即（半小时级，零行为风险）

1. 核实并清理 `core/report_docx.py:328/353/382` 的失效 `# type: ignore`（先在 python-docx 1.1 与 1.2 两种环境确认），让不带 `--no-warn-unused-ignores` 的 strict 也干净；或在注释中说明保留原因。
2. 提交或 stash 当前 jsonschema 锁版改动，使工作区与 HEAD 一致；若保留范围约束，在 `requirements-dev.txt` 与发布说明中注明这是"精确锁版"的唯一例外（pyproject 注释已写，需同步到提交信息）。

### 短期（1–2 个迭代，补测试与门禁）

3. 按 P3 表补测试，优先"低覆盖 × 高安全敏感"交集：`core/proxy_server.py`（被动代理）、`core/loader.py` 外部插件路径、`cve_2025_46174/46175` 两个越权插件、`lib/notifier.py` webhook 校验。
4. 把 `api/` 纳入 mypy 棘轮：先对 `api/routes/scan.py`、`api/ws/handler.py`、`api/auth.py` 开 strict 并加入 `run_mypy_strict.py` 清单，再逐步扩面。
5. 给静默 `except: pass` 加架构测试棘轮（统计 AST 中 body 仅 pass/... 的 ExceptHandler，登记存量上限），并统一探测型异常的 `logger.debug(exc_info=True)` 规范。
6. 明确 Python 版本口径：要么在 CI 增加 3.8/3.9 的 `compileall`/导入冒烟 job（完整测试可只跑 3.11+），要么把 README 与 pyproject 的版本承诺提前对齐到"当前实测 3.10+/3.11+"，与 v3.0 预告一致。

### 中期（结构性偿还）

7. **拆分 `orchestrator._run()`**：把阶段间传递的 `limiter / proxy_pool / request_counter / recon_info / block_info / auth_wall / oast_client` 等收敛为一个 `ScanContext` 数据对象，阶段方法统一签名 `(ctx, emit)`；`ScanRequest` 约 50 字段按 Network/Auth/Recon/Output/Extension 分组为嵌套 dataclass。每拆完一个巨函数就从 `LEGACY_LONG_FUNCTIONS` 删除对应条目，让棘轮表随重构缩短。
8. **治理 core↔lib 双向依赖**：用 import-linter 或扩展 `test_architecture.py` 增加循环/反向依赖检测；被 core 依赖的 lib 模块（如 rate_limit、proxy_pool、matcher、colors）可评估下沉到 `common/` 或 `core/`，其余保持能力层。
9. **归档一次性脚本与本地产物**：`desktop-e2e/probe_*.py`、`manual_*.py` 移入 `archive/`；根目录 `lab_*.log` 等统一到 `logs/`（.gitignore 已覆盖，仅需习惯与脚本输出路径调整）。
10. **前端测试提速与 E2E 分层**：vitest 启用 vmThreads/隔离优化；把 `desktop-e2e/` 的探针脚本与正式回归 harness 分离，探针不进 CI 统计。

---

## 8. 与 2026-11 历史评估的对比

对照 `docs/research_20261116_effect_quality_roadmap.md`（v1.6，2026-11-16；两报告统计口径不完全一致，数字仅看趋势）：

| 维度 | 2026-11（v1.6） | 2026-12（v2.6.1） | 趋势 |
|---|---|---|---|
| Python 代码规模 | 约 85,806 行 / 350 文件（原文口径） | 128,359 行 / 483 文件（本次口径，含 scripts/plugin_factory） | 持续增长，需同步关注复杂度 |
| 测试用例 | 约 1,633 用例 | 2,169 测试函数 / 约 2,417 收集项，全绿 | ↑ 约 48% |
| 注册插件 | 54（原文）/ 后修正为 63 口径 | 84（SSOT 登记） | ↑ 约 1/3 |
| 桌面端单元测试 | 原文记录"0 单元测试"（当时 21 个 tsx、约 17.7k 行含其他口径） | `desktop/tests` 21 文件 / 201 用例全过 | **短板已补齐** |
| UNKNOWN 归因 | 原文核心建议："把 30.7% 的 UNKNOWN 归因清楚、量化检出" | 14 个结构化原因码 + `unknown_reasons.py` + 覆盖率/原因分布报告 + 复扫计划（`rescan_planner.py`）+ AI 分流侧车（规则先行、LLM 可选） | **建议已落地为产品能力** |
| 检出量化 | 48/54 插件覆盖代理指标 | `data/verdict_experiment*` 数据集 + `scripts/verdict_experiment.py --check` 入 CI + 靶场 GT 矩阵 + 插件工厂真值证据 | 从"插件数"转向"可复跑的判定实验" |
| 工程门禁 | 已有 CI/门禁雏形 | 8 个工作流、架构/覆盖率/SSOT/AI 契约/禁网护栏/签名 E2E 成体系 | 明显增强 |

历史报告最关键的一条建议——**"v1.7 不该再加功能，应把力气押在三态判定的可度量化上"**——从当前代码看被实际执行了：原因码、覆盖率、判定实验、复扫闭环、插件真值流水线都是在那之后建立的。当前主要风险已从"判定不可度量"转变为"规模增长后的复杂度与类型/测试覆盖不均"。

---

## 9. 附录：低覆盖率文件明细（coverage.xml，语句 ≥40，按覆盖率升序）

| 覆盖率 | 覆盖/总语句 | 文件（包根相对路径） |
|---:|---:|---|
| 0.0% | 0/153 | `core/proxy_server.py` |
| 33.1% | 42/127 | `plugins/ruoyi/job_invoke_target.py` |
| 37.4% | 43/115 | `plugins/ruoyi/cve_2025_46174_resetpwd_scope.py` |
| 41.1% | 46/112 | `plugins/ruoyi/cve_2025_46175_authrole_scope.py` |
| 45.5% | 111/244 | `lib/notifier.py` |
| 45.7% | 42/92 | `core/http.py` |
| 47.5% | 66/139 | `core/loader.py` |
| 49.6% | 65/131 | `lib/scrapling_transport.py` |
| 52.5% | 31/59 | `plugins/ruoyi/plus_auth_login.py` |
| 53.4% | 217/406 | `lib/distributed.py` |
| 55.6% | 100/180 | `lib/auth_inject.py` |
| 56.7% | 38/67 | `plugins/ruoyi/cve_2025_14856_cache_ssti.py` |
| 60.1% | 158/263 | `lib/scheduler.py` |
| 60.7% | 51/84 | `core/portscan.py` |
| 61.9% | 190/307 | `lib/logic_scan.py` |
| 65.7% | 71/108 | `lib/origin_finder.py` |
| 65.8% | 175/266 | `lib/auth_surface.py` |
| 68.1% | 128/188 | `lib/siem_export.py` |
| 68.3% | 142/208 | `lib/updater.py` |
| 68.6% | 234/341 | `lib/cve_sync.py` |
| 68.7% | 123/179 | `core/captcha_solver.py` |
| 69.9% | 109/156 | `lib/ai_generator.py` |
| 71.4% | 277/388 | `lib/ai_setup.py` |
| 72.2% | 466/645 | `core/login_chain.py` |
| 72.2% | 166/230 | `lib/matcher.py` |
| 74.0% | 341/461 | `lib/nuclei_loader.py` |
| 74.3% | 26/35 | `core/router.py` |
| 74.6% | 1881/2522 | `plugins/ruoyi/` 包聚合 |
| 78.9% | 258/327 | `chains/` 包聚合 |

高覆盖标杆（≥95%）：`core/report_xlsx.py`、`core/report_pdf.py`（100%）、`common/models.py`（97.1%）、`plugins/base.py`（96.7%）、`core/dedup.py`（95.1%）、`lib/ai_guard.py`（95.1%）、`core/coverage.py`（95.4%）、`core/report.py`（95.4%）、`lib/ai_gateway.py`（93.0%）、`core/storage.py`（92.9%）等。

---

## 10. 附录：本次评估实跑记录摘要

| 检查 | 结果 |
|---|---|
| `pytest tests -q`（本地 .venv） | 退出码 0；2416 通过点 + 1 跳过，0 F/E；含 8 个 benchmark |
| `npm test`（desktop） | 21 文件 / 201 用例通过，退出码 0 |
| `ruff check`（运行时目录） | All checks passed，退出码 0 |
| `ruff format --check` | 476 files already formatted，退出码 0 |
| `mypy common core --strict`（CI flag） | 通过 |
| `scripts/run_mypy_strict.py` | 26 模块通过，退出码 0 |
| `scripts/check_deps.py` | 退出码 0（jsonschema 范围约束与当前工作区一致） |
| 全仓 `coverage.xml` | 行覆盖率 81.51%（21484/26358） |
| 危险 sink 扫描（core/lib） | 无 `shell=True` / `eval` / `exec` / `pickle` / `yaml.load` / `verify=False`；`lib/distributed.py:322` 的 `redis.eval` 为 Lua 脚本调用 |
| 直连 `requests.<verb>` | 11 处，集中在 AI 网关、通知、更新器、爬虫、子域名、代理池等非扫描主会话通道；扫描流量统一走 `core/session.py` 的 `SessionManager` |

> 本报告为存档快照，反映 2026-12-31 工作树状态。后续重构（尤其是第 7 节路线图项）完成后，建议在同目录追加新的日期版本，并在 `docs/READING_PATH.md` 或 wiki 中建立索引。
