# Ruoyi-Scan Code Wiki

> 面向开发者、维护者与评审者的代码结构文档。内容基于仓库源码（版本 `2.0.0`）静态分析整理，
> 章节中的模块名、类名、函数名均可直接在源码中检索到。

---

## 一、项目是什么

Ruoyi-Scan 是一款**若依（RuoYi）生态专项漏洞扫描器**。它不是通用 POC 引擎，核心差异是
**在若依及其变体上给出可复核的三态结论，并直接产出可交付报告**。

三条贯穿全仓库的设计主线：

1. **插件化**：一个漏洞 = 一个 `PluginBase` 子类，在所属包的 `__init__.py::plugin_list` 显式登记。
2. **三态判定**：`CONFIRMED`（确认存在）/ `SAFE`（确认不存在）/ `UNKNOWN`（无法判定）。
   网络异常、缺少会话、被 WAF 拦截、证据不足一律 `UNKNOWN`，不得冒充 `SAFE`。
3. **单一编排**：CLI（`-u/-m/-p/-l`）与 Web API（FastAPI）都构造 `ScanRequest`，
   交给同一个 `ScanOrchestrator` 执行，避免两套扫描逻辑漂移。

### 系统全景

```mermaid
flowchart TB
    subgraph Entry["入口层"]
        CLI["CLI<br/>main.py + cli/*"]
        API["Web API<br/>FastAPI + WebSocket"]
        DESK["桌面端<br/>Tauri 2"]
    end

    subgraph Orchestration["编排层"]
        ORCH["ScanOrchestrator<br/>ScanRequest / ScanTask"]
    end

    subgraph Engines["引擎层"]
        ENGINE["ScanEngine<br/>并发 / 限速 / 预算"]
        SESSION["SessionManager<br/>HTTP 出口 / 熔断"]
        ROUTER["Router<br/>CMS → 变体 → 版本"]
        FP["Fingerprint<br/>CMS / 变体 / WAF"]
        REPORT["ReportBuilder<br/>7 种报告格式"]
    end

    subgraph Capability["能力层"]
        LIB["lib/*<br/>侦察 / WAF / OAST / AI / 交付"]
        CHAIN["chains/*<br/>DAG 利用链"]
    end

    subgraph Plugins["插件层"]
        BASE["PluginBase"]
        P1["plugins.ruoyi"]
        P2["plugins.spring"]
        P3["plugins.common"]
        P4["plugins.jeecgboot / yudao"]
    end

    BASE --> P1 & P2 & P3 & P4
    CLI --> ORCH
    API --> ORCH
    DESK --> API
    ORCH --> ENGINE
    ORCH --> SESSION
    ORCH --> FP
    ORCH --> ROUTER
    ROUTER --> BASE
    ENGINE --> P1 & P2 & P3 & P4
    P1 & P2 & P3 & P4 --> SESSION
    ORCH --> LIB
    ORCH --> CHAIN
    ORCH --> REPORT
```

### 项目速览

| 项目 | 值 |
|------|-----|
| 版本 | `2.0.0`（`config/settings.py`、`pyproject.toml`、桌面端配置同步） |
| Python | `>= 3.8`（mypy 分析目标 3.10，仅影响类型检查） |
| 核心运行依赖 | `requests>=2.34.2`，无系统级依赖 |
| CLI 入口 | `ruoyi-scan = "main:main"`（`pyproject.toml [project.scripts]`） |
| 源码入口 | `python main.py ...` |
| 许可 | MIT |
| 分发形态 | pip 包 / Docker 镜像 / PyInstaller 单文件 exe / Tauri 桌面端 |

### 代码规模

| 目录 | 规模 | 说明 |
|------|------|------|
| `main.py` | 651 行 | 参数解析 + 配置合并 + 模式校验 + 分发 |
| `cli/` | 10 个实现模块 | 分发器与各模式执行器 |
| `core/` | 25 个实现模块 | 编排、引擎、会话、指纹、路由、报告、持久化 |
| `lib/` | 48 个实现模块 | 可独立复用的能力模块（信息收集、WAF、AI、交付等） |
| `api/` | 10 个实现模块 | FastAPI 应用、鉴权、REST 路由、WebSocket |
| `common/` | 4 个实现模块 | 结果模型、日志、控制台、路径安全 |
| `plugins/` | 77 个已登记插件 | 5 个框架包 + 1 个链步骤包，共 80 个插件文件 |
| `chains/` | 3 条利用链 | DAG 拓扑编排 |
| `desktop/` | React 19 + Tauri 2 | 前端 7 个视图 + Rust 壳 + 内嵌引擎 |
| `tests/` | 128 个 `test_*.py` | pytest + 2 个回归脚本 |

> 插件数量口径：`plugin_list` 登记总数 63；`plugins/` 下插件文件 80（含 `plugins/chain/` 的 3 个链步骤文件）；
> 通用目标实际执行数 61（减去 2 个 RuoYi-Plus 变体专属插件）。

---

## 二、阅读路径

| 你的目的 | 推荐顺序 |
|----------|----------|
| 先把项目跑起来 | 本页「四、运行方式」→ [02 入口与 CLI](02-entrypoint-cli.md) |
| 理解整体设计 | [01 整体架构](01-architecture.md) → [03 core](03-core.md) |
| 写一个新 POC | [04 插件体系](04-plugins-chains.md) |
| 改 Web API / 对接前端 | [06 API 服务](06-api-web.md) → [07 桌面端与部署](07-desktop-deploy.md) |
| 做架构评审 / 加新框架 | [01 架构](01-architecture.md) → [04 插件体系](04-plugins-chains.md) → [08 依赖关系](08-dependencies.md) |
| 查某个 lib 能力 | [05 lib](05-lib.md) |
| 让外部 AI 助手调扫描器 | [09 MCP Server](09-mcp.md) → [06 API 服务](06-api-web.md) |

---

## 三、章节导航

| 章节 | 内容 | 回答的问题 |
|------|------|-----------|
| [01 整体架构](01-architecture.md) | 分层、端到端数据流、`_run` 九阶段、三态降级链、限速与取消 | 一次扫描到底发生了什么？ |
| [02 入口与 CLI](02-entrypoint-cli.md) | `main.py` 参数体系、`cli/dispatcher.py` 分发顺序、各 runner、退出码、环境变量 | 命令怎么进来、怎么落到执行器？ |
| [03 核心引擎层](03-core.md) | `core/` 逐模块职责、关键类/函数、调用关系 | 引擎、会话、指纹、路由、报告各自做什么？ |
| [04 插件体系与利用链](04-plugins-chains.md) | `PluginBase` 契约、5 条发现路径、84 个插件清单、DAG 链引擎 | 插件怎么写、怎么被选中？ |
| [05 工具库层](05-lib.md) | `lib/` 按能力域分组的模块与关键函数 | WAF 绕过、OAST、nuclei、AI、交付能力在哪？ |
| [06 API 服务](06-api-web.md) | 应用工厂、生命周期、鉴权分级、REST/WS 契约、持久化与调度 | 服务端接口是什么形状？ |
| [07 桌面端、靶场与部署](07-desktop-deploy.md) | Tauri 桌面端、lab 靶场、Docker、监控、CI、测试 | 怎么打包、部署、验收？ |
| [08 依赖关系](08-dependencies.md) | 实测内部依赖矩阵、分层现实、第三方依赖、打包规则 | 谁依赖谁？改一处影响哪里？ |
| [09 MCP Server](09-mcp.md) | MCP 工具层 / stdio 传输层、工具契约、权限收口、stdout 隔离、测试与取证 | 外部 AI 助手怎么调扫描器？边界在哪？ |

---

## 四、运行方式

### 1. 源码运行

```bash
pip install -r requirements.txt

# 漏洞检测（仅 vuln 类插件）
python main.py -p http://target:8080/

# 综合扫描（recon → vuln → brute）
python main.py -u http://target:8080/

# 批量扫描
python main.py -f targets.txt -p --report ./reports

# 全格式报告（html/json/csv/pdf/docx/xlsx/sarif）
python main.py -u http://target:8080/ --report ./reports --report-format all

# Web API（交互文档 http://127.0.0.1:8000/docs）
python main.py --serve --host 127.0.0.1 --port 8000
```

### 2. pip 安装

```bash
pip install ruoyi-scan
ruoyi-scan -p http://target:8080/
```

可选能力按需安装：

```bash
pip install "ruoyi-scan[serve]"        # FastAPI + WebSocket
pip install "ruoyi-scan[report]"       # PDF / Word / Excel
pip install "ruoyi-scan[distributed]"  # Redis 分布式
pip install "ruoyi-scan[yaml]"         # YAML 配置
pip install "ruoyi-scan[adversarial]"  # Scrapling 对抗型传输层
pip install "ruoyi-scan[all]"          # 除 adversarial 外的全部可选依赖
```

### 3. Docker

```bash
docker build -t ruoyi-scan .
docker run --rm ruoyi-scan -p http://target/
docker run --rm -p 8000:8000 ruoyi-scan --serve --host 0.0.0.0 --port 8000
docker compose up -d api
```

### 4. 桌面端

```bash
cd desktop
npm install
npm run tauri dev      # 开发
npm run build          # 前端类型检查 + 构建
npm run tauri build    # 生成 NSIS 安装包 / 单文件
```

### 5. 测试

```bash
python -m pytest tests/ -q
python tests/regression_ruoyi.py
python tests/regression_spring.py
```

---

## 五、目录地图

```text
Ruoyi-Scan/
├── main.py                  # CLI 入口：解析、配置合并、模式校验、分发
├── config/settings.py       # 全局常量（导入时求值）
├── common/                  # 共享基础层：models / logger / console / paths
├── cli/                     # 控制层：dispatcher + runner + 各模式执行器
├── core/                    # 核心引擎层：orchestrator / engine / session / fingerprint / router / report
├── lib/                     # 工具库层：按能力拆分的独立模块
├── plugins/                 # 插件：base.py + ruoyi/spring/common/jeecgboot/yudao/chain
├── chains/                  # 利用链定义（3 条）+ 注册表 + DAG 引擎
├── api/                     # FastAPI：app / auth / routes / ws / models / metrics
├── data/                    # 口令字典、组件 CVE 映射、离线 CVE、SQLite
├── desktop/                 # Tauri 2 桌面端（React 前端 + Rust 壳 + 内嵌引擎）
├── lab/                     # 签名靶场（vuln/safe 双模式）
├── monitoring/              # Prometheus + Grafana
├── scripts/                 # 构建、验收、门禁、导出脚本
├── tests/                   # pytest 用例与回归脚本
├── docs/                    # mkdocs 文档站（本 Wiki 位于 docs/wiki/）
└── .github/workflows/       # CI / Release / CodeQL / Scorecard / Docs 等 8 个 workflow
```

---

## 六、文档一致性约定

- 模块数量与插件数量以**目录实际文件**和**`plugin_list` 登记**为准，不沿用历史宣传口径。
- 代码位置以「模块/类/函数」描述，避免在文档中固定行号（重构后易失效）。
- 依赖关系以实际 `import` 为准（见 [08](08-dependencies.md)），不按理想分层臆写。
- 发现文档与代码不一致时，先修文档；若是代码缺陷，再单独立项，不在 Wiki 中静默掩盖。
