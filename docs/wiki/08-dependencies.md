# 08 · 依赖关系

> 回答：包与包之间实际怎么依赖？为什么会出现反向依赖？第三方依赖怎么分组？打包与类型检查有哪些硬约束？

---

## 一、内部依赖矩阵（按实际 `import` 统计）

统计口径：对 `common/core/lib/cli/api/plugins/chains/config` 全部 `.py` 做 AST 扫描，
统计跨包 `import` / `from ... import` 次数（同一模块多次导入会重复计数）。

| from → to | common | config | core | lib | plugins | chains | api |
|-----------|--------|--------|------|-----|---------|--------|-----|
| `common` | - | - | - | - | - | - | - |
| `config` | - | - | - | - | - | - | - |
| `core` | 26 | 4 | - | 29 | 1 | - | - |
| `lib` | 46 | 1 | 24 | - | 5 | - | - |
| `plugins` | 80 | 6 | 68 | 134 | - | - | - |
| `cli` | 9 | 2 | 19 | 53 | - | 2 | 1 |
| `api` | 5 | 1 | 19 | 2 | - | - | - |
| `chains` | 3 | - | - | - | 3 | - | - |

```mermaid
flowchart LR
    COMMON["common"]
    CONFIG["config"]
    CORE["core"]
    LIB["lib"]
    PLUGINS["plugins"]
    CHAINS["chains"]
    CLI["cli"]
    API["api"]

    CORE -->|26| COMMON
    CORE -->|4| CONFIG
    CORE -->|29| LIB
    CORE -->|1| PLUGINS
    LIB -->|46| COMMON
    LIB -->|1| CONFIG
    LIB -->|24| CORE
    LIB -->|5| PLUGINS
    PLUGINS -->|80| COMMON
    PLUGINS -->|6| CONFIG
    PLUGINS -->|68| CORE
    PLUGINS -->|134| LIB
    CHAINS -->|3| COMMON
    CHAINS -->|3| PLUGINS
    API -->|5| COMMON
    API -->|1| CONFIG
    API -->|19| CORE
    API -->|2| LIB
    CLI -->|9| COMMON
    CLI -->|2| CONFIG
    CLI -->|19| CORE
    CLI -->|53| LIB
    CLI -->|2| CHAINS
    CLI -->|1| API
    style COMMON fill:#e8f5e9,stroke:#2e7d32
    style CORE fill:#fff3e0,stroke:#ef6c00
    style LIB fill:#fff3e0,stroke:#ef6c00
    style PLUGINS fill:#e3f2fd,stroke:#1565c0
```

### 结论

1. **`common/` 是最底层**：只依赖标准库，无内部依赖。
2. **`plugins/` 依赖面最广**：`lib`（134）+ `core`（68）+ `common`（80）。
   插件不是“只依赖接口”，而是直接使用 `core.session`、`core.http`、`lib.matcher`、
   `lib.output` 等实现。
3. **`core/` 与 `lib/` 双向依赖**：`core → lib` 29 处，`lib → core` 24 处。
   这是当前架构最重要的耦合点，评审时不能按“单向分层”理解。
4. **`api/` 依赖 `core` 为主**（19 处），只少量依赖 `lib`（2 处）。
5. **`cli/` 是聚合层**：依赖 `core`（19）、`lib`（53）、`common`（9）、`config`（2），
   并通过 `cli → api` 启动服务。

---

## 二、`core ↔ lib` 耦合明细

### `core → lib`（编排器把能力委托给 lib）

| core 模块 | 依赖的 lib 模块 |
|-----------|-----------------|
| `orchestrator.py` | `attribution`、`auth_inject`、`component_detect`、`crawler`、`js_extractor`、`nuclei_loader`、`oast`、`origin_finder`、`plugin_repo`、`proxy_pool`、`rate_limit`、`reachability`、`scan_profiles`、`subdomain`、`surface_inventory`、`unknown_reasons`、`waf_bypass` |
| `engine.py` | `attribution`、`rate_limit` |
| `session.py` | `proxy_pool`、`rate_limit` |
| `report.py` | `attribution`、`star_cta` |

### `lib → core`（能力模块复用核心实现）

| lib 模块 | 依赖的 core 模块 |
|----------|------------------|
| `auth_surface.py` | `core.http`、`core.login_chain`、`core.session` |
| `component_detect.py` | `core.http`、`core.ruoyi_versions` |
| `plugin_sdk.py` / `plugin_repo.py` / `cve_sync.py` / `ai_generator.py` / `ai_validate.py` | `core.loader` |
| `ai_validate.py` | `core.session` |
| `scheduler.py` | `core.http`、`core.orchestrator` |
| `reachability.py`、`soft404.py`、`cloud_routes.py`、`nuclei_loader.py`、`surface_inventory.py`、`waf_bypass.py`、`auth_inject.py` | `core.http` 或 `core.login_chain` |

### 影响

- 想单独把 `lib` 抽成独立包，需要先切断 24 处 `lib → core`（主要是 `core.http` 的 URL 工具）。
- 修改 `core.http` / `core.session` / `core.loader` 的公共函数签名，会同时影响 `lib` 与 `plugins`。
- 循环依赖不会导致导入失败（都是函数内惰性导入或模块级但无环执行），但会增加测试隔离难度。

---

```mermaid
flowchart LR
    subgraph CORE["core"]
        CH["core.http"]
        CS["core.session"]
        CL["core.loader"]
        CO["core.orchestrator"]
        CV["core.ruoyi_versions"]
        CLC["core.login_chain"]
    end

    subgraph LIB["lib"]
        LCH["auth_inject"]
        LAS["auth_surface"]
        LSC["scheduler"]
        LPL["plugin_sdk / plugin_repo"]
        LAI["ai_generator / ai_validate"]
        LCV["cve_sync"]
        LCP["component_detect"]
        LNU["nuclei_loader / soft404"]
        LRE["reachability / cloud_routes"]
        LSI["surface_inventory / waf_bypass"]
    end

    CH --> LNU
    CH --> LRE
    CH --> LSI
    CH --> LCP
    CH --> LSC
    CS --> LAS
    CL --> LPL
    CL --> LAI
    CL --> LCV
    CV --> LCP
    CLC --> LCH
    CLC --> LAS
    CO --> LSC

    LCH --> CLC
    LAS --> CS
    LAS --> CLC
    LSC --> CO
    LPL --> CL
    LAI --> CL
    LAI --> CS
    LCV --> CL
    LCP --> CV
```

## 三、第三方依赖

### 1. 核心依赖（必装）

| 依赖 | 约束 | 用途 |
|------|------|------|
| `requests` | `>=2.34.2` | 全部 HTTP 请求 |

核心安装零系统依赖。

### 2. 可选依赖分组

| extra | 依赖 | 启用能力 |
|-------|------|----------|
| `report` | `reportlab>=4.0`、`python-docx>=1.1`、`openpyxl>=3.1.5` | PDF/Word/Excel |
| `serve` | `fastapi>=0.100`、`uvicorn[standard]>=0.23` | Web API + WS |
| `schedule` | `apscheduler>=3.10,<4` | cron 5 段式定时扫描 |
| `distributed` | `redis>=8.1.0` | Master-Worker |
| `yaml` | `pyyaml>=6.0` | `--config` |
| `lab` | `flask>=3.1.3` | 本地靶场 |
| `adversarial` | `scrapling[fetchers]>=0.4.15` | 对抗型传输层（不并入 `all`） |
| `all` | 上述除 `adversarial` 外的合集 | 一键安装 |

`adversarial` 不并入 `all` 的原因：会拉入 playwright/patchright/curl_cffi 与浏览器二进制
（150MB+），只应由确有需要的用户显式安装。

### 3. 开发依赖（精确锁版）

`pyproject.toml [project.optional-dependencies].dev` 与 `requirements-dev.txt` 必须逐项一致，
并由 `scripts/check_deps.py` 断言。

| 类别 | 依赖 |
|------|------|
| 测试 | `pytest==9.2.0`、`pytest-timeout==2.4.0`、`pytest-cov==7.1.0`、`pytest-asyncio==1.5.0`、`pytest-benchmark==5.3.1`、`httpx2==2.18.0`、`starlette==1.10.0`、`requests-mock==1.12.1` |
| API | `fastapi==0.165.1`、`uvicorn[standard]==0.55.0`、`opentelemetry-api==1.45.1` |
| 报告 | `reportlab==5.1.3`、`python-docx==1.2.0`、`openpyxl==3.1.5` |
| 靶场 | `flask==3.1.3` |
| Lint/类型 | `ruff==0.17.6`、`mypy==2.4.1` |

为什么精确锁版：浮动约束会让 CI 变成不可复现实验。项目已出现过
`opentelemetry-api 1.46.0` 与 `fastapi 0.165.1` 不兼容导致“本地绿、CI 红”的事故。
`opentelemetry-api` 虽是传递依赖，也必须显式 pin。

---

## 四、打包与分发

### `pyproject.toml`

```toml
[project.scripts]
ruoyi-scan = "main:main"

[tool.setuptools]
py-modules = ["main"]

[tool.setuptools.packages.find]
include = ["common*","cli*","core*","lib*","api*","plugins*","config*","chains*","data*"]
exclude = ["tests*","lab*","web*","monitoring*",".github*",".reasonix*"]

[tool.setuptools.package-data]
data = ["*.txt","*.json"]
```

- 非 src-layout：`core/common/lib/cli` 会进入 site-packages 顶层；
- 因此 `main.py` 启动前必须跑 `lib/namespace_guard.py` 的冲突检测；
- `data/` 的字典与 JSON 必须随包分发，否则安装后爆破/组件检测失效。

### 插件入口点

```toml
[project.entry-points."ruoyi_scan.plugins"]
# 内置插件不注册，靠 discover_plugin_packages 扫描
```

第三方插件包在自己的 `pyproject.toml` 声明 `ruoyi_scan.plugins`，安装后自动发现。

### 其他分发形态

| 形态 | 构建 | 说明 |
|------|------|------|
| wheel | `scripts/build_release.sh` | PyPI |
| 单文件 exe | PyInstaller | 终端版，约 38MB |
| 桌面端 | `desktop/engine/build-engine.cmd` + `tauri build` | 引擎嵌入壳 |
| Docker | `Dockerfile` | 多阶段、非 root |
| 离线包 | `.whl` + 依赖 | 无网环境 |

---

## 五、静态检查与类型约束

### Ruff

```toml
line-length = 120
target-version = "py38"
select = ["E","F","W","I","N"]
ignore = ["E501","E722","N806","N818"]
```

`tests/*` 额外放宽 `N802/N803/E402/F841`。
`ruff` 版本必须与 CI 完全一致（`0.17.6`），否则 `ruff format` 输出漂移。

### mypy

| 范围 | 策略 |
|------|------|
| `common.*`、`core.*` | `strict = true`，禁止未注解函数 |
| `lib.*`、`api.*` | `ignore_errors = true`（逐步收紧） |
| `lab.*`、`tools.*`、`build.*` | 豁免（非分发代码） |
| `numpy` | `follow_imports = "skip"`，避免 openpyxl 链路拉入 numpy stub |
| `no_site_packages = true` | 类型检查只取决于仓库内容，不依赖本地 venv |

`lib/` 另有一份 **strict 棘轮清单**（`[tool.mypy-strict]`，28 个模块），
由 `scripts/run_mypy_strict.py` 用**不带 `ignore_errors` 的独立配置**检查。
背景：`lib.*` 的 `ignore_errors` 会让“点名检查某个 lib 模块”永远返回 Success，
历史门禁曾因此空转。

清单分两档：

| 档 | 键 | 检查方式 | 适用 |
|---|---|---|---|
| 整链 | `[tool.mypy-strict].modules`（26 个） | 默认 follow-imports，import 链上的错误一并计入 | 链上模块已 strict 化的 |
| 隔离 | `[tool.mypy-strict].isolated_modules`（2 个：`lib.mcp_tools`、`lib.mcp_server`） | 单独一次 mypy 调用，带 `--follow-imports=silent` | 自身 strict 清零、但 import 链带进未 strict 化存量模块 |

隔离档只屏蔽“存量链内部的错误”，**被检查模块自身的 strict 违规照样报错**
（注入一个未标注函数即被 `no-untyped-def` 拦下），不是把门禁架空。

新增模块流程：

```bash
python scripts/run_mypy_strict.py --only lib.<module>
# 干净后把模块名加入 pyproject 的 [tool.mypy-strict].modules
# （import 链尚未 strict 化的，加入 isolated_modules）
```

### pytest

```toml
testpaths = ["tests"]
addopts = "-q --timeout=30 --timeout-method=thread"
markers = ["allow_network", "allow_network_attempt"]
```

默认禁止真实外网；需要联网的用例必须显式标记并设置
`RUOYI_SCAN_TEST_ALLOW_NETWORK=1`。

---

## 六、变更影响矩阵

| 你改了什么 | 需要同步检查 |
|------------|--------------|
| `common/models.py` 字段 | 所有报告/API/持久化/插件 `to_dict()` 消费者 |
| `core/orchestrator.py` 阶段顺序 | CLI 事件输出、API WS 事件、报告 summary、测试 |
| `core/session.py` 请求出口 | 插件全部 HTTP 行为、限速、熔断、匿名隔离 |
| `core/engine.py` 降级逻辑 | 终端打印与报告口径一致性、三态测试 |
| `core/router.py` 路由映射 | 新增框架包、`--cms` choices、插件数量门禁 |
| `plugins/base.py` 能力声明 | 引擎降级、加载期校验、报告 `plugin_capability` |
| 新增插件包 | `plugins/<pkg>/__init__.py::plugin_list`、`scripts/check_framework_registration.py`、文档插件清单 |
| 新增可选依赖 | `pyproject.toml` 多个 extra、`requirements-dev.txt`、`check_deps.py`、Dockerfile |
| 新增 CLI 参数 | `build_parser()`、帮助文本自动派生、`ScanRequest` 映射、YAML/模板合并、测试 |
| 新增 API 路由 | `create_app()`、鉴权 scope、OpenAPI 导出、前端 service |
| 修改版本号 | `config/settings.py`、`pyproject.toml`、桌面端 `package.json` / `tauri.conf.json`、`check_version.py` |

---

## 七、依赖治理建议

1. **优先切断 `lib → core`**：把 `core.http` 的 URL 工具下沉到 `common/` 或独立
   `lib/http_utils.py`，可显著降低循环耦合。
2. **插件依赖收敛**：插件应优先依赖 `lib.matcher` / `lib.output` / `core.session` 的稳定接口，
   避免直接依赖 `core.orchestrator` 的内部实现。
3. **可选依赖统一降级协议**：ImportError → 明确提示 + 跳过能力，禁止静默少功能。
4. **棘轮只增不减**：`lib/` strict 模块清单持续扩大，不回退。
5. **锁版即事实**：任何 `>=` 的开发依赖都应先证明 CI 可复现，再进入主分支。
