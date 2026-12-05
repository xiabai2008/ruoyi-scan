# 01 · 整体架构

本章回答两个问题：**项目怎么分层**、**一次扫描从参数到报告发生了什么**。

---

## 一、分层结构

```text
┌─────────────────────────────────────────────────────────────┐
│ 入口层                                                       │
│   main.py（参数解析 / 配置合并 / 模式校验）                    │
│   cli/dispatcher.py → cli/*_runner.py（CLI 控制层）            │
│   api/app.py → api/routes/*、api/ws/*（服务层）                │
├─────────────────────────────────────────────────────────────┤
│ 编排层                                                       │
│   core/orchestrator.py  ScanRequest / ScanTask / ScanOrchestrator │
├─────────────────────────────────────────────────────────────┤
│ 引擎层                                                       │
│   core/engine.py    并发调度 + 插件级限速 + 时间预算            │
│   core/session.py   请求出口 + 连接池 + 熔断 + 请求级限速       │
│   core/router.py    指纹 → 插件包（CMS / 变体 / 版本三层收窄）  │
│   core/loader.py    插件发现与加载                             │
│   core/fingerprint.py 指纹与 WAF 识别                          │
│   core/report.py    报告渲染（+ PDF/Word/Excel/SARIF）          │
├─────────────────────────────────────────────────────────────┤
│ 能力层                                                       │
│   lib/*  可独立复用的能力（侦察、WAF、OAST、nuclei、AI、交付）  │
│   chains/*  DAG 利用链                                        │
├─────────────────────────────────────────────────────────────┤
│ 插件层                                                       │
│   plugins/base.py  PluginBase 契约                            │
│   plugins/{ruoyi,spring,common,jeecgboot,yudao}/*.py          │
├─────────────────────────────────────────────────────────────┤
│ 基础层                                                       │
│   common/models.py（ScanResult / UnknownReason）              │
│   common/logger.py、common/console.py、common/paths.py        │
│   config/settings.py（全局常量）                               │
└─────────────────────────────────────────────────────────────┘
```

### 分层依赖图

```mermaid
flowchart TB
    subgraph L1["入口层"]
        MAIN["main.py<br/>参数解析 / 配置合并"]
        CLI["cli/dispatcher.py<br/>模式分发"]
        APIA["api/app.py<br/>FastAPI 应用"]
    end

    subgraph L2["编排层"]
        ORCH["core/orchestrator.py<br/>ScanOrchestrator"]
    end

    subgraph L3["引擎层"]
        ENG["core/engine.py"]
        SES["core/session.py"]
        RTR["core/router.py"]
        LDR["core/loader.py"]
        FPR["core/fingerprint.py"]
        RPT["core/report.py"]
        STG["core/storage.py<br/>task_registry.py"]
    end

    subgraph L4["能力层"]
        LIB["lib/*"]
        CHN["chains/*"]
    end

    subgraph L5["插件层"]
        BASE["plugins/base.py"]
        PKGS["plugins.ruoyi / spring<br/>common / jeecgboot / yudao"]
    end

    subgraph L6["基础层"]
        MODELS["common/models.py"]
        LOG["common/logger.py<br/>console.py / paths.py"]
        CFG["config/settings.py"]
    end

    MAIN --> CLI
    APIA --> ORCH
    CLI --> ORCH
    ORCH --> ENG & SES & RTR & FPR & RPT & STG
    RTR --> LDR
    LDR --> BASE
    ENG --> PKGS
    PKGS --> SES
    ORCH --> LIB & CHN
    LIB --> SES
    BASE --> MODELS
    ORCH --> MODELS
    LIB --> MODELS
    CLI --> LOG
    ORCH --> CFG
```

> 实际依赖并非严格单向：`plugins/` 大量依赖 `lib/`（134 处）与 `core/`（68 处）；
> `core/` 与 `lib/` 之间存在双向依赖（见 [08 依赖关系](08-dependencies.md)）。
> 上图表示的是**职责层次**，不是编译期依赖方向。评审时不要据此假设「下层不会反向依赖上层」。

---

## 二、核心数据模型

全部定义在 `common/models.py`。

### 1. `ScanResult`

一条插件结论，报告、API、持久化共用同一形状。

| 字段 | 含义 |
|------|------|
| `kind` | `vuln` / `brute` / `dir` / `info` / `error` |
| `name` | 中文漏洞名 |
| `severity` | `high` / `medium` / `low` |
| `status` | `CONFIRMED` / `SAFE` / `UNKNOWN` |
| `url` / `evidence` | 触发地址与可复核证据 |
| `extra` | 扩展字段（`path_scope`、归属级别、去重键等） |
| `fix` / `fix_detail` / `reproduce` | 修复概要、修复详情、复现命令 |
| `cve` / `cvss_score` / `cvss_vector` / `compliance` | 漏洞编号与合规映射 |
| `unknown_reason` | `UnknownReason` 原因码，仅 UNKNOWN 有效 |

`to_dict()` 手写序列化键序，并注入 `severity_cn`，保证 CLI/API/报告/持久化使用同一 JSON 形状。

### 2. `FingerprintResult`

`cms`、`version`、`confidence`、`matched`、`variant`。其中 `variant` 用于若依变体细分
（Vue3 / App / Plus / Cloud-Plus / Magic），`version` 用于版本感知过滤。

### 3. `UnknownReason`

UNKNOWN 的**结构化原因码**（14 个）：`auth_wall`、`no_session`、`no_lowpriv`、`denied`、
`unreachable`、`oast_no_callback`、`no_login_page`、`brute_blocked`、`no_evidence`、
`blocked`、`budget_exceeded`、`endpoint_absent`、`insufficient_evidence`、`unclassified`。

设计约束：

- 原因码必须由**产生点在写 `status=UNKNOWN` 的同时写入**，不能事后靠 evidence 文本猜测；
- 只允许追加新值，不允许修改既有值（旧报告与旧消费者依赖它做统计）；
- `unclassified` 占比必须可计数并持续压低。

---

## 三、一次扫描的完整流程

`ScanOrchestrator._run()`（`core/orchestrator.py`）是唯一主流程，CLI 与 API 都走它。

```text
ScanRequest
   │
   ├─ 0. 目标归一化 + 可达性预检（preflight，配代理时跳过直连探测）
   ├─ 1. 端口扫描（可选，--portscan）
   ├─ 1′ 主动侦察（可选，--crawl / --subdomain / --js-extract）
   ├─ 2. 会话创建（SessionManager）+ 引擎创建（ScanEngine）
   │      ├─ 认证注入（--auth / --auth-file / --auth-login）
   │      ├─ 口令字典按 --pass-level 注入本次会话
   │      └─ 低权账号注入（--surface-account）
   ├─ 2.9 OAST 回调服务器（可选，--oast）
   ├─ 3.5 全站拦截探测（detect_blocked）
   ├─ 3.6 登录墙探测（detect_auth_wall）
   ├─ 4. 指纹识别（--cms 优先；否则 detect_cms + context-path 兜底）
   ├─ 5. 能力阶段
   │      ├─ WAF 探测（detect_waf）
   │      ├─ 组件版本检测（--components）
   │      ├─ Log4j OAST（--oast 且未开 --components）
   │      ├─ WAF 绕过协调器（--bypass-waf）
   │      ├─ API 前缀探测（detect_api_base → plugin_target）
   │      └─ 登录页探测（仅 u/l 模式，供 brute 插件跳过）
   ├─ 6. 插件加载 → 过滤 → 按 category 分组
   ├─ 7. 引擎执行（逐 category 调用 ScanEngine.run）
   ├─ 7.1 三态降级 / 归属标注 / UNKNOWN 原因码补齐 / 组件结果并入
   ├─ 8. 报告生成（仅 API/嵌入式路径传 report_dir；CLI 自行出报告）
   └─ 9. 完成事件（status=done + complete 统计）
```

### 扫描时序（单目标）

```mermaid
sequenceDiagram
    autonumber
    participant U as 用户 / API 调用方
    participant CLI as cli/runner
    participant O as ScanOrchestrator
    participant S as SessionManager
    participant F as Fingerprint
    participant R as Router
    participant E as ScanEngine
    participant P as Plugin
    participant RP as ReportBuilder

    U->>CLI: 参数 / ScanRequest
    CLI->>O: run_sync(req)
    O->>O: normalize_target + preflight
    Note over O,CLI: 目标不可达时抛 TargetUnreachable<br/>CLI 退出码 3 / 任务 status=failed

    opt --portscan / --crawl
        O->>S: 端口扫描 / 主动侦察
    end

    O->>S: 创建主会话 + 认证注入
    O->>F: detect_cms / detect_waf
    F-->>O: FingerprintResult + WAF
    O->>R: resolve(cms, variant, version)
    R->>R: 加载并过滤 plugin_list
    R-->>O: 候选插件

    loop 每个 category
        O->>E: run(plugins, target, session)
        loop 插件（线程池 / 限速）
            E->>P: verify(target, session)
            P->>S: HTTP 请求
            S-->>P: Response
            P-->>E: ScanResult(CONFIRMED/SAFE/UNKNOWN)
        end
        E-->>O: results + plugin_metrics
    end

    O->>O: _stage_degrade（三态降级 + 原因码）
    O->>RP: 生成报告（API 路径）
    RP-->>O: html/json/csv/pdf/docx/xlsx/sarif
    O-->>CLI: 最终 results + summary
    CLI->>RP: CLI 报告与后处理
    CLI-->>U: 终端结论 + 报告路径
```

异常与取消路径：

| 情形 | 行为 |
|------|------|
| `TaskCancelled` | 保留已收集结果，状态 `cancelled`，不生成半程报告 |
| `TargetUnreachable` | 状态 `failed`，错误码 `unreachable`，已收集结果仍落盘 |
| 其他异常 | 状态 `failed`，保留部分结果，补 UNKNOWN 原因码后落盘 |
| 正常/异常统一出口 | `finally` 关闭 OAST 与 Session，刷新真实请求数 |

---

## 四、三态纪律：降级链

`_stage_degrade()` 在引擎结束后、报告生成前执行，顺序固定：

1. **组件结果并入**：`lib.component_detect.to_scan_result()`。
2. **401/403/429 的 SAFE → UNKNOWN**：`upgrade_denied_safe_to_unknown()`。
   端点拒绝访问不等于漏洞不存在。
3. **无证据 SAFE → UNKNOWN**：`downgrade_evidence_less_safe()`。
   SAFE 必须带可复核证据。
4. **登录墙下的 SAFE → UNKNOWN**：`downgrade_auth_wall_safe()`。
5. **全站拦截下的 SAFE → UNKNOWN**：`downgrade_safe_results()`。
   WAF/网关统一拒绝时，「N 项确认不存在」是假安全感。
6. **归属标注**：`lib.attribution.annotate()` 标注站点级/宿主级，只标注不降级。
7. **需会话插件的 CONFIRMED/SAFE → UNKNOWN**：
   `downgrade_auth_required_results()`，原因码 `no_session`。
8. **补齐 UNKNOWN 原因码**：`fill_unknown_reasons()`。

```mermaid
flowchart TD
    A["插件原始结果"] --> B["并入组件检测结果"]
    B --> C{"401 / 403 / 429<br/>导致的 SAFE?"}
    C -->|是| C1["→ UNKNOWN<br/>endpoint_absent / blocked"]
    C -->|否| D{"SAFE 且无证据?"}
    D -->|是| D1["→ UNKNOWN<br/>no_evidence"]
    D -->|否| E{"登录墙下的 SAFE?"}
    E -->|是| E1["→ UNKNOWN<br/>auth_wall"]
    E -->|否| F{"全站拦截下的 SAFE?"}
    F -->|是| F1["→ UNKNOWN<br/>blocked"]
    F -->|否| G["归属标注<br/>站点级 / 宿主级"]
    G --> H{"requires_auth 且<br/>auth_status ≠ ok?"}
    H -->|是| H1["CONFIRMED / SAFE → UNKNOWN<br/>no_session"]
    H -->|否| I["保留原判定"]
    C1 & D1 & E1 & F1 & H1 & I --> J["fill_unknown_reasons<br/>补齐原因码"]
    J --> K["报告 / 持久化 / WS"]
```

此外，引擎内部还有两处**打印前降级**，保证终端输出与报告口径一致：

- `requires_auth=True` 且 `session.authenticated is False` → `no_session`；
- `consumes_surface=True` 且 `session.surface is None` → `insufficient_evidence`。

### 相关能力声明（`PluginBase`）

| 声明 | 语义 | 引擎行为 |
|------|------|----------|
| `requires_auth=True` | 必须登录才能测 | 无高权会话时 CONFIRMED/SAFE 降级 |
| `anonymous_probe=True` | 必须**不登录**才能测 | 插件自行用 `session.anonymous()`；与 `requires_auth` 互斥，加载期硬校验 |
| `path_scope="api"` | 探后端接口 | 跟随探测到的 API 前缀 |
| `path_scope="root"` | 探 web 根静态资源 | 固定使用站点根 |
| `path_scope="both"` | 两种位置都可能 | 引擎对两个基准各跑一次，取更严重结果 |
| `requires_oast=True` | 依赖带外回调 | 未启用 `--oast` 时加载期过滤 |
| `consumes_surface=True` | 依赖攻击面清单 | 清单缺失时降级为 `insufficient_evidence` |
| `requires_login_page=True` | 依赖登录页 | 明确无登录页时跳过，返回插件自声明占位结果 |

---

## 五、指纹 → 插件路由：三层收窄

`core/router.py::Router`：

1. **CMS 层**：`mapping` 显式映射（ruoyi 全变体、spring、jeecgboot、yudao），
   未命中时动态尝试 `plugins.<cms>`。
2. **变体层**：`candidates()` 过滤 `cls.variant`（空串=全变体适用）。
3. **版本层**：`resolve()` 用 `version_in_range()` 过滤 `affected_versions`；
   版本未识别时**不过滤**，保守跑全部 POC。

`--cms` 手动指定时跳过指纹识别，直接 `resolve_by_name()`。

---

```mermaid
flowchart LR
    A["FingerprintResult<br/>cms / variant / version"] --> B{"--cms 手动指定?"}
    B -->|是| C["resolve_by_name(cms)"]
    B -->|否| D["Router.candidates(cms, variant)"]
    D --> E["显式 mapping<br/>ruoyi / spring / jeecgboot / yudao"]
    E -->|未命中| F["动态尝试 plugins.对应包"]
    C --> G["候选插件"]
    F --> G
    G --> H{"版本可识别?"}
    H -->|是| I["按 affected_versions 过滤"]
    H -->|否| J["不过滤（保守全跑）"]
    I --> K["最终执行集合"]
    J --> K
```

## 六、并发、限速与预算

- **并发粒度**：`ScanEngine.threads` 控制**插件之间**的并发；单插件内部请求仍由插件自身逻辑串行/并发。
- **限速作用域**（`--rate-scope`）：
  - `request`（默认）：`SessionManager._send()` 出口的 `TokenBucket`，约束真实 QPS；
  - `plugin`：引擎入口的 `TokenBucket`，约束插件启动速率（兼容旧行为）。
  - 两者互斥，避免双重限速把 QPS 压成 1/N。
- **时间预算**：`--time-budget` 生成 `deadline`，超时插件直接返回 `UNKNOWN(budget_exceeded)`。
- **取消**：协作式 `threading.Event`，在阶段边界与每个插件入口检查；已启动插件无法强杀，
  最多等待一个 HTTP 超时。
- **超时熔断**：`core/session.py::_HostBreaker` 按 host 统计连续超时，
  达到 `TIMEOUT_BREAKER_THRESHOLD`（默认 5）后后续请求快速失败。

---

## 七、会话与认证纪律

`core/session.py::SessionManager` 统一管理：

- UA、代理/代理池、超时、TLS 校验、连接池、urllib3 重试；
- 请求计数（主会话、匿名会话、侦察会话共享同一个 `RequestCounter`）；
- 请求级令牌桶；
- 扫描级注入项：`password_dict`、`surface`、`deadline`、`surface_account`、`oast_client`、`exploit`。

**认证隔离原则**：

- 共享会话可能被默认口令类插件登录，后续插件若以「未认证基线」判定，会产生假 CONFIRMED；
- 未授权类插件必须使用 `session.anonymous()` 的独立会话，不能靠 cookie 快照/还原
  （Shiro 的服务端 session 按 JSESSIONID 索引，还原同一 ID 仍被视为已认证）；
- 需要登录的插件应自建独立会话（参考 `plugins/ruoyi/job_invoke_target.py`）。

---

## 八、结果输出与报告

`core/report.py::ReportBuilder`：

- `risk_distribution()`：三态与严重度分布；
- `compliance_summary()` / `render_compliance_html()`：等保 2.0 / OWASP 章节；
- `to_json()` / `to_csv()` / `to_html()`；
- `render_all()`：`html/json/csv/pdf/docx/xlsx/sarif`，可选依赖缺失时**降级跳过**而不是中断；
- `BatchReport`：多目标汇总报告。

`--report-template` 走 `lib/report_docx_template.py` 的 docx 模板占位符渲染；
`--remediation` 走 `lib/remediation.py` 与基线对比生成整改验证报告。

---

## 九、关键设计决策与代价

| 决策 | 原因 | 代价/约束 |
|------|------|-----------|
| 非 src-layout 分发 | 保持 `python main.py` 直接可跑 | site-packages 下出现 `core/common/lib/cli` 顶层名，需 `lib/namespace_guard.py` 早期冲突检测 |
| 三态而非二态 | 无法判定时必须如实表达 | 报告更复杂，UNKNOWN 需要原因码与解锁提示 |
| CLI/API 共用编排器 | 防止两套扫描逻辑漂移 | `ScanRequest` 字段持续膨胀，需保持向后兼容 |
| 可选依赖惰性导入 | 核心安装保持零系统依赖 | 每条可选能力都要处理 ImportError 降级 |
| 插件在 `__init__.py` 显式登记 | 避免静默漏加载 | 新增插件必须同步 `plugin_list` 与门禁脚本 |
| 版本感知过滤 | 不同版本结论必须不同 | 版本识别失败时退回全量，可能多跑无关 POC |
