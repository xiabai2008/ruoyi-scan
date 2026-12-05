# 03 · core 核心引擎层

> `core/` 共 25 个实现模块（另有 `__init__.py`）。本章逐模块说明职责、关键类/函数与调用关系。

---

## 一、模块总表

| 模块 | 职责 | 关键符号 |
|------|------|----------|
| `orchestrator.py` | 扫描编排，CLI/API 唯一入口 | `ScanRequest`、`ScanTask`、`ScanOrchestrator` |
| `engine.py` | 插件并发执行、限速、预算、取消 | `ScanEngine` |
| `session.py` | 请求会话封装 | `SessionManager`、`RequestCounter`、`TargetUnresponsiveError` |
| `loader.py` | 插件发现与加载 | `load_plugins`、`load_external_plugins`、`discover_plugin_packages` |
| `router.py` | 指纹 → 插件包路由 | `Router` |
| `fingerprint.py` | CMS/变体/WAF 识别 | `detect_cms`、`detect_variant`、`detect_waf` |
| `fingerprint_features.py` | 特征库读取 | `get_feature`、`list_cms`、`get_variant_feature` |
| `fingerprint_cache.py` | 根响应缓存共享 | `FingerprintCache` |
| `basepath.py` | API 前缀探测 | `detect_api_base`、`plugin_target_for` |
| `http.py` | URL 归一化与预检 | `normalize_target`、`ensure_scheme`、`join_url`、`preflight` |
| `ruoyi_versions.py` | 版本提取/比较/矩阵 | `detect_version`、`version_in_range`、`build_version_matrix` |
| `report.py` | 报告渲染 | `ReportBuilder`、`BatchReport` |
| `report_pdf.py` | PDF 渲染 | `render_pdf` |
| `report_docx.py` | Word 渲染 | `render_docx` |
| `report_xlsx.py` | Excel 渲染 | `render_xlsx` |
| `report_sarif.py` | SARIF 渲染 | `to_sarif`、`render_sarif` |
| `dedup.py` | 结果去重聚合 | `fingerprint`、`DedupReport`、`aggregate` |
| `storage.py` | SQLite 持久化 | `Storage` |
| `task_registry.py` | 任务状态与事件总线 | `TaskRegistry`、`TaskRecord` |
| `login_chain.py` | 若依登录链 | `RuoYiAuthChain`、`login_with_password`、`isolated_auth_session` |
| `captcha_solver.py` | 验证码探测/OCR/数学题 | `CaptchaSolver` |
| `lowpriv.py` | 低权账号解析 | `parse_account`、`resolve_surface_account` |
| `portscan.py` | TCP 端口扫描 | `PortScanner`、`PortResult` |
| `proxy_server.py` | 被动代理 | `ProxyServer`、`ProxyHandler`、`ScanQueue` |
| `waf_features.py` | WAF 特征匹配 | `get_waf_names`、`is_waf_blocked` |

---

### core 模块关系

```mermaid
flowchart LR
    ORCH["orchestrator"] --> ENG["engine"]
    ORCH --> SES["session"]
    ORCH --> RTR["router"]
    ORCH --> FP["fingerprint"]
    ORCH --> BP["basepath"]
    ORCH --> RPT["report"]
    ORCH --> DED["dedup"]
    ORCH --> STO["storage / task_registry"]
    ORCH --> LC["login_chain"]
    RTR --> LDR["loader"]
    LDR --> PKG["plugins/*"]
    ENG --> PKG
    PKG --> SES
    FP --> FC["fingerprint_cache"]
    FP --> FF["fingerprint_features"]
    RPT --> PDF["report_pdf"]
    RPT --> DOCX["report_docx"]
    RPT --> XLSX["report_xlsx"]
    RPT --> SARIF["report_sarif"]
    SES --> RATE["lib.rate_limit"]
    SES --> POOL["lib.proxy_pool"]
    ORCH --> HTTP["http"]
    LC --> CAP["captcha_solver"]
    LC --> LV["lowpriv"]
```

## 二、`orchestrator.py`（核心中的核心）

### 1. 数据模型

**`ScanRequest`**（dataclass）：一次扫描的全部输入，CLI 与 API 共用。
主要字段分组：

- 目标与模式：`target`、`mode`、`cms`；
- 网络：`threads`、`rate`、`rate_scope`、`proxy`、`proxy_file`、`proxy_strategy`、`timeout`；
- 输出：`report_dir`、`report_format`、`no_dedup`；
- 侦察：`crawl`、`crawl_depth`、`crawl_max_pages`、`subdomain`、`js_extract`；
- 认证：`auth`、`surface_account`、`base_paths`、`auth_status`、`surface_auth_status`；
- 扩展：`plugin_paths`、`components`、`nuclei_*`、`oast_*`、`time_budget`、
  `adversarial_transport`、`exploit`、`time_based`。

`__post_init__()`：若传了 `auth` 但 `auth_status` 仍为 `not_attempted`，
有 cookie/header 即视为 `ok`（API/嵌入式调用便利）。

**`ScanTask`**：任务句柄，记录 `task_id`、状态、结果、指纹、WAF、耗时、请求数、
插件级指标、报告路径。`to_dict()` 输出 API 形状。

```mermaid
classDiagram
    class ScanRequest {
        +str target
        +str mode
        +str cms
        +int threads
        +int rate
        +str rate_scope
        +str proxy
        +int timeout
        +str report_dir
        +str auth
        +str auth_status
        +bool crawl
        +bool subdomain
        +bool js_extract
        +bool components
        +bool oast
        +float time_budget
        +__post_init__()
    }

    class ScanTask {
        +str task_id
        +str status
        +ScanRequest request
        +list results
        +dict fingerprint
        +dict waf
        +float duration
        +int request_count
        +to_dict() dict
    }

    class ScanResult {
        +str kind
        +str name
        +str severity
        +str status
        +str url
        +str evidence
        +str cve
        +str unknown_reason
        +to_dict() dict
    }

    class FingerprintResult {
        +str cms
        +str version
        +float confidence
        +str variant
    }

    ScanTask --> ScanRequest
    ScanTask --> ScanResult
    ScanTask --> FingerprintResult
```

### 2. `ScanOrchestrator`

| 方法 | 作用 |
|------|------|
| `run_sync(req, on_event)` | 同步扫描（CLI），返回结果并刷新 `last_*` 快照 |
| `submit(req)` | 异步提交（API），返回 `task_id`，线程池执行 `_run_task` |
| `cancel(task_id)` | 协作式取消，立即把 registry 置为 `cancelled` |
| `is_task_active(task_id)` | 调度器防堆积 |
| `_run(task, on_event)` | 实际主流程（九阶段） |
| `shutdown()` | 关闭线程池 |

内部阶段方法：

| 方法 | 阶段 |
|------|------|
| `_stage_portscan` | 可选端口扫描 |
| `_stage_recon` / `_run_recon` | 爬虫、子域名、JS 端点、攻击面清单 |
| `_stage_session` | 会话/引擎/认证/字典/低权账号 |
| `_stage_oast` | OAST 服务器与客户端 |
| `_stage_reachability` | 全站拦截 + 登录墙 |
| `_stage_fingerprint` | 指纹识别与 context-path 兜底 |
| `_stage_capabilities` | WAF、组件、绕过协调器、API 前缀、登录页探测 |
| `_stage_load_plugins` | 候选加载、OAST 过滤、分组 |
| `_stage_degrade` | 三态降级、归属、原因码 |
| `_stage_report` | 报告生成 |

### 3. 模块级辅助函数

- `downgrade_auth_required_results(results, auth_status, names)`：
  需会话插件在未认证时降级。
- `fill_unknown_reasons(results)`：补齐原因码，返回 `(filled, unclassified)`。
- `build_proxy_pool(req)`：按 `--proxy-file` 构造代理池，空则回退固定代理。
- `_is_weak_fingerprint(fp_result)`：弱指纹判定（低置信度/仅默认特征）。

### 4. 事件协议

`_emit(event_type, payload)` 同时：

1. 调用 `on_event`（CLI 彩色输出）；
2. 对 `status/error/fingerprint/waf/complete` 先同步 `task_dict` 再广播；
3. 通过 `registry.notify()` 推送 WS。

主要事件：`status`、`preflight`、`portscan`、`recon`、`surface`、`auth`、`oast`、
`blocked`、`auth_wall`、`fingerprint`、`waf`、`component`、`waf_bypass`、`basepath`、
`login_page`、`category_start`、`result`、`progress`、`plugin_metric`、
`*_downgrade`、`attribution`、`report`、`complete`、`error`。

---

## 三、`engine.py`

`ScanEngine(threads, rate, deadline)`：

- `run(plugin_classes, target, session, on_result, waf_bypass_coordinator,
  should_stop, root_target, on_metric)`：串行或线程池执行插件。
- `_target_for(cls)`：按 `path_scope` 选择探测基准；处理 `self_prefixes` 与
  context-path 重合时的双前缀问题。
- `_exec_one(cls)`：
  1. 取消检查；
  2. 时间预算检查 → `UNKNOWN(budget_exceeded)`；
  3. 插件级限速；
  4. 实例化并 `verify()`；`path_scope="both"` 时对 API 前缀与站点根各跑一次，取更严重结果；
  5. WAF 绕过（`supports_waf_bypass` 且原结果非 CONFIRMED）；
  6. `enrich()` 回填 cve/cvss/compliance/fix_detail/reproduce；
  7. `requires_auth` / `consumes_surface` 打印前降级；
  8. `lib.attribution.classify()` 标注归属；
  9. 异常 → `UNKNOWN`，原因码由 `_exception_unknown_reason()` 判定
     （超时/连接 → `unreachable`，其余 → `insufficient_evidence`）。
- `plugin_metrics`：每插件 `{plugin, duration_ms, requests}`。

---

### 插件执行时序（`ScanEngine._exec_one`）

```mermaid
sequenceDiagram
    autonumber
    participant E as ScanEngine
    participant S as SessionManager
    participant P as Plugin
    participant W as WafBypassCoordinator
    participant A as attribution

    E->>E: 取消检查 / 预算检查
    alt 超出时间预算
        E-->>E: UNKNOWN(budget_exceeded)
    end
    E->>E: 插件级限速（rate_scope=plugin）
    E->>P: 实例化
    E->>P: verify(target, session)
    P->>S: HTTP 请求
    S-->>P: Response
    P-->>E: ScanResult

    opt path_scope=both
        E->>P: 对站点根再跑一次
        P-->>E: 第二个 ScanResult
        E->>E: 取更严重结果
    end

    opt 支持 WAF 绕过且原结果非 CONFIRMED
        E->>W: maybe_bypass(...)
        W->>P: verify_with_bypass(...)
        P-->>W: ScanResult
        W-->>E: 绕过后的结果
    end

    E->>P: enrich(result)
    P-->>E: 回填 cve / cvss / compliance

    opt requires_auth 且未认证
        E->>E: CONFIRMED/SAFE → UNKNOWN(no_session)
    end
    opt consumes_surface 且无清单
        E->>E: → UNKNOWN(insufficient_evidence)
    end

    E->>A: classify(root, url)
    A-->>E: 站点级 / 宿主级
    E-->>E: 记录 plugin_metrics
```

## 四、`session.py`

`SessionManager` 是所有 HTTP 请求的统一出口。

| 能力 | 实现 |
|------|------|
| 统一 UA / 超时 / TLS | 构造参数或 `config.settings` |
| 连接池 | `HTTPAdapter(pool_connections, pool_maxsize=2×, pool_block=False)` |
| 重试 | `Retry(total=2, status_forcelist=(502,503,504), allowed_methods=幂等方法)` |
| 代理池 | 每请求 `_get_proxy_for_request()`，记录健康度 |
| 请求级限速 | `_send()` 内 `TokenBucket.acquire()`（`rate_scope=request`） |
| 连续超时熔断 | `_HostBreaker`（模块级按 host 共享） |
| 请求计数 | `RequestCounter`（跨主/匿名/侦察会话共享） |
| 匿名隔离 | `anonymous()` 创建独立 CookieJar 会话，继承计数/限速/OAST |
| 插件级指标 | `begin_plugin_metric()` / `end_plugin_metric()` |
| 扫描级注入 | `password_dict`、`surface`、`deadline`、`surface_account`、`oast_client`、`exploit` |

`TargetUnresponsiveError`：熔断触发后抛出的连接类异常，插件按网络异常处理。

---

## 五、`loader.py` 与 `router.py`

### 插件发现五条路径

1. **内置包**：`discover_plugin_packages()` 扫描 `plugins/` 下含 `__init__.py` 的目录，
   排除 `plugins.chain`；
2. **显式包**：`load_plugins("plugins.ruoyi")` 读取 `plugin_list`；
3. **外部路径**：`load_external_plugins([dir|file])`；
4. **用户目录**：`lib/plugin_repo.load_user_installed_plugins()`（`~/.ruoyi-scan/plugins/`）；
5. **entry_points**：`load_entry_point_plugins()` 读取 `ruoyi_scan.plugins` 组。

加载期硬校验 `_validate_capability_flags()`：`requires_auth` 与 `anonymous_probe`
同时为 True 直接抛错。

### `Router`

- `mapping`：`ruoyi` 全变体 → `plugins.ruoyi`；`spring` / `jeecgboot` / `yudao` 各自独立；
- `candidates()`：CMS + 变体过滤，**不按版本过滤**（供版本对照矩阵）；
- `resolve()`：在 candidates 基础上按 `affected_versions` 过滤；
- `resolve_by_name()`：`--cms` 手动指定，找不到时动态尝试 `plugins.<cms>`。

---

## 六、指纹与路径

### `fingerprint.py`

- `detect_cms(target, session, cache)`：favicon hash、特征路径、关键字、文档标题、
  API JSON 特征综合判定，返回 `FingerprintResult`。
- `detect_variant(target, session, cache)`：若依变体细分（Vue3 / App / Plus / Cloud-Plus / Magic）。
- `detect_waf(target, session, cache)`：响应头/正文特征 + 行为探测，返回
  `{waf, display, bypass_hint, ...}`。
- `Fingerprint` / `FeatureBasedFingerprint` / `RuoyiFingerprint`：类层次，特征来自
  `fingerprint_features.py`。

### `basepath.py`

- `extract_base_hints(session, target)`：从 Set-Cookie、Location、JS baseURL 被动提取前缀；
- `detect_api_base(target, session, extra_hints)`：
  显式 `--base-path` 优先 → 被动提取 → 固定候选兜底；结果需通过「真图片/真 JSON」判据；
- `plugin_target_for(target, api_base)`：生成插件探测基准，避免 JeecgBoot 等自带前缀重复拼接。

### `ruoyi_versions.py`

- `extract_version_by_copyright()` / `extract_version()` / `detect_version()`；
- `parse_version()`、`version_in_range(version, ">=4.2,<4.6")`；
- `get_variant_info()`、`get_variant_api_prefixes()`；
- `build_version_matrix(version, plugin_classes)`：报告中的版本对照表。

---

## 七、报告与结果加工

### `report.py`

`ReportBuilder(results, target, summary, dedup=True)`：

| 方法 | 输出 |
|------|------|
| `risk_distribution()` | 三态 + 严重度分布 |
| `confirmed_results()` | 仅 CONFIRMED |
| `compliance_summary()` / `render_compliance_html()` | 等保/OWASP 章节 |
| `sorted_results()` | 确认优先排序 |
| `to_dict()` / `to_json()` / `to_csv()` / `to_html()` | 基础格式 |
| `render_all(out_dir, formats, stem)` | 7 种格式，可选依赖缺失时降级 |

`BatchReport`：多目标汇总 HTML/CSV。

### 其他报告模块

| 模块 | 依赖 | 降级行为 |
|------|------|----------|
| `report_pdf.py` | `reportlab` | 未安装则跳过 |
| `report_docx.py` | `python-docx` | 未安装则跳过 |
| `report_xlsx.py` | `openpyxl` | 未安装则跳过 |
| `report_sarif.py` | 无 | 异常仅告警 |

### `dedup.py`

- `fingerprint(result)`：生成去重键（漏洞类型/URL/参数类）；
- `aggregate(results)`：聚合为 `DedupReport`，保留代表结果与命中次数；
- 关闭开关：`--no-dedup`。

---

## 八、持久化与任务

### `storage.py::Storage`

SQLite 表：任务、事件、结果、定时任务。主要方法：

`save_task`、`save_event`、`get_task`、`list_tasks`、`get_events`、`save_results`、
`get_results`、`delete_task`、`cleanup_expired`、`count_tasks`、`save_schedule`、
`list_schedules`、`get_schedule`。

### `task_registry.py::TaskRegistry`

- 内存任务表 + 事件历史 + 订阅队列；
- `bind_loop()` / `unbind_loop()`：跨线程向 asyncio 推送；
- `notify()`：写历史 + 投递队列（同一 event 对象，WS 按对象身份去重）；
- `restore_from_storage()`：启动恢复；
- `mark_status()`：取消等状态立即生效。

---

## 九、认证与辅助能力

| 模块 | 说明 |
|------|------|
| `login_chain.py` | `RuoYiAuthChain` 处理验证码、登录、令牌解析；`isolated_auth_session()` 提供隔离会话；`login_with_password()` 单次登录 |
| `captcha_solver.py` | `CaptchaSolver` 三模式：自动探测 / OCR / 跳过；支持数学题验证码 |
| `lowpriv.py` | `parse_account("user:pass")`、`resolve_surface_account()`；不内置默认账号 |
| `portscan.py` | `PortScanner` TCP 连接 + 服务识别 + Banner |
| `proxy_server.py` | `ProxyServer` HTTP/HTTPS 被动代理，捕获流量入 `ScanQueue` |
| `waf_features.py` | `get_waf_names()`、`is_waf_blocked()` |
| `http.py` | `ensure_scheme`、`normalize_target`、`normalize_scan_target`、`join_url`、`host_of`、`probe_reachable`、`preflight` |

---

## 十、调用关系速查

```text
cli/runner.py ──► ScanOrchestrator.run_sync
api/routes/scan.py ──► ScanOrchestrator.submit
                         │
                         ├─ core.http.preflight
                         ├─ core.portscan.PortScanner
                         ├─ lib.crawler / lib.subdomain / lib.js_extractor / lib.surface_inventory
                         ├─ core.session.SessionManager ◄── lib.rate_limit.TokenBucket / lib.proxy_pool.ProxyPool
                         ├─ lib.oast.OASTServer / OASTClient
                         ├─ lib.reachability.detect_blocked / detect_auth_wall
                         ├─ core.fingerprint.detect_cms / detect_waf
                         ├─ core.basepath.detect_api_base
                         ├─ core.router.Router ──► core.loader.load_plugins
                         ├─ core.engine.ScanEngine ──► plugins[].verify(session)
                         ├─ lib.reachability.* / lib.attribution.* / core.orchestrator.fill_unknown_reasons
                         └─ core.report.ReportBuilder
```
