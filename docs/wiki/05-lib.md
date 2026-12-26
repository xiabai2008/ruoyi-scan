# 05 · lib 工具库层

> `lib/` 共 48 个实现模块。它们不是按“数据层/服务层”划分，而是**按能力域**组织，
> 多数模块可脱离扫描主流程独立调用。

---

## 一、模块分组总览

```mermaid
flowchart TB
    subgraph Evidence["判定与证据"]
        MATCH["matcher"]
        TIMING["timing"]
        SOFT["soft404"]
        ATTR["attribution"]
        REACH["reachability"]
        UNK["unknown_reasons"]
    end

    subgraph Recon["信息收集"]
        CRAWL["crawler"]
        JS["js_extractor"]
        SUB["subdomain"]
        SURF["surface_inventory"]
        ORIGIN["origin_finder"]
        ROUTES["cloud_routes"]
    end

    subgraph Adversary["对抗与组件"]
        WAF["waf_bypass"]
        TAMPER["tamper"]
        SCR["scrapling_transport"]
        COMP["component_detect"]
    end

    subgraph Intel["情报与协议"]
        OAST["oast"]
        NUCLEI["nuclei_loader"]
        CVE["cve_sync"]
    end

    subgraph Delivery["交付与集成"]
        DOCX["report_docx_template"]
        REMEDY["remediation"]
        DIFF["diff_scan"]
        SIEM["siem_export"]
        NOTIFY["notifier"]
        CI["ci_runner"]
        WIKI["vuln_wiki"]
    end

    subgraph Runtime["扩展与运行时"]
        SDK["plugin_sdk"]
        REPO["plugin_repo"]
        UPD["updater"]
        CFGL["config_loader / scan_profiles"]
        ASYNC["async_engine"]
        DIST["distributed / scheduler"]
    end

    WAF --> TAMPER
    WAF --> SCR
    COMP --> CVE
    NUCLEI --> MATCH
    OAST --> MATCH
    REACH --> MATCH
    ATTR --> REACH
    DIFF --> CVE
    REMEDY --> DOCX
    SIEM --> NOTIFY
    CI --> DIFF
```


| 能力域 | 模块 |
|--------|------|
| 判定与证据 | `matcher`、`timing`、`soft404`、`attribution`、`unknown_reasons`、`reachability` |
| HTTP 与网络 | `rate_limit`、`proxy_pool`、`colors`、`output` |
| 信息收集 | `crawler`、`js_extractor`、`subdomain`、`surface_inventory`、`origin_finder`、`cloud_routes` |
| 认证与业务 | `auth_inject`、`auth_surface`、`brute_safety`、`logic_scan` |
| 对抗与组件 | `waf_bypass`、`tamper`、`scrapling_transport`、`component_detect` |
| 外部情报与协议 | `oast`、`nuclei_loader`、`cve_sync` |
| 交付与集成 | `report_docx_template`、`remediation`、`diff_scan`、`siem_export`、`notifier`、`ci_runner`、`vuln_wiki` |
| 扩展与分发 | `plugin_sdk`、`plugin_repo`、`updater`、`config_loader`、`scan_profiles` |
| AI | `ai_generator`、`ai_validate`、`ai_triage`、`ai_report` |
| 运行时基础设施 | `namespace_guard`、`star_cta`、`async_engine`、`distributed`、`scheduler` |

---

## 二、判定与证据（降误报的核心资产）

### `matcher.py`

统一的正向特征 + 负向排除判据。插件不应各自维护一套“像不像真实响应”的判断。

| 函数 | 作用 |
|------|------|
| `match_positive(text, positives, negatives)` | 命中任一正向且不含负向 |
| `match_all(text, keywords)` | 必须同时包含全部关键字 |
| `is_auth_failure_page()` | 认证失败统一响应，不是资源存在证据 |
| `looks_authenticated()` | 响应是否显示当前已认证 |
| `is_missing_resource_page()` / `is_not_real_resource()` | 资源不存在兜底页 |
| `is_path_echo_page()` | catch-all 回显请求路径的页面 |
| `parse_json_body()` | 尽力解析 JSON 对象 |
| `match_sql_error()` | SQL 报错注入特征（extractvalue/updatexml） |
| `match_file_read_leak()` / `is_passwd_file()` / `is_windows_ini()` | 文件读取真实证据 |
| `is_real_swagger_doc()` / `is_real_actuator_env()` | 结构化判断文档/环境端点真伪 |
| `match_heapdump_binary()` / `match_h2_console()` / `match_jolokia_response()` | Spring 组件真实响应 |
| `match_spring4shell_response()` / `match_cloud_function_spel()` / `match_gateway_route_created()` | 利用成功特征 |

### `timing.py`

无回显漏洞的时间维度判定：

- `measure()`：返回耗时，异常/超时返回 `None`；
- `median()`：空列表返回 0；
- `classify()`：返回 `confirmed` / `safe` / `unknown`。

### `soft404.py`

`Soft404Baseline`：先请求随机不存在路径，记录响应特征，用于判断 HTTP 200 是否是
catch-all 兜底（避免把 200 当“文件存在”）。

### `attribution.py`

- `classify(root, url)`：站点级 / 宿主级（中间件端口）；
- `annotate(results, target)`：原地标注并返回统计；
- `scope_of(result)`：读取归属，未标注视为站点级。

### `unknown_reasons.py`

`classify_legacy_unknown(evidence)`：按扫描器固定证据前缀归类历史 UNKNOWN，
用于老结果补齐原因码。

### `reachability.py`

| 函数 | 作用 |
|------|------|
| `detect_blocked()` | 全站拦截（WAF/网关/统一 403） |
| `detect_auth_wall()` | 登录墙（302→/login 或 200 登录页） |
| `detect_login_page()` | 低成本登录页探测（决定 brute 是否执行） |
| `downgrade_auth_wall_safe()` | 登录墙下 SAFE → UNKNOWN |
| `downgrade_evidence_less_safe()` | 无证据 SAFE → UNKNOWN |
| `downgrade_safe_results()` | 全站拦截下 SAFE → UNKNOWN |
| `upgrade_denied_safe_to_unknown()` | 401/403/429 导致的 SAFE → UNKNOWN |

---

## 三、HTTP、限速与输出

### `rate_limit.py::TokenBucket`

滑动窗口令牌桶：任意 1 秒窗口最多放行 `rate` 次。
锁内判定、锁外睡眠、醒来重新竞争，避免并发退化。
被 `core/engine.py`（插件级）与 `core/session.py`（请求级）共用，但同一扫描只启用一层。

### `proxy_pool.py::ProxyPool`

- `from_file(path, strategy)`：每行一个代理，`#` 注释；
- 策略：`round-robin` / `random` / `least-fail`；
- `ProxyStats` 记录成功率与失败次数；
- 线程安全，逐请求轮换。

### `output.py`

`plugins / lib / core` 的统一输出出口：`emit()`、`set_quiet()`、`set_findings_muted()`、
`strip_ansi()`。静音只影响结论行，不影响错误与进度。

### `colors.py`

ANSI 颜色常量与结论行包装：`ok()`、`no()`、`Finding`。

---

## 四、信息收集

| 模块 | 关键符号 | 说明 |
|------|----------|------|
| `crawler.py` | `Crawler`、`LinkExtractor`、`crawl_target` | BFS 主动爬虫，提取 a/form/iframe/script/link |
| `js_extractor.py` | `JSExtractor`、`Endpoint`、`extract_endpoints` | 从 JS 提取 API 端点 |
| `subdomain.py` | `SubdomainEnumerator`、`enumerate_subdomains` | 被动子域名枚举 |
| `surface_inventory.py` | `SurfaceInventory`、`SurfaceEndpoint` | 扫描级攻击面清单（去重、上限、截断标记） |
| `origin_finder.py` | `OriginIPFinder` | 4 路探测源站 IP（含 crt.sh） |
| `cloud_routes.py` | `CloudRoute`、`parse_gateway_routes`、`cloud_candidate_paths` | RuoYi-Cloud 网关路由解析与路径别名 |

侦察结果由 `ScanOrchestrator._run_recon()` 汇总，`SurfaceInventory` 写入
`session.surface` 供 `consumes_surface` 插件消费。

---

## 五、认证与业务逻辑

### `auth_inject.py`

- `parse_auth_arg()`：解析 `--auth`；
- `load_auth_file()`：从文件加载 cookie/header；
- `auto_login()`：自动登录；
- `parse_login_arg()`：解析 `user:pass`；
- `apply_auth_to_session()`：写入 `SessionManager`。

### `auth_surface.py`

`AuthSurfaceScanner`：登录后接口资产盘点 + 越权矩阵（匿名重放判未授权、
低权重放判垂直越权）。入口 `run_auth_surface_mode()`。

### `brute_safety.py`

- `classify_brute_block(response)`：识别锁定/限流/验证码；
- `BruteGuard`：插件每次响应调用 `observe()`，命中即停止，避免继续爆破。

### `logic_scan.py`

| 类 | 检测 |
|----|------|
| `IDORDetector` | 不安全直接对象引用 |
| `PrivilegeEscalationDetector` | 水平/垂直越权 |
| `ParameterTamperingDetector` | 参数篡改 |
| `RaceConditionDetector` | 竞争条件 |
| `LogicScanner` | 聚合入口 |

---

## 六、WAF 绕过与对抗传输

### `waf_bypass.py`

| 类 | 策略 |
|----|------|
| `InlineCommentStrategy` | 空格 → `/**/` |
| `MysqlVersionCommentStrategy` | MySQL 版本注释 |
| `RandomCaseStrategy` | 大小写混淆 |
| `BetweenReplaceStrategy` | `=` → `BETWEEN x AND x` |
| `UrlEncodeStrategy` / `DoubleUrlEncodeStrategy` | 单/双 URL 编码 |
| `ChunkedTransferStrategy` | 分块传输 |
| `HppStrategy` | HPP 参数污染 |
| `Http10DowngradeStrategy` | HTTP/1.0 降级 |
| `GooglebotStrategy` | Googlebot UA 伪装 |
| `OriginDirectStrategy` | 源站 IP 直连 |

配套：

- `StrategyRegistry`：按 WAF 类型索引策略；
- `BypassStatsTracker`：策略成功率追踪；
- `BypassSession`：包装 `SessionManager`，透明应用传输层变换；
- `WafBypassCoordinator.maybe_bypass()`：由 `ScanEngine` 在原结果非 CONFIRMED 时调用；
- `BypassContext`：传给 `PluginBase.verify_with_bypass()`。

### WAF 绕过时序

```mermaid
sequenceDiagram
    autonumber
    participant E as ScanEngine
    participant C as WafBypassCoordinator
    participant R as StrategyRegistry
    participant B as BypassSession
    participant P as Plugin
    participant T as 目标站点

    E->>C: maybe_bypass(plugin, target, session, result, waf_info)
    alt 原结果已 CONFIRMED 或插件不支持绕过
        C-->>E: 返回原结果
    end
    C->>R: 按 WAF 类型选择策略
    R-->>C: 策略列表（按成功率排序）
    loop 每个策略，最多 bypass_max_attempts 次
        C->>B: 包装 SessionManager
        C->>P: verify_with_bypass(target, bypass_session, ctx)
        P->>B: 发送变形请求
        B->>T: HTTP 请求
        T-->>B: Response
        B-->>P: Response
        P-->>C: ScanResult
        C->>C: 记录策略成功/失败
        alt CONFIRMED
            C-->>E: 返回成功结果
        end
    end
    C-->>E: 返回最佳结果或 UNKNOWN(blocked)
```

### `tamper.py`

SQLMap 风格变形函数：`space2comment`、`mysql_version_comment`、`randomcase`、
`between_replace`、`url_encode`、`double_urlencode`、`hex_encode`、`base64_encode`、
`split_for_chunked`、`hpp_duplicate`、`append_nullbyte`、`apply_chain`。

### `scrapling_transport.py`

可选依赖 `[adversarial]`：

- `ScraplingTransport`：懒加载，缺依赖安全失败；
- `ResponseAdapter`：把 Scrapling Response 适配成插件契约；
- `ScraplingStealthStrategy`：指纹伪装/隐身浏览器；
- `register_scrapling_strategy()`：显式 opt-in 注册进 `StrategyRegistry`。

### `component_detect.py`

20 个 Java 组件版本检测 → CVE 比对：

`ComponentDetector.detect_all()` 聚合 `detect_fastjson`、`detect_spring_boot`、
`detect_shiro`、`detect_nacos`、`detect_log4j`；`match_cve()` 比对
`data/component_cve_map.json`；`to_scan_result()` 转为统一 `ScanResult`。

---

## 七、外部情报与协议

### `oast.py`

| 类/函数 | 作用 |
|---------|------|
| `OASTServer` | 本地 HTTP 回调服务器 |
| `TCPCallbackServer` | Log4j JNDI 单次 TCP 监听 |
| `OASTClient` | 生成 interaction、等待回调、取证 |
| `CallbackStore` / `get_store()` | 线程安全回调记录 |
| `OASTInteraction` | 唯一 ID + 回调 URL/端口 + 等待 |
| `build_payload()` / `generate_batch_payloads()` | 按漏洞类型构造 payload |
| `run_oast_mode()` | `--oast-server` 独立模式 |

```mermaid
sequenceDiagram
    autonumber
    participant O as ScanOrchestrator
    participant SRV as OASTServer
    participant P as Plugin
    participant T as 目标站点
    participant ST as CallbackStore

    O->>SRV: start()（--oast）
    O->>O: 创建 OASTClient 并注入 session
    P->>O: 申请 interaction
    O-->>P: 唯一 ID + 回调 URL
    P->>T: 发送带外 payload
    T->>SRV: 回调请求（DNS / HTTP / TCP）
    SRV->>ST: 记录 interaction
    P->>ST: wait_for(id, timeout)
    ST-->>P: 回调证据
    P-->>O: CONFIRMED / UNKNOWN(oast_no_callback)
    O->>SRV: stop()（finally）
```

### `nuclei_loader.py`

nuclei-templates YAML 子集兼容：

- 解析：`NucleiTemplate`、`NucleiHttpRequest`、`NucleiMatcher`、`NucleiExtractor`；
- 适配：`NucleiTemplatePlugin`（鸭子类型兼容 `PluginBase`）、`build_template_plugin()`；
- 发现/校验：`discover_nuclei_files()`、`validate_template()`；
- 加载：`load_nuclei_templates()`。

只支持 http 协议子集与安全白名单，不执行任意代码。

### `cve_sync.py`

- `query_nvd_api()` + `parse_nvd_response()`：NVD 主源；
- `query_ghsa()` + `parse_ghsa_response()`：GitHub Advisory 回退；
- `lookup_offline()` / `search_offline()`：离线库（内网）；
- `query_cnvd()`：CNVD best-effort；
- 24h TTL 文件缓存；`batch_lookup_cves()`、`extract_cve_ids_from_plugins()`。

---

## 八、交付与集成

| 模块 | 关键符号 | 说明 |
|------|----------|------|
| `report_docx_template.py` | `render_docx_template`、`build_scalar_values` | docx 模板占位符注入 |
| `remediation.py` | `build_remediation_report`、`render_remediation_docx`、`run_remediation` | 整改复测报告 |
| `diff_scan.py` | `VulnFingerprint`、`DiffReport`、`diff_reports`、`save_baseline` | 两次扫描差异 |
| `siem_export.py` | `render_ecs`、`render_cef`、`render_leef`、`render_json`、`send_to_syslog` | SIEM 四格式 + Syslog |
| `notifier.py` | `send_dingtalk`、`send_wechat`、`send_feishu`、`send_email`、`send_webhook` | 扫描完成通知 |
| `ci_runner.py` | `should_fail_ci`、`get_ci_exit_code`、`generate_ci_config` | CI 阈值与配置生成 |
| `vuln_wiki.py` | `build_wiki_data`、`render_wiki_html`、`render_wiki_json` | 离线漏洞知识库 |

---

## 九、扩展与分发

### `plugin_sdk.py`

`generate_plugin()`、`init_plugin_file()`、`check_plugin()`、`check_plugin_by_import()`、
`list_all_plugins()`、`generate_plugin_docs()`。

### `plugin_repo.py`

- `export_plugins()`：导出源码 + meta；
- `build_manifest()`：manifest.json + Ed25519 签名（`cryptography` 可选）；
- `verify_manifest()`：摘要 + 签名校验；
- `download_and_install()`：远程 zip → 强制验签 → 安装；
- `load_user_installed_plugins()`：加载 `~/.ruoyi-scan/plugins/`。

### `updater.py`

`compare_versions()`、`fetch_manifest()`、`check_for_update()`、`perform_update()`。
清单与签名走 GitHub Release；Windows 单文件 exe 支持替换并重启。

### `config_loader.py` / `scan_profiles.py`

- YAML 配置：`load_yaml_config()`、`normalize_config_keys()`、
  `explicit_keys_from_argv()`、`apply_config_to_args()`；
- 扫描模板：`ScanTemplate`、`get_template()`、`list_templates()`、
  `apply_template()`、`filter_plugins()`。

优先级：**CLI 显式参数 > 扫描模板 > YAML 配置 > 代码默认值**。

---

## 十、AI 能力

| 模块 | 入口 | 无 Key 降级 |
|------|------|-------------|
| `ai_generator.py` | `generate_ai_plugin()`、`run_ai_generate_mode()` | 规则模板 |
| `ai_validate.py` | `validate_ai_plugin()`、`validate_generated_source()` | 进程内签名靶场三态验证 |
| `ai_triage.py` | `cluster_unknowns()`、`triage_unknowns()` | 按插件名/特征聚类 |
| `ai_report.py` | `generate_analysis()`、`run_ai_report_mode()` | 固定模板摘要 |

AI 生成插件必须经过靶场验证（`ai_validate`），且结果一律写入 `plugin_factory/staging/ai/` 隔离暂存区，
不会直接写入 `plugins/`；正式入库还必须走插件工厂审核闸门（独立真值证据 + 人工确认），
避免把 LLM 幻觉直接变成 POC。

---

## 十一、运行时基础设施

| 模块 | 说明 |
|------|------|
| `namespace_guard.py` | 顶层包名冲突检测（`main.py` 启动前调用） |
| `star_cta.py` | 扫描结束仓库引导（`--no-cta` 关闭） |
| `async_engine.py` | 批量异步扫描、并发插件执行、同步/异步基准对比 |
| `distributed.py` | Redis Master-Worker：任务队列、结果队列、全局限速、Standalone 降级 |
| `scheduler.py` | `parse_schedule_expr()` + `ScanScheduler`（cron 5 段或 `every:<秒>`） |

---

## 十二、lib 的边界与约束

- `lib` 不是纯工具层：其中 24 处反向 `import core`（`core.http`、`core.session`、
  `core.loader`、`core.orchestrator`），见 [08](08-dependencies.md)。
- 可选依赖必须惰性导入，缺失时返回可解释的降级结果，不能影响主流程。
- 新增能力优先放 `lib/`，但**不要**让 `common/` 依赖 `lib/`；`common/` 保持最底层。
- 判定类工具（`matcher` / `timing` / `soft404`）应在插件间复用，禁止复制粘贴后各自漂移。
