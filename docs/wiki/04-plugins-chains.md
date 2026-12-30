# 04 · 插件体系与利用链

> 回答：一个漏洞如何变成插件？插件如何被发现、路由、执行？利用链如何把原子插件组合成端到端验证？

---

## 一、插件契约 `PluginBase`

定义在 `plugins/base.py`。

### 1. 必须实现

```python
class MyPlugin(PluginBase):
    name = "漏洞中文名"
    severity = "high"

    def verify(self, target: str, session: SessionManager) -> ScanResult:
        ...
```

`verify()` 是唯一抽象方法，必须返回 `ScanResult`。网络异常、无法判定等情形必须返回
`UNKNOWN`，不得返回 `SAFE`。

### 2. 元信息字段

| 字段 | 类型 | 说明 |
|------|------|------|
| `name` | str | 中文漏洞名 |
| `cve` | str | CVE/CNVD 编号或 `N/A` |
| `severity` | str | `high` / `medium` / `low` |
| `category` | str | `vuln` / `brute` / `recon` / `info` |
| `description` / `fix` / `fix_detail` / `reproduce` | str | 描述、修复概要、修复详情、复现命令 |
| `affected_versions` | str | 影响版本区间（如 `>=4.2,<4.6`，空=全版本） |
| `variant` | str | 适用变体（如 `ruoyi-plus`，空=全变体） |
| `cvss_vector` / `compliance` | str | CVSS v3.1 向量、合规标签 |
| `vuln_type` / `supports_waf_bypass` / `bypass_max_attempts` | | WAF 绕过声明 |

### 3. 能力声明字段

| 字段 | 默认 | 引擎行为 |
|------|------|----------|
| `requires_auth` | `False` | 无高权会话时 CONFIRMED/SAFE → UNKNOWN |
| `anonymous_probe` | `False` | 插件必须用 `session.anonymous()`；与 `requires_auth` 互斥 |
| `path_scope` | `"api"` | `api` 跟随 API 前缀；`root` 固定站点根；`both` 双探取更严重 |
| `self_prefixes` | `()` | 插件路径自带前缀，避免与 context-path 拼成双前缀 |
| `requires_oast` | `False` | 未启用 `--oast` 时加载期过滤 |
| `consumes_surface` | `False` | 无攻击面清单时降级 `insufficient_evidence` |
| `requires_login_page` | `False` | 明确无登录页时跳过（不跑字典） |

### 4. 关键方法

| 方法 | 作用 |
|------|------|
| `_build_result(status, url, evidence, extra)` | 构造 `ScanResult` 并自动填充元信息；仅 CONFIRMED 记为 `kind="vuln"` |
| `enrich(result)` | 幂等回填 cve/cvss/compliance/fix_detail/reproduce，并写入 `extra["plugin_capability"]` |
| `meta()` | 返回插件元信息字典（API/插件清单用） |
| `no_login_page_result()` | 无登录页时的占位结果（默认 UNKNOWN） |
| `verify_with_bypass(...)` | WAF 绕过路径，默认复用 `verify()` |

### 5. CVSS 与合规

- `cvss_score(vector)`：CVSS v3.1 Base Score，整数 Roundup 算法避免浮点多进一位；
- `parse_compliance("等保2.0:8.1.3;OWASP:A03:2021")` → 结构化字典。

---

## 二、插件登记与发现

### 登记约定

每个插件包必须在 `__init__.py` 中显式定义：

```python
plugin_list = [PluginA, PluginB, ...]   # 必须是类对象
```

避免「文件存在但未登记」的静默漏加载。`core.loader._validate_capability_flags()`
在加载期校验能力声明矛盾。

### 五条发现路径

| 路径 | 实现 | 使用方式 |
|------|------|----------|
| 内置包自动发现 | `discover_plugin_packages()` | 扫描 `plugins/` 下含 `__init__.py` 的目录，排除 `chain` |
| 内置包显式加载 | `load_plugins(pkg)` | `Router.resolve_by_name()` |
| 外部路径 | `load_external_plugins(paths)` | `--plugin-path <dir|file>`（可多次） |
| 用户安装目录 | `lib.plugin_repo.load_user_installed_plugins()` | `--plugin-update` 安装到 `~/.ruoyi-scan/plugins/` |
| entry_points | `load_entry_point_plugins()` | 第三方包声明 `ruoyi_scan.plugins` 组，pip 安装后自动加载 |

```mermaid
flowchart LR
    A["启动扫描"] --> B["discover_plugin_packages()<br/>内置 plugins/*"]
    A --> C["--plugin-path<br/>load_external_plugins()"]
    A --> D["~/.ruoyi-scan/plugins<br/>load_user_installed_plugins()"]
    A --> E["entry_points<br/>ruoyi_scan.plugins"]
    B --> F["load_plugins(pkg)<br/>读取 plugin_list"]
    C --> F
    D --> F
    E --> F
    F --> G["_validate_capability_flags()<br/>requires_auth / anonymous_probe 互斥"]
    G --> H["候选插件集合"]
```

### 插件包与路由

`core/router.py::Router.mapping`：

| CMS / 变体 | 插件包 |
|------------|--------|
| `ruoyi`、`ruoyi-cloud`、`ruoyi-vue3`、`ruoyi-app`、`ruoyi-plus`、`ruoyi-cloud-plus`、`ruoyi-magic` | `plugins.ruoyi` |
| `spring` | `plugins.spring` |
| `jeecgboot` | `plugins.jeecgboot` |
| `yudao` | `plugins.yudao` |
| 其他已注册 CMS | 动态尝试 `plugins.<cms>` |

收窄顺序：CMS → 变体 → 版本（`affected_versions`，版本未识别时不过滤）。

---

```mermaid
flowchart TD
    A["FingerprintResult"] --> B{"cms 命中 mapping?"}
    B -->|是| C["选择插件包<br/>ruoyi / spring / jeecgboot / yudao"]
    B -->|否| D["动态尝试 plugins.对应包"]
    C --> E{"variant 过滤"}
    D --> E
    E --> F{"version 可识别?"}
    F -->|是| G["按 affected_versions 过滤"]
    F -->|否| H["保留全部版本"]
    G --> I["最终插件集合"]
    H --> I
    I --> J["按 category 分组<br/>recon / vuln / brute / info"]
```

## 三、插件清单（63 个）

以下按包分组，字段为 `name` / 类名 / 严重度 / category / 编号 / 特殊声明。
`A` = `requires_auth`，`N` = `anonymous_probe`。

### `plugins.ruoyi`（23 个）

| 名称 | 类 | 级别 | 类别 | 编号 | 备注 |
|------|----|------|------|------|------|
| 目录扫描 | `DirectoryScanPlugin` | low | recon | N/A | |
| Gateway 路由表泄露（RuoYi-Cloud） | `CloudGatewayRoutesPlugin` | medium | vuln | N/A | N |
| 任意文件读取 | `FileReadPlugin` | high | vuln | CNVD-2021-01931 | |
| 定时任务调用目标未校验 | `JobInvokeTargetPlugin` | high | vuln | N/A | |
| POST 型报错注入（role） | `SqlInjectRolePlugin` | high | vuln | CNVD-2021-01931 | A |
| POST 型报错注入（dept） | `SqlInjectDeptPlugin` | high | vuln | CNVD-2021-01931 | A |
| 时间盲注（dept） | `SqlBlindTimePlugin` | high | vuln | CNVD-2021-01931 | A |
| 任意文件上传 | `FileUploadPlugin` | high | vuln | N/A | |
| 定时任务 RCE（未授权访问） | `JobRcePlugin` | high | vuln | N/A | |
| Thymeleaf/SpEL 模板注入 | `ThymeleafSstiPlugin` | high | vuln | CVE-2023-38286 | |
| 任意文件读取（路径穿越） | `RuoyiFileReadPathPlugin` | high | vuln | CNVD-2021-01931 | |
| 未授权访问（批量） | `UnauthBatchPlugin` | medium | vuln | N/A | N |
| Nacos 未授权访问 | `RuoyiNacosUnauthPlugin` | medium | vuln | CVE-2021-29441 | N |
| Druid 弱口令爆破 | `DruidBrutePlugin` | high | brute | N/A | |
| 后台默认口令（admin/admin123） | `DefaultPasswordPlugin` | high | brute | N/A | |
| Nacos 控制台默认口令（RuoYi-Cloud） | `CloudNacosDefaultPasswordPlugin` | high | brute | N/A | N |
| RuoYi-Cloud Nacos 配置泄露 | `RuoyiCloudNacosPlugin` | high | vuln | CVE-2021-29441 | N |
| RuoYi 代码生成模块 SSTI | `RuoyiGenRcePlugin` | high | vuln | N/A | |
| RuoYi Swagger 未授权访问 | `RuoyiSwaggerUnauthPlugin` | medium | vuln | N/A | N, both |
| 重置密码页数据权限绕过 | `Cve202546174ResetPwdScopePlugin` | high | vuln | CVE-2025-46174 | |
| 部门树越权访问 | `Cve202570986SelectDeptTreePlugin` | medium | vuln | CVE-2025-70986 | |
| RuoYi-Plus 认证接口探测 | `PlusAuthLoginProbePlugin` | low | vuln | N/A | variant=ruoyi-plus |
| RuoYi-Plus 定时任务未授权 | `PlusJobUnauthPlugin` | high | vuln | N/A | variant=ruoyi-plus, N |

### `plugins.spring`（14 个）

| 名称 | 类 | 级别 | 编号 | 备注 |
|------|----|------|------|------|
| CVE-2022-22965 Spring4Shell RCE | `Spring4shellPlugin` | high | CVE-2022-22965 | `--exploit` 可真实利用 |
| CVE-2022-22947 Spring Cloud Gateway RCE | `SpringGatewayRcePlugin` | high | CVE-2022-22947 | |
| Actuator env 配置覆盖 RCE | `SpringActuatorEnvRcePlugin` | high | N/A | |
| Actuator Jolokia RCE | `SpringJolokiaRcePlugin` | high | N/A | N |
| Actuator Jolokia MLet 链 RCE | `SpringJolokiaMletRcePlugin` | high | N/A | N |
| CVE-2022-22963 Spring Cloud Function RCE | `SpringCloudFunctionRcePlugin` | high | CVE-2022-22963 | |
| Actuator H2 Console 未授权 JNDI RCE | `SpringH2ConsoleRcePlugin` | high | N/A | |
| Actuator 未授权访问 | `SpringActuatorUnauthPlugin` | medium | N/A | N |
| Actuator heapdump 泄露 | `SpringHeapdumpLeakPlugin` | medium | N/A | N |
| Actuator /mappings 泄露 | `SpringMappingsLeakPlugin` | medium | N/A | N |
| Actuator /trace 泄露 | `SpringTraceLeakPlugin` | medium | N/A | N |
| Spring Cloud Config 未授权读取 | `SpringCloudConfigPlugin` | high | N/A | |
| Spring Boot Admin 未授权访问 | `SpringBootAdminPlugin` | medium | N/A | N |
| Spring Data REST 信息泄露 | `SpringDataRestPlugin` | low | N/A | N |

### `plugins.common`（16 个）

| 名称 | 类 | 级别 | 类别 | 备注 |
|------|----|------|------|------|
| .git 源码泄露 | `GitLeakPlugin` | high | vuln | root |
| .env 配置文件泄露 | `EnvLeakPlugin` | high | vuln | root |
| 备份文件泄露 | `BackupScanPlugin` | medium | vuln | root |
| 前端 SourceMap 源码泄露 | `SourceMapLeakPlugin` | medium | vuln | root |
| Redis 未授权访问 | `RedisUnauthPlugin` | high | vuln | |
| CORS 跨域配置不当 | `CorsMisconfigPlugin` | medium | vuln | |
| Swagger API 文档泄露 | `SwaggerLeakPlugin` | medium | vuln | N, both |
| IDE/SCM 残留文件泄露 | `SourceLeakPlugin` | medium | vuln | root |
| MinIO 未授权访问 | `MinioUnauthPlugin` | medium | vuln | N |
| RocketMQ Dashboard 未授权 | `RocketmqUnauthPlugin` | medium | vuln | N, CVE-2023-33246 |
| 盲 SSRF（带外确认） | `BlindSsrfPlugin` | high | vuln | requires_oast |
| 盲 XXE（带外确认） | `BlindXxePlugin` | high | vuln | requires_oast |
| Shiro 框架指纹（rememberMe） | `ShiroRemembermePlugin` | low | recon | |
| 目录遍历探测 | `DirListingPlugin` | low | recon | root |
| HTTP 方法探测 | `TraceMethodPlugin` | low | recon | |
| 爬取攻击面盘点 | `SurfaceSweepPlugin` | low | recon | N, root |

### `plugins.jeecgboot`（8 个）

| 名称 | 类 | 级别 | 编号 |
|------|----|------|------|
| 报表 SSTI | `JeecgFreemarkerSstiPlugin` | high | N/A |
| queryUserByDepId SQL 注入 | `JeecgSqlInjectQueryUserPlugin` | high | CVE-2022-44153 |
| jmreport SQL 注入 | `JeecgSqlInjectJmreportPlugin` | high | CNVD-2022-30348 |
| jmreport 文件上传 | `JeecgFileUploadJmreportPlugin` | high | CNVD-2021-27656 |
| 任意文件读取 | `JeecgFileReadDownloadPlugin` | high | CNVD-2022-39817 |
| 报表未授权 | `JeecgJmreportListUnauthPlugin` | medium | CVE-2023-1454 |
| 字典越权 | `JeecgDictUnauthPlugin` | medium | CVE-2023-1454 |
| 默认口令 | `JeecgDefaultPasswordPlugin` | medium | N/A |

### `plugins.yudao`（2 个）

| 名称 | 类 | 级别 | 备注 |
|------|----|------|------|
| 芋道租户列表未授权 | `YudaoTenantUnauthPlugin` | medium | N |
| 芋道 Druid 监控未授权 | `YudaoDruidMonitorUnauthPlugin` | high | N, both |

### `plugins.chain`（3 个步骤文件，不参与主路由）

`sql_to_rce_steps.py`、`defaultpw_to_webshell_steps.py`、`nacos_to_dbcreds_steps.py`，
只被 `chains/` 引用。

---

## 四、利用链引擎

### 1. 数据模型（`chains/engine.py`）

| 类 | 作用 |
|----|------|
| `ChainStep` | 节点：`id`、`plugin_cls`、`depends_on`、`on_fail`、`outputs`、`condition`、`fallback_steps` |
| `ChainEdge` | 依赖边（也可由 `depends_on` 推导） |
| `ChainDef` | 链定义：`name`、`display_name`、`severity`、`affected_versions`、`steps`、`meta` |
| `ChainContext` | 执行上下文：目标、会话、指纹、`facts`、`secrets`（脱敏） |
| `ChainResult` | 链结果：`CONFIRMED` / `PARTIAL` / `BLOCKED` / `UNKNOWN`，可转 `ScanResult` |
| `ChainEngine` | 拓扑排序 + 条件分支 + 失败策略 |

### 2. 执行语义

- **拓扑排序**：`_topological_sort()`，检测环（`validate()` / `_detect_cycle()`）；
- **失败策略**：`on_fail="abort"` 中断并传播到下游；`"continue"` 继续；`"fallback"` 执行备用节点；
- **条件分支**：`_evaluate_condition(condition, ctx)`；
- **输出传递**：`outputs={"var": "extra:key"}` 或 `"secret:key"`；
  `secret:` 进入脱敏存储，`extra:` 进入普通事实；
- **状态聚合**：`_aggregate_status()` 按关键节点成败得出四态结论；
- **超时**：`step_timeout`（默认 30s）。

### 3. 三条内置链

| 链名 | 步骤 | 版本边界 |
|------|------|----------|
| `ruoyi_sql_to_rce` | SQL 注入提库名（abort）→ 文件读取配置（continue）→ 定时任务 RCE 验证（continue） | `>=4.0,<4.6.2` |
| `ruoyi_defaultpw_to_webshell` | 默认口令登录（abort）→ 文件上传探针验证（continue） | 全版本（口令未改） |
| `ruoyi_nacos_to_dbcreds` | Nacos 未授权（abort）→ 配置提取与数据库凭证（continue） | 全版本（Nacos 无认证） |

```mermaid
flowchart LR
    subgraph SQL["ruoyi_sql_to_rce"]
        S1["SQL 注入提库名"] --> S2["文件读取配置"]
        S2 --> S3["定时任务 RCE 验证"]
    end

    subgraph PW["ruoyi_defaultpw_to_webshell"]
        P1["默认口令登录"] --> P2["文件上传探针验证"]
    end

    subgraph NACOS["ruoyi_nacos_to_dbcreds"]
        N1["Nacos 未授权"] --> N2["配置提取 / 数据库凭证"]
    end
```

安全约束：文件上传链只上传探针，不投递真实 webshell；Spring4Shell 真实利用需显式 `--exploit`，
且仅允许回环/内网目标。

### 链执行时序

```mermaid
sequenceDiagram
    autonumber
    participant CLI as cli/chain_runner
    participant REG as chains.registry
    participant CE as ChainEngine
    participant CTX as ChainContext
    participant P as 步骤插件
    participant S as SessionManager

    CLI->>REG: get_chain(name)
    REG-->>CLI: ChainDef
    CLI->>CE: execute(chain, target, session)
    CE->>CE: validate() + 拓扑排序
    CE->>CTX: 初始化 facts / secrets
    loop 按拓扑顺序
        CE->>CE: 检查依赖与 condition
        CE->>P: verify(target, auth_session)
        P->>S: HTTP 请求
        S-->>P: Response
        P-->>CE: ScanResult
        CE->>CTX: 写入 outputs（extra / secret）
        alt on_fail=abort 且步骤失败
            CE-->>CLI: 中止并聚合结果
        else on_fail=fallback
            CE->>P: 执行 fallback_steps
        end
    end
    CE->>CE: _aggregate_status()<br/>CONFIRMED / PARTIAL / BLOCKED / UNKNOWN
    CE-->>CLI: ChainResult
    CLI-->>CLI: ChainResult → ScanResult
```

### 4. 注册表（`chains/registry.py`）

```python
_CHAIN_REGISTRY = {
    "ruoyi_sql_to_rce": ("chains.ruoyi_sql_to_rce", "CHAIN"),
    ...
}
```

- `list_chains()`：列表以 `_CHAIN_REGISTRY` 为唯一权威来源；
- `get_chain(name)`：惰性导入模块并取 `CHAIN` 变量；
- `register_chain(name, module_path, var_name="CHAIN")`：第三方扩展。

CLI：`--chain <name>` / `--chain-list`；执行入口 `cli/chain_runner.py::run_chain_mode()`。

---

## 五、插件开发流程

```bash
# 1. 生成骨架
python main.py --plugin-init my_poc --framework ruoyi

# 2. 实现 verify()（三态）
# 3. 校验文件完整性
python main.py --plugin-check plugins/ruoyi/my_poc.py

# 4. 在包 __init__.py 登记 plugin_list
# 5. 本地靶场验证
python main.py -p http://127.0.0.1:8080/ --plugin-path plugins/ruoyi/my_poc.py

# 6. 导出模板仓库并签名
python main.py --plugin-export ./templates
python main.py --plugin-manifest ./templates
```

相关实现：`lib/plugin_sdk.py`（模板生成/校验/文档）、`lib/plugin_repo.py`
（导出、Ed25519 manifest、远程安装与验签）。

---

## 六、`data/` 数据文件

| 文件 | 用途 |
|------|------|
| `ruoyi.txt` | 若依路径字典（保留 `%20` 前缀） |
| `password.txt` | 完整口令字典 |
| `pass_top100.txt` / `pass_top1000.txt` | 分级口令字典（默认 top100） |
| `component_cve_map.json` | 20 个 Java 组件版本 → CVE 映射 |
| `cve_offline.json` | 离线 CVE 库（内网模式） |
| `verdict_experiment_gt.json` | 三态对照实验 Ground Truth |
| `tasks.db` / `scan_cache.db` | 任务持久化与扫描缓存（运行期生成） |

`config/settings.py::_dict_path()` 优先 `data/`，回退项目根。
