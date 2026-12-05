# 02 · 入口与 CLI

> 回答：命令行参数如何解析、如何合并配置与模板、如何分发到执行器，以及各模式实际做什么。

---

## 一、入口 `main.py`

`main.py` 只做四件事，业务编排已下沉到 `cli/runner.py` 与 `core/orchestrator.py`。

### 1. 启动前置：命名空间冲突检测

`main.py` 在**任何项目内部导入之前**，按文件路径独立加载 `lib/namespace_guard.py` 并调用
`check_early()`。原因是本项目非 src-layout，安装后 `core/common/lib/cli` 都是顶层包；
若用户项目存在同名包且排在 `sys.path` 前面，内部 `from core.http import ...` 会导入到用户模块。
检测失败绝不阻断 CLI（`except Exception: pass`）。

### 启动时序

```mermaid
sequenceDiagram
    autonumber
    participant U as 用户
    participant M as main.py
    participant G as namespace_guard
    participant P as argparse
    participant C as config_loader
    participant T as scan_profiles
    participant D as cli.dispatcher
    participant R as cli.runner

    U->>M: python main.py -u http://target
    M->>G: check_early()
    G-->>M: 冲突则告警（不阻断）
    M->>P: parse_args(argv)
    P-->>M: Namespace
    M->>C: explicit_keys_from_argv(argv)
    C-->>M: 用户显式参数集合
    M->>C: 加载 YAML（--config）
    C-->>M: 回填 mode / target
    M->>T: apply_template(--template)
    T-->>M: 覆盖默认参数与插件过滤
    M->>M: has_mode 校验
    alt 无任何模式
        M-->>U: 打印帮助
    else 有模式
        M->>D: dispatch(args)
        D->>R: run_mode / run_mode_batch
        R-->>U: 扫描结果 + 报告
    end
```

### 2. `build_parser()`

- 禁用 argparse 内置 `-h`，自建 `-h/--help`（`store_true`），帮助文本由 action 元数据派生，
  避免手写帮助表与真实参数漂移（`print_help()` → `_print_grouped_options()`）。
- `-u/-m/-p/-l` 使用 `nargs="?"` + `const="__flag__"`：
  - `-p http://x` → 携带目标；
  - `-f targets.txt -p` → 仅作为模式开关。
- `--cms` 与 `--framework/--category` 的 choices 来自 `core.loader.known_categories()`，
  新增插件包后无需改 `main.py`。

参数分组（与 `build_parser()` 一致）：

| 分组 | 代表参数 |
|------|----------|
| 核心参数（向后兼容） | `-h` `-u` `-m` `-p` `-l` `-f` |
| 通用参数 | `--proxy` `--threads` `--rate` `--rate-scope` `--timeout` `--time-budget` `--cms` `--pass-level` |
| 扫描模式 | `--portscan` `--passive` `--components` `--nuclei*` `--base-path` `--redis-port` |
| 报告 | `--report` `--report-format` `--report-template` `--remediation` `--no-dedup` |
| 利用链 | `--chain` `--chain-list` `--exploit` |
| WAF | `--bypass-waf` `--adversarial-transport` |
| Web API | `--serve` `--host` `--port` `--api-key` `--cors-origins` `--db-path` |
| 定时扫描 | `--schedule` `--schedule-target` |
| 信息收集 | `--crawl*` `--subdomain` `--js-extract` |
| 模板/配置 | `--template` `--template-list` `--config` |
| 差异/通知 | `--diff` `--diff-only` `--save-baseline` `--notify` |
| 认证 | `--auth` `--auth-file` `--auth-login` |
| 插件 SDK/仓库 | `--plugin-init/check/list/path/export/manifest/update` `--framework` |
| 在线更新 | `--check-update` `--self-update` `--update-url` |
| AI | `--ai` `--ai-validate` `--ai-triage` `--ai-report` `--ai-api-key` `--ai-model` |
| CI/CD | `--ci` `--severity-threshold` `--ci-init` |
| 知识库 | `--wiki` `--wiki-output` |
| OAST | `--oast*` |
| 业务逻辑/认证后扫描 | `--logic-scan*` `--auth-surface*` |
| CVE/SIEM/异步/分布式 | `--cve-*` `--siem-*` `--async*` `--distributed*` |

### 3. 配置与模板合并（顺序敏感）

```text
parse_args
  → explicit_keys_from_argv(argv)        # 记录用户显式指定的 dest
  → setup_logging(--debug)
  → settings.VERIFY_TLS（--verify-tls）
  → 加载 YAML（--config）
       · CLI 未指定模式时，用 YAML 的 mode/target 回填
  → 应用扫描模板（--template）
  → 应用 --redis-port（必须在配置/模板之后）
  → has_mode 校验
  → cli.dispatcher.dispatch(args)
```

`explicit_keys_from_argv()` 的存在原因：不能在合并层自己扫 `sys.argv`，
否则 pytest 等宿主注入的 `--timeout=30` 会被误认为用户显式参数，导致配置值失效。

### 4. `main()` 的模式判定

`has_mode` 覆盖：`u/m/p/l/file/passive/chain/chain_list/serve/template_list/diff_only/
plugin_*/ai/ai_validate/ai_triage/ci_init/wiki/oast_server/check_update/self_update/
cve_sync/cve_id/cve_offline/remediation/distributed/nuclei_validate`。

未指定任何模式或显式 `-h` → 打印帮助并返回。

---

## 二、`cli/` 控制层

| 模块 | 职责 | 关键函数 |
|------|------|----------|
| `dispatcher.py` | 按优先级分发模式 | `dispatch(args)` |
| `runner.py` | 单目标/批量扫描主流程，事件打印，报告后处理 | `run_mode()`、`run_mode_batch()`、`_build_scan_request()`、`final_prompt()` |
| `reporting.py` | CLI 报告生成与后处理（基线、差异、通知、SIEM、CI） | `run_cli_report()` |
| `preflight.py` | 扫描前可达性预检 | `preflight_target()` |
| `chain_runner.py` | 利用链执行 | `run_chain_mode()` |
| `serve_runner.py` | Web API 启动 | `run_serve_mode()` |
| `passive_runner.py` | 被动代理模式 | `run_passive_mode()` |
| `distributed_runner.py` | 分布式 master/worker/standalone | `run_distributed_mode()` |
| `plugin_runner.py` | 插件 SDK 与模板仓库 | `run_plugin_*_mode()` |
| `tool_runner.py` | 模板列表、差异、更新、CI 配置、知识库、nuclei 校验 | `run_template_list_mode()` 等 |

### 分发优先级（`dispatch()`）

```text
纯工具模式
  diff-only → template-list → plugin-init → plugin-check → plugin-list
  → ci-init → wiki → oast-server → cve-* → nuclei-validate
  → check-update/self-update → plugin-export/manifest/update
  → ai-validate <path> → ai-triage 参数校验 → remediation 参数校验 → ai

服务/独立进程模式
  serve → chain-list/--chain list → chain → passive

分布式（必须先于标准扫描）
  distributed

标准扫描
  -f + 模式开关 → run_mode_batch
  单目标        → preflight_target → run_mode
  只有裸开关    → 参数错误（exit 2）
```

```mermaid
flowchart TD
    A["dispatch(args)"] --> B["纯工具模式"]
    B --> B1["diff-only / template-list / plugin-*"]
    B1 --> B2["ci-init / wiki / oast-server"]
    B2 --> B3["cve-* / nuclei-validate"]
    B3 --> B4["check-update / self-update"]
    B4 --> B5["ai-validate / ai-triage / remediation / ai"]

    A --> C["服务与独立进程"]
    C --> C1["serve"]
    C --> C2["chain-list / chain"]
    C --> C3["passive"]

    A --> D["分布式（必须先于标准扫描）"]
    D --> D1["--distributed<br/>master / worker / standalone"]

    A --> E["标准扫描"]
    E --> E1{"-f 且带模式开关?"}
    E1 -->|是| E2["run_mode_batch"]
    E1 -->|否| E3{"有单目标?"}
    E3 -->|是| E4["preflight_target → run_mode"]
    E3 -->|否| E5["参数错误 exit 2"]
```

关键约束：

- `--distributed` 必须排在标准扫描之前，否则 master/standalone 会被当成单机批量扫描；
- `-f` 必须配合 `-u/-m/-p/-l` 之一，否则 exit 2；
- 裸 `-p` 没有目标时 exit 2，而不是静默退出 0；
- 目标未带协议时在分发层补 `http://`（`core.http.ensure_scheme`），
  否则 requests 抛 `InvalidSchema`，插件可能把异常写成 SAFE。

---

## 三、扫描模式语义

| 模式 | 执行内容 | 典型用途 |
|------|----------|----------|
| `-p` | 仅 `vuln` 类插件 | 已知目标快速确认漏洞 |
| `-m` | 目录扫描（recon） | 资产/路径枚举 |
| `-l` | 口令爆破（brute） | Druid/后台默认口令 |
| `-u` | recon → vuln → brute 全流程 | 全面评估 |
| `-f` | 批量目标，需配合模式开关 | 多站点巡检 |

`_build_scan_request()` 把 CLI `Namespace` 翻译为 `ScanRequest`：

- 认证三来源合并（`--auth` / `--auth-file` / `--auth-login`），得出 `auth_status`
  （`ok` / `failed` / `mfa_required` / `not_attempted`）；
- `report_dir=""`：CLI 自行处理报告与后处理，编排器不重复出报告；
- 字典级别、代理池、OAST、nuclei、侦察、组件检测等参数逐项映射。

### 批量扫描

`run_mode_batch()`：

- 读取目标文件、去重、逐目标调用 `run_mode()`；
- `--async` 时转 `_run_batch_async()`（`ThreadPoolExecutor`，默认 10 workers）；
- 每个目标独立报告（安全文件名），最后生成 `BatchReport` 汇总。

### 认证失败处理

- `auth_status=failed` / `mfa_required`：终端显式警告「需会话插件的结论不可信」；
- 单目标默认以 `EXIT_PARTIAL` 退出，便于 CI 感知覆盖不全；批量由上层统一判定。

---

## 四、预检与退出码

`cli/preflight.py`：

| 常量 | 值 | 含义 |
|------|----|------|
| `EXIT_UNREACHABLE` | 3 | 目标不可达 |
| `EXIT_PARTIAL` | 4 | 认证失败/MFA，扫描覆盖不完整 |
| 参数错误 | 2 | argparse 或分发层参数校验失败 |
| 成功 | 0 | 正常完成 |

`--skip-preflight` 可跳过预检（代理链路等场景）；
`--ci` 模式下退出码由 `lib/ci_runner.get_ci_exit_code()` 按严重度阈值决定。

---

## 五、运行方式与环境变量

```bash
python main.py -h
python main.py -p http://target:8080/
python main.py -u http://target:8080/ --report ./reports --report-format all
python main.py -f targets.txt -p --async --report ./reports
python main.py --serve --host 127.0.0.1 --port 8000 --api-key key1:admin
python main.py --chain ruoyi_sql_to_rce -u http://target:8080/
python main.py --template deep -u http://target:8080/
python main.py --config scan.yaml -u http://target:8080/
```

常用环境变量：

| 变量 | 作用 |
|------|------|
| `RUOYI_SCAN_HOST` | API 默认监听地址 |
| `RUOYI_SCAN_API_KEY` | API Key（`--api-key` 未指定时回退） |
| `RUOYI_SCAN_REPORT_DIR` | 默认报告目录（冻结环境重定向） |
| `RUOYI_SCAN_REDIS_PORT` | Redis 未授权检测端口 |
| `RUOYI_SCAN_LOWPRIV_TARGET` | 越权探测目标用户 ID |
| `RUOYI_AI_API_KEY` | AI 能力的 LLM Key |
| `RUOYI_SCAN_TEST_ALLOW_NETWORK` | 测试允许真实外网（默认跳过） |

---

## 六、CLI 阅读建议

1. 先看 `main.py::build_parser()` 了解参数全集；
2. 再看 `cli/dispatcher.py::dispatch()` 了解模式优先级；
3. 最后看 `cli/runner.py::_build_scan_request()` 与 `run_mode()`，
   理解 CLI 如何把参数交给 `ScanOrchestrator`，以及报告后处理在哪一层完成。
