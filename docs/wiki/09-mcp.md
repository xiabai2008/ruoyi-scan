# 09 · MCP Server

> 把扫描器接给外部 AI 助手（Claude Desktop / Cursor 等）的实现说明。
> 面向维护者：这一章讲「代码怎么分层、边界守在哪、怎么加新工具、怎么取证」。

---

## 一、为什么要分两层

MCP 是一种协议，不是一种业务。真正需要长期稳定的是**工具的行为契约**
（返回什么、拒绝什么、边界在哪），而不是 stdio 上的 JSON-RPC 帧。

所以本仓库把实现拆成两层：

| 层 | 模块 | 职责 | 依赖 |
|---|------|------|------|
| 工具层 | `lib/mcp_tools.py` | 工具表、参数校验、边界规则、取数与裁剪 | `core/`（存储、报告）、`lib/rescan_planner` |
| 传输层 | `lib/mcp_server.py` | MCP 协议适配（握手、tools/list、tools/call、错误封装） | 官方 MCP SDK（**可选依赖**） |
| 装配层 | `cli/mcp_runner.py` | 组装上下文、stdout 隔离、开关与白名单注入 | `core/` |

工具层**不 import 任何 MCP SDK**。这不是洁癖：下一版要做「内置 Agent（自然语言 +
function calling）」时，Agent 要复用的正是工具层——如果工具逻辑焊死在协议层，
内置 Agent 就得重写一遍，两套口径必然漂移。

调用链：

```text
外部助手
   │  JSON-RPC over stdio
   ▼
lib/mcp_server.py          传输层：只做协议适配
   │  call_tool(ctx, name, args)
   ▼
lib/mcp_tools.py           工具层：校验 → 取数 → 裁剪
   │
   ├── core/storage.py     任务 / 结果 / AI 侧车
   ├── core/report.py      报告结论（去重 + 风险分布 + 覆盖度）
   └── lib/rescan_planner.py 复扫计划（确定性排序）
```

---

## 二、工具层契约

### 2.1 工具表

`lib/mcp_tools.py::TOOL_SPECS` 是唯一事实源，每条包含
`name / title / description / input_schema / handler / read_only / requires_scan`。

只读工具（11）：`list_plugins`、`get_capabilities`、`list_tasks`、`list_reports`、
`get_task`、`get_results`、`get_report`、`get_ai_analysis`、`plan_rescan`、
`fingerprint`、`probe`。

主动工具（1）：`submit_scan`（`read_only=False`、`requires_scan=True`）。

默认工具表**不包含**取消工具：`cancel_scan` 是破坏性动作，只在显式开启取消能力
（`--mcp-allow-cancel` / `--agent-allow-cancel`）后随上下文出现在工具清单里。

与仓库规划（WP-G）的差异：① 规划里没有列表类工具，这里按“列出扫描任务与报告”的要求
补了 `list_tasks` / `list_reports`；② 规划里的 `cancel_scan` 现已开放，但**带独立授权
模型**——取消属破坏性动作，不能顺带借用“发起扫描”的白名单开关（见 2.4）。

### 2.2 边界规则（集中在工具层，传输层不得放宽）

| 规则 | 实现 | 为什么 |
|------|------|--------|
| 判定权在引擎 | 报告结论走 `core/report.py::ReportBuilder`；复扫计划走 `lib/rescan_planner.build_rescan_plan` | 助手看到的结论 = 引擎的结论，不存在「MCP 版判定」 |
| 不接收凭据 | `find_credential_keys()` **递归**匹配键名（归一化 + 分段 + 后缀） | `api/routes/plan.py` 的 5 键顶层检查留了缺口（`api_key_env`、嵌套写法会漏），MCP 参数形状不可控，必须更严 |
| 不接受任意文件路径 | 工具 schema 里没有路径类参数；报告只按 `task_id` 取 | 助手不能把服务器变成任意文件读取器 |
| 错误不回显内部细节 | `ToolError(code, message)` 只有一句人话 | SDK 默认会把 `str(e)` 回显给客户端，会漏绝对路径与堆栈 |
| 不提供改写判定的入口 | 没有工具能写 `status` / `severity` / 计划顺序 | 架构红线：判定权在引擎 |

凭据键识别（`lib/mcp_tools.py`）分三层，缺一层就留缺口：

1. **精确匹配**：`apikey` / `token` / `password` / `cookie` / `auth` …（键名归一化后整串相等）；
2. **后缀匹配**：`xxx_apikey` / `myToken` / `user_password`；
3. **分段匹配**：`api_key_env` → `[api, key, env]`，命中 `key` 即判定（这一层专门堵
   `apiKey` / `API-KEY` / `api_key_env` 这些形态）。

### 2.3 参数校验顺序

刻意**先查凭据、再查 schema**：

```text
未知工具 → 凭据检查 → 未知参数 → 缺必填 → 类型/枚举/范围
```

理由：一旦助手塞进 API Key，我们要先拒，且错误文案里只有键名、没有值。

### 2.4 取消扫描的独立授权（cancel_scan）

取消是破坏性动作，因此**不复用**发起扫描的授权：

| 层 | 口径 |
|---|---|
| 独立开关 | `--mcp-allow-cancel` / `--agent-allow-cancel`，**默认关闭**；与 `--mcp-allow-scan` / `--agent-allow-scan` 互不影响（持有发起扫描能力**不等于**持有取消能力，反之亦然） |
| 作用范围 | 只作用于**目标在目标白名单内**的任务（复用 `_target_matches` 的 scheme+host+port+路径前缀口径）；白名单为空则任何取消都被拒 |
| 可见性 | 默认**不进工具表**；开启后才出现在 `tools/list` 里（客户端绕过清单直接调用，处理函数仍会再校验一次） |
| 内置 Agent 侧 | 取消由**用户明示**发起（模型工具集始终只读，提示词注入无法凭空取消任务） |
| 拒绝表现 | 明确错误码 `cancel_disabled` / `cancel_target_not_allowed` / `task_not_found` / `cancel_unavailable`，且**任务状态不变** |

理由：发起扫描与取消扫描是两种不同风险的能力。若共用一个开关，「能发起扫描」就等于
「能取消别处的任务」；若取消不看范围，`task_id` 就成了越权取消的通道。

---

## 三、传输层

### 3.1 为什么用官方 SDK

仓库早期规划（`docs/plan_v2.6_ai/README.md` WP-G）写的是「标准库实现 JSON-RPC over
stdio，零新依赖」。实际落地改用官方 MCP Python SDK，理由：

- 握手、能力协商、工具 schema、分页、错误码都由 SDK 维护，长期成本低于自己维护一遍；
- SDK 作为**可选依赖**引入，核心依赖清单不变（`scripts/check_deps.py` 门禁的核心依赖行
  仍只有 `requests`）；
- 工具层与 SDK 解耦，换传输层或做内置 Agent 都不用重写工具。

代价与对策：SDK 要求 Python ≥ 3.10，而项目运行时支持 3.8/3.9 → 因此 `mcp` extra
**刻意不并入 `all`**（与 `adversarial` 同口径），并在 `requirements.txt` 注明。

### 3.2 stdout 独占（最容易踩的坑）

MCP 的 JSON-RPC 帧走 stdout。**任何一行多余的 print 都会破坏协议流**。因此：

- `cli/mcp_runner.py` 启动服务前把 `sys.stdout` 改指 `sys.stderr`；
- 同时保留原始 stdout 的**二进制缓冲**，交给 `lib/mcp_server.serve_stdio()`，
  由 SDK 侧重新包一层 UTF-8 文本流写出去；
- 保留原始 stdout 对象引用，避免它被 GC 时关掉底层缓冲；
- `lib/output.set_quiet(True)` 静音库内打印。

于是「谁想打印都打不到协议流上」，日志与提示统一走 stderr。

### 3.3 错误封装

SDK 的 `call_tool` 默认捕获所有异常并把 `str(e)` 作为错误内容回显——那会漏绝对路径与
堆栈。因此本项目 `validate_input=False`（不用 SDK 的 schema 校验，改用工具层自己的
校验，顺便让「含凭据」能先于 schema 报错被拦下），并在传输层自己构造
`CallToolResult(isError=True)`。

---

## 四、装配层与开关

`cli/mcp_runner.py` 组装 `ToolContext`：

```python
ToolContext(
    storage=Storage(db_path or DEFAULT_DB_PATH),
    registry=TaskRegistry(storage=storage),
    orchestrator=ScanOrchestrator(registry=registry),
    allow_scan=bool(args.mcp_allow_scan),      # 默认 False
    allow_targets=tuple(args.mcp_allow_target), # 默认空
)
```

`--mcp` 在 `main.py` 里**早于 banner / 能力分级提示 / 扫描参数校验**分流
（否则那些 print 会污染协议流），再交给 `cli/dispatcher.py` 分发到 `run_mcp_mode()`。

`submit_scan` 的放行条件在工具层判定：

```text
allow_scan 为 False                        → scan_disabled（不产生扫描）
目标不在 allow_targets（scheme+host+port） → target_not_allowed（不产生扫描）
否则                                        → 提交，返回 task_id
```

提交后的扫描跑在 **MCP Server 进程内**的后台线程（编排器与 CLI / Web API 同一套）：
客户端断开 → Server 退出 → 扫描随之终止。结果照常落进同一个 SQLite，之后仍可用
`get_task` / `get_results` 读。需要长跑 / 无人值守请用 CLI 或 Web API。

---

## 五、测试与取证

| 层 | 文件 | 覆盖 |
|---|------|------|
| 工具层单测 | `tests/test_mcp_tools.py` | 凭据拒绝（递归/变体/嵌套）、参数校验、**与引擎逐项一致**、主动工具三种分支、错误不含路径与堆栈 |
| 传输层单测 | `tests/test_mcp_server.py` | 真实 MCP 客户端会话（内存通道）：握手、tools/list、只读工具、凭据被拒、默认关闭被拒 |
| 端到端 | `scripts/check_mcp_e2e.py` | 真实 MCP 客户端 → **真实 stdio 子进程** → 真实 SQLite：握手、列工具、逐个调只读工具、与引擎对拍、两种拒绝路径（均断言「不产生扫描」）、白名单内提交成功 |
| CI | `.github/workflows/ci.yml` → `mcp-e2e` job | 上面的端到端脚本 + 两个单测文件 |

能力分级（`config/capability_levels.py` 是 SSOT）：

| 能力 | 级别 | 依据 |
|------|------|------|
| `mcp-server-readonly` | 已验证 | CI `MCP E2E Gate`：真实客户端 + 真实协议交互，结论与引擎逐项一致 |
| `mcp-scan-tool` | 实验性 | 单测 + 两种拒绝路径；**写路径（真正发起扫描）暂无端到端证据** |

---

## 六、给下一个人的注意事项

1. **加工具只改 `lib/mcp_tools.py`**：写 handler、加 `ToolSpec`、补 schema；传输层不用动。
2. **工具结论必须来自引擎**：不要在工具层里自己算风险分布、排序或判定。
3. **别在工具层回显路径**：报告按 `task_id` 取；错误只给一句人话。
4. **别把凭据放进任何 schema**：新增参数前先想「助手会不会塞进来一个 Key」。
5. **新工具要同步能力分级**：`config/capability_levels.py` 是 SSOT，改完跑
   `python scripts/export_capability_levels.py` 重新生成 docs 与桌面端数据。
6. **改完跑门禁**：`python scripts/check_mcp_e2e.py`、`python scripts/check_deps.py`、
   `python scripts/export_capability_levels.py --check`。

