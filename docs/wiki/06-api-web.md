# 06 · API 服务

> 回答：`--serve` 启动的服务由哪些部分组成？鉴权如何分级？REST/WebSocket 契约是什么？
> 持久化与定时扫描如何工作？

---

## 一、启动方式

```bash
python main.py --serve --host 127.0.0.1 --port 8000
python main.py --serve --host 0.0.0.0 --port 8000 --api-key key1:admin,key2:scan,key3:read
```

- 默认仅绑定 `127.0.0.1`（安全默认）；
- 交互文档 `/docs`，ReDoc `/redoc`；
- `cli/serve_runner.py::run_serve_mode()` 负责参数校验、静默输出、启动 uvicorn；
- `--schedule` 与 `--schedule-target` 必须成对出现，否则直接报错返回。

---

## 二、应用工厂与生命周期

`api/app.py::create_app(api_key, cors_origins, db_path, schedule_expr, schedule_target)`

### 组件装配

| 组件 | 说明 |
|------|------|
| `Storage` | SQLite 持久化（默认 `data/tasks.db`） |
| `TaskRegistry` | 内存任务表 + 事件历史 + 订阅队列 |
| `ScanOrchestrator(registry=...)` | 异步任务执行 |
| `ScanScheduler` | 可选，导入失败降级为无调度 |
| `ApiKeyMiddleware` | 鉴权 |
| `CORSMiddleware` | 默认仅 localhost，`allow_credentials=False` |
| 路由 | `scan/report/plugin/plan/system/metrics`，统一前缀 `/api` |
| WebSocket | `/ws/scan/{task_id}` |

全部挂到 `app.state`，路由通过 `api/deps.py` 的 `get_registry/get_storage/get_orchestrator` 获取。

### `lifespan`

```text
startup:
  registry.bind_loop(asyncio loop)
  registry.restore_from_storage(storage)
  scheduler.start()
shutdown:
  scheduler.shutdown()
  registry.unbind_loop()
  orchestrator.shutdown()
```

`bind_loop()` 是跨线程推送的关键：扫描在工作线程执行，事件需回到 asyncio loop 才能发给 WS。

---

### 服务启动与任务时序

```mermaid
sequenceDiagram
    autonumber
    participant C as 客户端
    participant APP as FastAPI app
    participant MW as ApiKeyMiddleware
    participant RT as routes/scan
    participant O as ScanOrchestrator
    participant REG as TaskRegistry
    participant WS as ws/handler
    participant ST as Storage

    Note over APP: lifespan: registry.bind_loop()<br/>restore_from_storage() / scheduler.start()
    C->>APP: POST /api/scan（X-API-Key）
    APP->>MW: 鉴权 / scope 校验
    MW-->>APP: 通过（scan/admin）
    APP->>RT: create_scan(ScanCreateRequest)
    RT->>O: submit(req)
    O->>REG: 创建 TaskRecord
    O-->>RT: task_id
    RT-->>C: 202 {task_id}

    C->>WS: WS /ws/scan/{task_id}
    WS->>MW: 子协议鉴权
    WS->>REG: subscribe() + 补播历史
    loop 扫描进行中
        O->>REG: notify(type, payload)
        REG-->>WS: 事件队列
        WS-->>C: {"type":..., "data":...}
    end
    O->>ST: 增量落盘结果 + 任务状态
    O->>REG: notify("complete")
    WS-->>C: complete → connection_closed
```

## 三、鉴权与权限分级

`api/auth.py::ApiKeyMiddleware`

### 规则

| 配置 | 行为 |
|------|------|
| `api_key` 为空 | 仅允许 `127.0.0.1` / `localhost` |
| `api_key` 非空 | 仅接受 `X-API-Key` 头（禁止 `?api_key=`） |
| 多 Key | `key1:admin,key2:scan,key3:read` |
| 无 scope 后缀 | 视为 `admin` |
| 非法 scope | 降级为 `read`（fail-closed） |
| 比较方式 | `hmac.compare_digest`，遍历全部 key 不提前返回 |

### 权限等级

`_SCOPE_LEVEL`：`read < scan < admin`。

| 请求类型 | 最小权限 |
|----------|----------|
| `GET`（默认） | `read` |
| `POST/PUT/PATCH/DELETE` | `scan` |
| `/api/schedule`、`/api/plugins` 等管理路径 | `admin` |

```mermaid
flowchart TD
    A["请求进入"] --> B{"公共路径?<br/>/docs /redoc /openapi.json<br/>/api/system/health"}
    B -->|是| Z["放行"]
    B -->|否| C{"配置了 api_key?"}
    C -->|否| D{"来源是 127.0.0.1 / localhost?"}
    D -->|是| Z
    D -->|否| E["401 拒绝"]
    C -->|是| F{"X-API-Key 命中?"}
    F -->|否| E
    F -->|是| G["解析 scope"]
    G --> H{"scope 合法?"}
    H -->|否| I["降级为 read（fail-closed）"]
    H -->|是| J["保留 scope"]
    I --> K{"所需等级?"}
    J --> K
    K -->|GET| L["read"]
    K -->|写操作| M["scan"]
    K -->|/api/schedule /api/plugins| N["admin"]
    L & M & N --> O{"等级足够?"}
    O -->|是| Z
    O -->|否| P["403 拒绝"]
```

公共路径（`/docs`、`/redoc`、`/openapi.json`、`/api/system/health` 等）免鉴权。
路径匹配要求边界（`path == prefix` 或 `path.startswith(prefix + "/")`），
避免 `/api/pluginx` 被误判为 `/api/plugins`。

### WebSocket 鉴权

`api/ws/handler.py::_ws_auth_error()`：

- 有 Key 模式需在子协议中携带 `['ruoyi-scan-api-key', key]`；
- 未通过以 `1008 Policy Violation` 拒绝；
- 无 Key 模式仅允许本机连接。

---

## 四、REST 端点

统一前缀 `/api`。

### 系统 `api/routes/system.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/system/health` | 健康检查（免鉴权） |
| GET | `/api/system/version` | 版本信息 |
| GET | `/api/system/fingerprint?target=` | 在线指纹探测 |
| GET | `/api/system/probe?target=` | 目标可达性预检 |

### 扫描 `api/routes/scan.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/scan` | 提交扫描任务，返回 `task_id` |
| GET | `/api/scan` | 列出任务 |
| GET | `/api/scan/{task_id}` | 任务状态（`ScanTaskDTO`） |
| DELETE | `/api/scan/{task_id}` | 取消任务 |
| GET | `/api/scan/{task_id}/results` | 结果列表 |

`POST /api/scan` 请求体 `ScanCreateRequest` 的关键字段：
`target`、`mode`、`cms`、`threads`、`rate`、`timeout`、`report_format`、
`pass_level`、`portscan`、`components`、`oast`，
以及 v2.1 起的四组「带条件重扫」参数（与 `ScanRequest` 对齐）：

| 字段 | 含义 | 落地方式 |
|---|---|---|
| `auth_login` | 高权账号 `user:pass` | 编排器在**扫描线程内**登录（不阻塞 HTTP 路由），凭据不落盘、不进报告与任务快照 |
| `auth_cookie` | Cookie 串 `k=v; k2=v2` | 直接注入会话；与 `auth_login` 同给时 Cookie 优先 |
| `surface_account` | 低权账号 `user:pass`（可多次） | 越权类插件做对照，缺省时这些插件返回 UNKNOWN |
| `time_budget` | 单目标时间预算秒（0 = 不限） | 引擎截止点；超预算的插件判 `budget_exceeded` |

### 定时扫描 `schedule_router`

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/schedule` | 列出定时任务 |
| POST | `/api/schedule` | 创建（cron 5 段或 `every:<秒>`） |
| DELETE | `/api/schedule/{job_id}` | 删除 |
| DELETE | `/api/schedule?job_id=` | 删除（查询参数形式） |
| POST | `/api/schedule/resume` | 恢复暂停任务 |

### 报告 `api/routes/report.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/report/{task_id}` | 报告元数据 |
| GET | `/api/report/{task_id}/html` | HTML 下载 |
| GET | `/api/report/{task_id}/json` | JSON 下载 |
| GET | `/api/report/{task_id}/csv` | CSV 下载 |
| GET | `/api/report/{task_id}/pdf` | PDF 下载 |
| GET | `/api/report/{task_id}/docx` | Word 下载 |
| GET | `/api/report/{task_id}/xlsx` | Excel 下载 |
| POST | `/api/report/{task_id}/rebuild` | 用持久化结果重建报告 |

### 插件 `api/routes/plugin.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/plugins` | 全部插件元数据 |
| GET | `/api/plugins/{name}` | 单个插件 |

### 复扫规划 `api/routes/plan.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/plan/rescan` | 对已有任务或报告生成 UNKNOWN 复扫计划并落库 |
| GET | `/api/plan/rescan/{task_id}` | 读取已落库的复扫计划 |
| GET | `/api/plan/rescan?task_id=…&source=…` | 按来源读取（报告来源无 task_id 时用 source） |

层次：路由层只做「取来源 → 交给规划器 → 落库 → 返回」，排序逻辑全部来自
`lib/rescan_planner.py`（确定性规则），AI 说明来自 `lib/ai_planner.py`（可选）。

- 默认 `with_ai=false`：不加载任何 AI 模块、0 次模型调用（零配置等价）。
- `with_ai=true` 但 AI 未启用/未配置/失败：仍返回同一份确定性计划，AI 状态写在 `ai` 字段。
- 落库：确定性计划 → `rescan_plans` 表；AI 说明 → 既有 `ai_analyses` 侧车表（`feature=rescan_plan`）。
- 边界：只出计划，不发起扫描，不自动添加凭据或绕过参数。
- 验证：`python scripts/check_rescan_plan_e2e.py`（真实 uvicorn + 真实 SQLite，走
  生成 → 落库 → 读回）；加 `--report <报告.json>` 可再验一遍报告来源路径。

### 指标 `api/metrics.py`

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/system/metrics` | Prometheus 文本格式 |

指标包含任务数、结果三态统计等，供 `monitoring/` 的 Prometheus 抓取。

---

## 五、WebSocket 协议

端点：`/ws/scan/{task_id}`

### 连接流程

1. 鉴权（失败 `1008`）；
2. 校验任务存在（否则发 `error` 后 `1008`）；
3. **先订阅，再补播历史**（避免窗口内事件丢失）；
4. 历史事件逐条发送（按对象身份去重）；
5. 任务已结束 → 发 `connection_closed` 后 `1000` 关闭；
6. 否则进入实时推送循环，30s 心跳 `ping`。

### 消息形状

```json
{"type": "result", "data": {...}, "task_id": "abc123"}
```

主要 `type`：

`status`、`preflight`、`portscan`、`recon`、`surface`、`auth`、`oast`、`blocked`、
`auth_wall`、`fingerprint`、`waf`、`component`、`waf_bypass`、`basepath`、`login_page`、
`category_start`、`result`、`progress`、`plugin_metric`、`*_downgrade`、`attribution`、
`report`、`complete`、`error`、`ping`、`connection_closed`。

事件来源是 `ScanOrchestrator._emit()`：同一份 payload 既驱动 CLI 彩色输出，也驱动 WS。

---

## 六、持久化

`core/storage.py::Storage`（SQLite）：

| 表/能力 | 说明 |
|---------|------|
| 任务 | `save_task` / `get_task` / `list_tasks` / `delete_task` |
| 事件 | `save_event` / `get_events`（支持 canonical 过滤） |
| 结果 | `save_results` / `get_results` |
| 复扫计划 | `save_rescan_plan` / `get_rescan_plan` / `list_rescan_plans`（v2.8 新增） |
| 定时任务 | `save_schedule` / `list_schedules` / `get_schedule` |
| 清理 | `cleanup_expired` / `count_tasks` |

`TaskRegistry.restore_from_storage()` 在启动时恢复历史任务；
扫描过程中每 25 条结果增量落盘，进程异常退出也能保住大部分证据。

---

## 七、定时扫描

`lib/scheduler.py::ScanScheduler`

- `parse_schedule_expr()`：cron 5 段式或 `every:<秒>`；
- 未安装 `apscheduler` 时降级为每 5 分钟，并在 API/UI 显式提示；
- 通过 `orchestrator.is_task_active()` 防任务堆积；
- 定时任务持久化在 SQLite，启动时恢复。

---

## 八、调用示例

```bash
# 提交扫描
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -H "X-API-Key: key2" \
  -d '{"target":"http://target:8080/","mode":"u","report_format":"all"}'

# 查询状态
curl -H "X-API-Key: key3" http://127.0.0.1:8000/api/scan/<task_id>

# 下载 HTML 报告
curl -H "X-API-Key: key3" -o report.html \
  http://127.0.0.1:8000/api/report/<task_id>/html
```

```javascript
const ws = new WebSocket(
  `ws://127.0.0.1:8000/ws/scan/${taskId}`,
  ['ruoyi-scan-api-key', apiKey],
);
ws.onmessage = (e) => console.log(JSON.parse(e.data));
```

---

## 九、开发注意

- 新增路由必须挂在 `create_app()` 中，并确认所需 scope（`read/scan/admin`）；
- 路由内不要直接构造 `ScanOrchestrator`，统一从 `app.state` / `Depends` 获取；
- 事件 payload 形状由 `ScanOrchestrator._emit()` 决定，API 层不要二次加工状态字段；
- `TaskRegistry.notify()` 必须保持“先订阅后补播”的顺序语义，否则 WS 会漏事件；
- 可选依赖（`fastapi`/`uvicorn`/`apscheduler`）缺失时必须给出可读提示，不能抛裸 ImportError。
