# API 使用指南

RuoYi-Scan 提供 RESTful API 和 WebSocket 实时事件推送，支持远程发起扫描、查询结果、下载报告。

## 快速开始

### 启动 API 服务

```bash
# 方式一：直接运行
python -m api.app --host 0.0.0.0 --port 8000

# 方式二：通过 CLI
python main.py serve --port 8000
```

### 交互式文档

启动后访问 FastAPI 自动生成的交互式文档：

- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`
- **OpenAPI JSON**: `http://localhost:8000/openapi.json`

### 导出 OpenAPI 规范

```bash
python scripts/export_openapi.py --output docs/openapi.json
```

导出的 `docs/openapi.json` 可导入 Postman、Insomnia、Apifox 等工具。

## 端点总览

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/scan` | 提交扫描任务 |
| POST | `/api/plan/rescan` | 生成 UNKNOWN 复扫计划（确定性排序，AI 说明可选） |
| GET | `/api/plan/rescan/{task_id}` | 读取已落库的复扫计划 |
| GET | `/api/scan` | 列出所有任务 |
| GET | `/api/scan/{task_id}` | 查询任务状态 |
| GET | `/api/scan/{task_id}/results` | 获取扫描结果 |
| DELETE | `/api/scan/{task_id}` | 取消/删除任务 |
| GET | `/api/scan/{task_id}/report` | 下载报告 |
| GET | `/api/scan/{task_id}/report/metadata` | 报告元数据 |
| GET | `/api/plugins` | 列出所有插件 |
| GET | `/api/plugins/{name}` | 查询插件详情 |
| GET | `/api/system/info` | 系统信息 |
| GET | `/api/system/health` | 健康检查 |
| GET | `/api/metrics` | Prometheus 指标 |
| WS | `/ws/scan/{task_id}` | 实时事件订阅 |

## 核心接口详解

### 1. 提交扫描任务

```
POST /api/scan
```

**请求体**（`ScanRequestDTO`）：

```json
{
  "target": "http://example.com/",
  "mode": "u",
  "cms": "",
  "threads": 1,
  "rate": 0,
  "proxy": "",
  "timeout": 10,
  "debug": false,
  "report_format": "html",
  "no_dedup": false,
  "pass_level": "full",
  "portscan": false,
  "ports": "",
  "bypass_waf": "auto",
  "crawl": false,
  "crawl_depth": 2,
  "crawl_max_pages": 50,
  "subdomain": false,
  "js_extract": false,
  "template": "",
  "auth": null,
  "oast": false,
  "oast_host": "127.0.0.1",
  "oast_bind": "",
  "oast_port": 0,
  "oast_tcp_port": 0,
  "oast_timeout": 8.0
}
```

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| target | string | (必填) | 目标 URL |
| mode | string | "u" | 扫描模式：u=综合 / m=目录 / p=漏洞 / l=爆破 |
| cms | string | "" | 手动指定 CMS（空=自动指纹识别） |
| threads | int | 1 | 并发线程数 |
| rate | int | 0 | 限速（请求/秒，0=不限） |
| proxy | string | "" | HTTP 代理地址 |
| timeout | int | 10 | 请求超时秒数 |
| report_format | string | "html" | 报告格式：html/json/csv/pdf/docx/xlsx/sarif/all |
| portscan | bool | false | 是否启用端口扫描 |
| ports | string | "" | 自定义端口（逗号分隔） |
| bypass_waf | string | "auto" | WAF 绕过：auto/on/off |
| crawl | bool | false | 主动爬虫 |
| subdomain | bool | false | 子域名枚举 |
| js_extract | bool | false | JS 端点提取 |
| template | string | "" | 扫描模板：quick/deep/compliance/dengbao |
| auth | object | null | 认证配置 |
| oast | bool | false | 启用 OAST 带外验证（Log4j/盲 SSRF/盲 XXE） |
| oast_host | string | "127.0.0.1" | 目标可达的回调地址 |
| oast_bind | string | "" | 回调监听地址（默认同 oast_host；远程常填 0.0.0.0） |
| oast_port | int | 0 | 回调 HTTP 端口（0=自动） |
| oast_tcp_port | int | 0 | Log4j JNDI TCP 回调端口（0=自动） |
| oast_timeout | float | 8.0 | 单次回调等待秒数 |

**auth 对象结构**：

```json
{
  "cookies": {"session": "abc123"},
  "headers": {"Authorization": "Bearer token"},
  "type": "session"
}
```

**响应**（`ScanResponseDTO`）：

```json
{
  "task_id": "a1b2c3d4e5f6",
  "status": "pending",
  "target": "http://example.com/",
  "created_at": 1721480000.0
}
```

**示例**：

```bash
# 基础扫描
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "http://192.168.1.100:8080/", "mode": "u"}'

# 带认证的深度扫描
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://192.168.1.100:8080/",
    "mode": "p",
    "auth": {"cookies": {"session": "admin_token"}},
    "template": "deep"
  }'
```

### 2. 查询任务状态

```
GET /api/scan/{task_id}
```

**响应**：

```json
{
  "task_id": "a1b2c3d4e5f6",
  "status": "done",
  "target": "http://example.com/",
  "mode": "u",
  "started_at": 1721480000.0,
  "finished_at": 1721480030.0,
  "duration": 30.5,
  "request_count": 152,
  "plugin_metrics": [{"plugin": "目录扫描", "duration_ms": 860.0, "requests": 697}],
  "result_count": 18,
  "confirmed_count": 5,
  "error": "",
  "fingerprint": {
    "cms": "ruoyi",
    "confidence": 0.95,
    "matched": ["login_page"]
  },
  "waf": null,
  "report_paths": ["/data/reports/a1b2c3d4e5f6/report.html"]
}
```

任务状态流转：`pending` → `running` → `done` / `failed`

### 3. 获取扫描结果

```
GET /api/scan/{task_id}/results
```

**响应**（`ScanResultDTO` 列表）：

```json
[
  {
    "kind": "vuln",
    "name": "SQL注入-角色列表",
    "severity": "high",
    "status": "CONFIRMED",
    "url": "http://example.com/system/role/list",
    "evidence": "Boolean-based blind SQL injection detected",
    "cve": "CVE-2023-XXXX",
    "timestamp": 1721480010.0
  }
]
```

三种状态：
- `CONFIRMED` — 确认存在漏洞
- `SAFE` — 确认不存在漏洞
- `UNKNOWN` — 无法判定

### 4. 下载报告

```
GET /api/scan/{task_id}/report?format=html
```

| 参数 | 说明 |
|------|------|
| format | 报告格式：html/json/csv/pdf/docx/xlsx/sarif |

返回对应格式的文件流。先通过 `GET /api/scan/{task_id}/report/metadata` 查询可用格式。

### 5. WebSocket 实时事件

```
WS /ws/scan/{task_id}
```

连接后自动补播历史事件，然后实时推送新事件。

> **鉴权说明（第 2 周收口）**：启用 API Key 后，WebSocket 同样需要鉴权。
> 浏览器无法为 WebSocket 设置自定义 Header，密钥通过 `Sec-WebSocket-Protocol` **子协议**传递
> （禁止 `?api_key=` URL 传输）。未启用 API Key 时仅允许本机访问。

**事件类型**：

| 事件 | 说明 |
|------|------|
| `status` | 任务状态变更（pending/running/done/failed） |
| `portscan` | 端口扫描结果 |
| `fingerprint` | 指纹识别结果 |
| `waf` | WAF 探测结果 |
| `waf_bypass` | WAF 绕过模式 |
| `auth` | 认证注入 |
| `template` | 模板过滤 |
| `recon` | 信息收集（子域名/爬虫/JS 提取） |
| `plugins_loaded` | 插件加载完成 |
| `category_start` | 插件分类开始执行 |
| `result` | 单条扫描结果 |
| `complete` | 扫描完成（含统计摘要） |
| `error` | 扫描异常 |

**JavaScript 示例**：

```javascript
// 有 Key 模式：子协议数组第二项为密钥；无 Key 模式仅传 URL
const ws = new WebSocket('ws://localhost:8000/ws/scan/a1b2c3d4e5f6', ['ruoyi-scan-api-key', 'your-secret-key']);
ws.onmessage = (e) => {
    const event = JSON.parse(e.data);
    console.log(`[${event.type}]`, event.data);

    if (event.type === 'result') {
        console.log(`${event.data.name}: ${event.data.status}`);
    }
    if (event.type === 'complete') {
        console.log(`扫描完成，耗时 ${event.data.duration}s`);
        ws.close();
    }
};
```

**Python 示例**：

```python
import websockets
import asyncio
import json

async def listen(task_id):
    # 有 Key 模式：subprotocols 第二项为密钥；无 Key 模式可省略
    uri = f"ws://localhost:8000/ws/scan/{task_id}"
    async with websockets.connect(uri, subprotocols=["ruoyi-scan-api-key", "your-secret-key"]) as ws:
        async for message in ws:
            event = json.loads(message)
            print(f"[{event['type']}] {event.get('data', {})}")
            if event['type'] == 'complete':
                break

asyncio.run(listen("a1b2c3d4e5f6"))
```

### 6. 插件查询

```
GET /api/plugins
GET /api/plugins/{name}
```

返回所有已加载插件的元数据（名称、分类、严重度、CVE、影响版本等）。

### 7. UNKNOWN 复扫计划

```
POST /api/plan/rescan
GET  /api/plan/rescan/{task_id}
GET  /api/plan/rescan?task_id=...&source=...
```

```bash
# 对已有任务生成复扫计划（只读持久化结果，不发起扫描）
curl -X POST http://127.0.0.1:8000/api/plan/rescan \
  -H "Content-Type: application/json" \
  -d '{"task_id": "a1b2c3d4e5f6"}'

# 需要 AI 说明时显式打开（AI 未启用/未配置时仍返回确定性计划）
curl -X POST http://127.0.0.1:8000/api/plan/rescan \
  -H "Content-Type: application/json" \
  -d '{"task_id": "a1b2c3d4e5f6", "with_ai": true}'

# 读回落库计划
curl http://127.0.0.1:8000/api/plan/rescan/a1b2c3d4e5f6
```

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| task_id | string | (二选一) | 已有任务 id（读持久化结果明细） |
| report_path | string | (二选一) | 已有报告 JSON 文件路径（限定在工作目录内，拒绝路径穿越） |
| with_ai | bool | false | 是否请求 AI 说明；默认不触碰 AI 模块（零配置等价、0 次模型调用） |

**返回**（`plan` 为确定性计划，`ai` 为 AI 说明状态）：

```json
{
  "task_id": "a1b2c3d4e5f6",
  "source_kind": "task",
  "plan": {
    "plan_mode": "deterministic",
    "advisory": "确定性规则排序（未调用大模型）",
    "summary": { "unknown_total": 12, "auto": 7, "manual": 3, "not_applicable": 2, "steps": 4 },
    "steps": [
      {
        "priority": 1,
        "step_id": "auth_session",
        "action": "提供高权账号建立会话（登录墙/缺高权会话）",
        "plugins": ["任意文件读取"],
        "expected_gain": 3,
        "preconditions": [
          {
            "kind": "credential",
            "description": "提供高权账号建立会话",
            "flag": "--auth-login user:pass",
            "requires_user_authorization": true
          }
        ],
        "command_hint": "ruoyi-scan --retry-unknown a1b2c3d4e5f6 --plan-step 1 --auth-login user:pass",
        "ai_explanation": ""
      }
    ]
  },
  "ai": { "enabled": false, "status": "disabled", "reason": "not_requested" }
}
```

**边界**：步骤顺序与插件集合只由确定性规划器决定（预期收益降序 → 补齐成本升序）；
AI 只补 `ai_summary` 与每步 `ai_explanation`（标注「仅供参考」），不改变顺序、插件、
参数或预期收益。AI 未启用 / 未配置 / 失败时返回的仍是同一份确定性计划，不报错。
计划只落库、不自动执行，也不自动添加凭据或绕过参数。

## MCP Server（stdio 工具协议）

Web API 之外，扫描器还提供一套 **MCP（Model Context Protocol）** 接口，让 Claude Desktop、
Cursor 等外部 AI 助手把扫描器当工具调用。

- 传输：**本机 stdio**（JSON-RPC over stdio），**不监听任何网络端口**；
- 启动：`python main.py --mcp`（见 [使用说明](usage.md#mcp-server外部-ai-助手接入)）；
- 依赖：官方 MCP Python SDK（可选组件 `pip install "ruoyi-scan[mcp]"`），核心依赖清单不变。

### 与 REST API 的关系

| | Web API | MCP |
|---|---------|-----|
| 传输 | HTTP / WebSocket（默认绑定 127.0.0.1） | stdio（无网络端口） |
| 鉴权 | API Key 分级（read / scan / admin） | 无网络暴露；写操作靠**显式开关 + 目标白名单**收口 |
| 读 | `GET /api/scan/...`、`GET /api/plan/rescan` | `list_tasks` / `list_reports` / `get_task` / `get_results` / `get_report` / `get_ai_analysis` / `plan_rescan` |
| 写 | `POST /api/scan` | `submit_scan`（默认关闭） |
| 存储 | 同一个 SQLite（`--db-path`） | 同一个 SQLite（`--db-path`） |

结论只有一份：MCP 返回的报告结论与复扫计划，和直接调用引擎
（`core/report.py::ReportBuilder`、`lib/rescan_planner.py::build_rescan_plan`）逐项一致。

### 工具清单

只读工具（9 个）：

| 工具 | 参数 | 返回 |
|------|------|------|
| `list_plugins` | 无 | `{packages, categories, plugins[], count}` |
| `get_capabilities` | 无 | `{capabilities[], counts}` |
| `list_tasks` | `limit?` | `{tasks[], count}` |
| `list_reports` | `limit?` | `{reports[], count}` |
| `get_task` | `task_id` | `{task}` |
| `get_results` | `task_id, offset?, limit?` | `{task_id, total, offset, returned, results[]}` |
| `get_report` | `task_id` | `{task_id, report, findings[], finding_count}` |
| `get_ai_analysis` | `task_id, feature?` | `{task_id, status, enabled, reason, model, analysis}` |
| `plan_rescan` | `task_id` | `{task_id, plan, ai}` |

主动工具（1 个，默认关闭）：

| 工具 | 参数 | 说明 |
|------|------|------|
| `submit_scan` | `target`（必填）、`mode?`（u/m/p/l）、`timeout?` | 需服务端同时给出 `--mcp-allow-scan` 与 `--mcp-allow-target` |

> 与仓库规划（`docs/plan_v2.6_ai/README.md` WP-G）的两处差异，都是以用户给的范围为准：
> ① 规划里的只读工具集没有「列表」类工具，这里补上 `list_tasks` / `list_reports`
> （“列出扫描任务与报告”是明确要求）；② 规划里还有 `cancel_scan`（取消扫描），
> 本次**未开放**——取消是破坏性动作，需要独立的授权模型，不能借用“发起扫描”的
> 白名单开关顺带放开。

### 权限收口

| 情况 | 结果 |
|------|------|
| 未加 `--mcp-allow-scan` | `scan_disabled`：明确拒绝，**不产生任何扫描** |
| 加了 `--mcp-allow-scan`，目标不在白名单 | `target_not_allowed`：明确拒绝，**不产生任何扫描** |
| 加了 `--mcp-allow-scan`，目标在白名单 | 提交成功，返回 `task_id`，用 `get_task` / `get_results` 跟进 |

白名单按 **scheme + host + port** 精确匹配（未写端口时按协议默认端口），路径按前缀匹配。
`http://user:pass@host` 这类把凭据塞进 URL 的目标一律判非法。

### 错误码

工具错误一律以 `isError=true` 返回，内容是 `{"error": {"code": ..., "message": ...}}`：

| 错误码 | 含义 |
|--------|------|
| `scan_disabled` | 发起扫描未开启 |
| `target_not_allowed` | 目标不在白名单 |
| `credentials_not_accepted` | 参数里出现凭据字段（只回显键名） |
| `unknown_argument` / `missing_argument` / `invalid_argument` | 参数不合法 |
| `task_not_found` | 任务不存在 |
| `unknown_tool` | 未知工具 |
| `tool_failed` / `internal_error` | 内部错误（细节已隐藏，不回显路径与堆栈） |

### 握手与调用过程

```text
客户端                                  MCP Server（stdio 子进程）
  │                                              │
  │ ── initialize（能力协商）──────────────────▶ │
  │ ◀── serverInfo / protocolVersion ─────────── │
  │                                              │
  │ ── tools/list ─────────────────────────────▶ │  → 10 个工具（含只读/主动标注）
  │ ◀── tools[] ──────────────────────────────── │
  │                                              │
  │ ── tools/call {name:"plan_rescan", …} ─────▶ │  → 引擎结论
  │ ◀── content[] + structuredContent ────────── │
```

实测握手（真实客户端、真实 stdio 子进程）：

```text
握手完成：server=ruoyi-scan version=2.6.1 protocol=2025-11-25
tools/list 返回 10 个工具：get_ai_analysis, get_capabilities, get_report, get_results,
get_task, list_plugins, list_reports, list_tasks, plan_rescan, submit_scan
```

### 端到端取证

`scripts/check_mcp_e2e.py` 用**真实 MCP 客户端**连**真实 stdio 子进程**跑完整流程：
握手 → 列工具 → 逐个调用只读工具 → 与直接调用引擎对拍 → 两种主动工具拒绝路径
（均断言「不产生任何扫描」）→ 白名单内目标提交成功。CI 专用 job：
`MCP E2E Gate (stdio / readonly tools / scan denial)`。


## 错误处理

所有错误响应遵循统一格式：

```json
{
  "detail": "任务不存在: invalid_task_id"
}
```

常见 HTTP 状态码：

| 状态码 | 说明 |
|--------|------|
| 200 | 成功 |
| 400 | 请求参数错误 |
| 404 | 任务/插件不存在 |
| 500 | 服务器内部错误 |

## 完整示例：扫描流程

```bash
# 1. 提交扫描任务
TASK_ID=$(curl -s -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "http://192.168.1.100:8080/", "mode": "u"}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['task_id'])")

echo "任务 ID: $TASK_ID"

# 2. 轮询任务状态（也可用 WebSocket 实时订阅）
while true; do
  STATUS=$(curl -s http://localhost:8000/api/scan/$TASK_ID | python -c "import sys,json; print(json.load(sys.stdin)['status'])")
  echo "状态: $STATUS"
  if [ "$STATUS" = "done" ] || [ "$STATUS" = "failed" ]; then
    break
  fi
  sleep 2
done

# 3. 获取扫描结果
curl -s http://localhost:8000/api/scan/$TASK_ID/results | python -m json.tool

# 4. 下载 HTML 报告
curl -o report.html http://localhost:8000/api/scan/$TASK_ID/report?format=html
echo "报告已下载: report.html"
```

## OpenAPI 规范

完整的 OpenAPI 3.0 规范已导出至 `docs/openapi.json`，可通过以下方式使用：

```bash
# 生成静态 HTML 文档（需安装 redoc-cli）
npx redoc-cli bundle docs/openapi.json -o docs/api-docs.html

# 导入 Postman
# Postman → Import → 选择 docs/openapi.json

# 导入 Apifox
# Apifox → 导入数据 → 选择 OpenAPI/Swagger → docs/openapi.json
```
