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
| GET | `/api/agent/status` | 枚依助手状态（不联网；未启用返回「未启用（可选）」态） |
| POST | `/api/agent/chat` | 枚依助手对话（只读工具 / 授权确认后发起扫描；旧同步接口，保持兼容） |
| POST | `/api/agent/chat/stream` | 枚依助手流式对话（SSE；与同步接口共用同一套护栏与闸门） |
| GET | `/api/ai/providers` | AI 供应商目录（引擎真实支持的协议与端点） |
| POST | `/api/ai/config` | 写 AI 非密配置（供应商/端点/模型/协议；不接收 Key） |
| GET | `/api/ai/status` | AI 状态摘要（不联网） |
| POST | `/api/ai/mode` | 切换 AI 增强意图（不接收 Key） |
| POST | `/api/ai/preflight` | AI 连通性预检 |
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

## AI 供应商配置 API（桌面端一键配置）

桌面端「设置 → AI 辅助（可选）」面板用下面两个接口完成供应商配置与开关切换。
**这两个接口都不接收 Key**：Key 由桌面端本地写入 `~/.ruoyi-scan/ai.key`（0600），
接口只登记**文件引用**。

### GET /api/ai/providers

返回引擎真实支持的供应商目录（唯一事实源：`config/ai_providers.py`）。
界面里能选的厂商 = 引擎真实实现的协议与端点，不会出现「选了却用不了」的选项。

| 字段 | 说明 |
|------|------|
| `providers[].id` | 供应商标识（同时是 `--ai-setup --preset` 的预设名） |
| `providers[].label` / `group` | 展示名与分组 |
| `providers[].api_format` | `openai`（`/chat/completions`）或 `anthropic`（`/v1/messages`） |
| `providers[].base_url` | API 基址 |
| `providers[].models` / `default_model` | 常用模型与默认模型（可手填覆盖） |
| `providers[].needs_key` | 是否需要 Key（本地端点为 false） |
| `providers[].profile` | 写入的配置档位（local/fast/strong） |
| `providers[].hint` / `source` | 界面提示与端点出处 |
| `api_formats` | 引擎已实现的协议列表 |

```bash
curl http://127.0.0.1:8123/api/ai/providers
```

命令行等价物（同一份清单，纯本地、无网络）：

```bash
python main.py --ai-providers
```

### POST /api/ai/config

写入**非密**配置并切换启用状态。

| 字段 | 必填 | 说明 |
|------|------|------|
| `base_url` | 是 | http/https 端点 |
| `model` | 是 | 模型名 |
| `api_format` | 否 | `openai`（默认）/ `anthropic` |
| `provider` | 否 | 供应商标识（自定义供应商时省略） |
| `profile` | 否 | 配置档位，默认 `fast` |
| `api_key_file` | 否 | 密钥文件路径，默认 `~/.ruoyi-scan/ai.key`；只允许 `~/.ruoyi-scan` 目录内 |
| `enabled` / `orchestrator` | 否 | 是否启用 AI / 编排意图，默认 true |

安全口径：

- 请求体里出现 `api_key` / `apikey` / `key` / `secret` / `token`（含嵌套）一律 **400 拒绝**；
- 写配置需要 **admin** 权限（未配 API Key 时服务只允许 127.0.0.1 访问）；
- `--ai-disabled` / `RUOYI_AI_DISABLED=1` 命中 kill switch 时返回 **409**；
- 配置每次请求现读（`resolve_ai_config`），**改完不需要重启引擎**。

返回体与 `GET /api/ai/status` 同构。

```bash
curl -X POST http://127.0.0.1:8123/api/ai/config \
  -H 'Content-Type: application/json' \
  -d '{"provider":"deepseek","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat","api_format":"openai"}'
```

> 开启枚依助手**不等于**允许它发起扫描：发起扫描仍需 `--agent-allow-scan` 显式开启
> 且目标在 `--agent-allow-target` 白名单内，两项默认关闭。

## 内置 Agent（枚依助手） API

内置 Agent 让用户不依赖外部 Agent 工具、直接用自然语言操作扫描器（查现状、看结果、
出复扫计划、解释与修复；发起扫描默认关闭并受闸门保护）。它与 MCP 共用同一层进程内
工具 `lib/mcp_tools.py`，判定与排序仍来自引擎 / 确定性规划器，AI 只做解释和建议。
该能力在能力分级中登记为**实验性**（见 [非插件能力分级](capability-levels.md)）。

- 启用前置：AI 已启用且已配置（`python main.py --ai-setup`）；未启用/未配置时
  `GET /api/agent/status` 返回「未启用（可选）」态，`POST /api/agent/chat` 与
  `POST /api/agent/chat/stream` 均返回 409，不加载 AI 模块、不发任何 LLM 请求、不产生
  AI 输出；
- 鉴权：沿用 Web API 的 API Key 分级——`GET /api/agent/status` 需要 `read` 权限，
  `POST /api/agent/chat` 与 `POST /api/agent/chat/stream` 需要 `scan` 权限（无 API Key
  时仅限本机访问）；
- 扫描闸门：与 MCP 的 `--mcp-*` **各自独立**，需在启动 Web API 时显式配置：

```bash
python main.py --serve --agent-allow-scan --agent-allow-target http://127.0.0.1:8080/
```

`--agent-allow-scan` 默认关闭，`--agent-allow-target` 默认空（可多次指定；
scheme + host + port 必须一致，路径按前缀匹配）。

### GET /api/agent/status

查询枚依助手状态。不发起网络请求、不调用 LLM；未启用/未配置时不会 import 任何
`lib.ai_*` 模块。

**响应字段（200）**：

| 字段 | 类型 | 说明 |
|------|------|------|
| `feature` | string | 固定为 `"agent"` |
| `state` | string | `ready` / `disabled` / `not_configured` / `unavailable` |
| `available` | bool | 是否可进入对话（仅 `ready` 为 `true`） |
| `enabled` | bool | AI 是否已启用；未就绪时恒为 `false` |
| `configured` | bool | AI 配置是否完整 |
| `reason` | string | 未就绪原因（就绪时为空串）；常见值：`disabled_by_kill_switch` / `disabled_by_config` / `not_configured` / `missing_key` / `invalid_config` / `missing_dependency` / `unavailable` |
| `label` | string | 就绪且最近无运行时错误为 `"可用"`；就绪但最近一次模型调用鉴权失败为 `"Key 鉴权失败"`、其他调用失败为 `"调用异常"`；未就绪为 `"未启用（可选）"` |
| `hint` | string | 一行状态说明（未就绪时以「未启用（可选）」开头；运行期失败时附下一步处理指引） |
| `runtime_degraded` | bool | 是否处于「配置就绪但最近一次模型调用失败」态（运行时就绪且 `last_runtime_error` 非空时为 `true`；不发起网络探测） |
| `last_runtime_error` | string | 最近一次模型网关调用的错误码（如 `auth_error` / `timeout` / `network_error`）；正常或未就绪时为空串。后续真实模型调用成功或 `POST /api/ai/config` 保存成功后清零 |
| `model` / `provider` / `profile` | string | 生效模型 / 提供方 / 档位（未配置时可能为空串或默认值）；运行时不可用（`reason: "runtime_unavailable"`）时响应不含该字段 |
| `scan_gate` | object | `{"allow_scan": bool, "allow_targets": string[]}`，来自 Agent 启动参数 |
| `cancel_gate` | object | `{"allow_cancel": bool, "allow_targets": string[]}`，取消扫描的**独立授权**（与 `scan_gate` 互不影响） |
| `tools` | array | 共享工具层清单，每项 `{name, title, read_only, requires_scan}` |
| `authorization_notice` | string | 逐字授权提醒文案；运行时不可用（`reason: "runtime_unavailable"`）时响应不含该字段 |

**示例（已就绪）**：

```json
{
  "feature": "agent",
  "state": "ready",
  "available": true,
  "enabled": true,
  "configured": true,
  "reason": "",
  "label": "可用",
  "hint": "已启用（openai-compatible · qwen2.5:7b）",
  "model": "qwen2.5:7b",
  "provider": "openai-compatible",
  "profile": "local",
  "scan_gate": { "allow_scan": false, "allow_targets": [] },
  "cancel_gate": { "allow_cancel": false, "allow_targets": [] },
  "tools": [
    { "name": "list_tasks", "title": "列出扫描任务", "read_only": true, "requires_scan": false },
    { "name": "submit_scan", "title": "发起扫描（默认关闭）", "read_only": false, "requires_scan": true }
  ],
  "authorization_notice": "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。对未获授权的系统发起扫描可能违反法律或违反他人权益，由此产生的一切后果由使用者自行承担；本工具不提供法律意见。确认继续前，请确认该目标属于你或你已获授权。"
}
```

**示例（未启用/未配置）**：

```json
{
  "feature": "agent",
  "state": "not_configured",
  "available": false,
  "enabled": false,
  "configured": false,
  "reason": "not_configured",
  "label": "未启用（可选）",
  "hint": "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用",
  "model": "",
  "provider": "openai-compatible",
  "profile": "local",
  "scan_gate": { "allow_scan": false, "allow_targets": [] },
  "cancel_gate": { "allow_cancel": false, "allow_targets": [] },
  "tools": [
    { "name": "list_tasks", "title": "列出扫描任务", "read_only": true, "requires_scan": false },
    { "name": "submit_scan", "title": "发起扫描（默认关闭）", "read_only": false, "requires_scan": true }
  ],
  "authorization_notice": "⚠️ 授权提醒：扫描只应针对你拥有或已获得书面授权的目标。对未获授权的系统发起扫描可能违反法律或违反他人权益，由此产生的一切后果由使用者自行承担；本工具不提供法律意见。确认继续前，请确认该目标属于你或你已获授权。"
}
```

> 上例 `tools` 仅截取两项示意；实际返回共享工具层的完整清单（11 个只读工具 +
> 受闸门保护的 `submit_scan`；取消工具 `cancel_scan` **只在开启 `--agent-allow-cancel`
> 后**才出现在清单里，默认清单仍是 12 个）。
>
> 说明：当 Agent 运行时不可用（`state: "unavailable"`、`reason: "runtime_unavailable"`）时，
> 响应只含 `feature` / `state` / `available` / `enabled` / `configured` / `reason` /
> `label` / `hint` / `scan_gate` / `tools`，**不含** `model` / `provider` / `profile` /
> `authorization_notice` 字段。

### POST /api/agent/chat

发送一条自然语言消息，或携带确认令牌完成授权确认。会话状态只保存在内存（不落盘
prompt / 回复原文），服务重启后清空。同一会话会记住最近一次任务的 `last_task_id` 与
轻量摘要（只含状态/计数等白名单字段，不含 URL、证据原文或凭据），用于解析「上一次那个
扫描」「刚才那个报告」这类指代；每轮回答仍须用本轮工具结果重新核对。

**请求体**：

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `session_id` | string | 否 | 会话 ID；首次可省略，由服务端创建并在响应中返回；普通消息带未知/过期会话会新建，带 `confirm_token` 时须带原会话 ID（否则 409 `confirmation_rejected`） |
| `message` | string | 否* | 用户消息（上限 4000 字符）；与 `confirm_token` 至少提供一项 |
| `confirm_token` | string | 否* | 上一步 `needs_confirmation` 返回的一次性确认令牌；提供时执行确认流程（不使用 `message`） |

* 只允许以上三个字段：出现其他字段返回 400 `unknown_field`；若其他字段形似凭据
（`api_key` / `token` / `password` / `cookie` 等，含嵌套与大小写变体）则优先返回 400
`credentials_not_accepted`，文案只回显**键名**、不回显值。

**成功响应（HTTP 200）字段**：

| 字段 | 类型 | 说明 |
|------|------|------|
| `session_id` | string | 本次会话 ID |
| `status` | string | 业务状态，见下表 |
| `terminal` | string | 主动停止终态：`rejected` / `cancelled` / `expired`；其余状态为空串 `""` |
| `reply` | string | 助手回复文本；扫描相关响应以逐字授权提醒开头 |
| `authorization_notice` | string | 本次输出授权提醒时为逐字文案，否则为空串 |
| `requires_confirmation` | object\|null | 需用户确认时为 `{token, target, mode, notice, attempt, schema, state, expires_at}`，否则 `null`。`attempt` 为同一会话同一目标+模式的确认尝试序号（从 1 起，提交成功后清零）；`schema` 为绑定 `target`/`mode` 的 JSON Schema（`required: ["target","mode"]`） |
| `tool_calls` | array | 工具调用记录：`{name, arguments, ok, summary?, error?}` |
| `evidence_refs` | array | 证据引用（至少含 `tool`，按工具附带 `task_id` / `items` / `steps` / `tasks` 等）；`get_results` / `get_report` 的 `items[]` 条目为 `{name, status, severity, url, unknown_reason, fix?, fix_detail?}`，其中 `fix` / `fix_detail` 只读取自引擎/插件落库结果行的同名字段（无修复语料时不出现），逐行脱敏后截断（`fix` ≤ 300 字符，`fix_detail` ≤ 4000 字符）；未命中脱敏的行保留原始换行与缩进，命中脱敏的行按脱敏结果输出（空白会被折叠），脱敏失败时不输出该字段（fail-closed） |
| `degraded` | bool | 是否降级（模型失败/超时/预算耗尽等回退）；`stopped` 主动停止恒为 `false`，`fallback` 无证据降级为 `true` |
| `error` | string | 正常为空串；`stopped` 时为停止原因码（`scan_disabled` / `target_not_allowed` / `scan_gate_denied` / `confirmation_rejected` / `confirmation_expired` / `confirmation_cancelled`，取消扫描的 `cancel_disabled` / `cancel_target_not_allowed` / `task_not_found` / `cancel_unavailable`，以及提交阶段的异常码如 `scan_unavailable` / `tool_failed`）；`fallback` 时为错误码（`timeout` / `refused` / `budget_exhausted` / `empty_output` / `max_tool_steps` / `tools_not_called` / `claim_mismatch` 等） |
| `attempt` | integer | 可选：确认流程的尝试序号（`needs_confirmation` / `scan_submitted` / 带待确认记录的确认终态） |
| `last_task_id` | string | 可选：本会话最近一次工具结果对应的任务 ID（仅内存，不落盘） |
| `last_summary` | object | 可选：最近任务的轻量摘要（实际字段：`task_id` / `tool` / `status` / `confirmed_count` / `unknown_count` / `safe_count` / `result_count`，复扫计划额外带 `plan_steps`；不输出 `finding_count`，不含 URL、证据原文或凭据） |
| `usage` | object | 可选：`{calls, input_tokens, output_tokens, estimated_cost}` |
| `prompt_version` | string | 可选：只读回答成功时为提示词版本（如 `agent-v1.4.0`） |

**`status` 取值与含义**：

| status | 含义 |
|--------|------|
| `ok` | 只读对话完成；`tool_calls` / `evidence_refs` 给出查询与证据引用；工具失败会如实记录在 `tool_calls[].ok=false` 与 `error`，不编造结论 |
| `fallback` | 模型失败 / 拒答 / 预算耗尽 / 超步数 / 空输出等无证据降级（`degraded=true`，`terminal=""`）；如实说明未形成结论，不编造 |
| `stopped` | 主动停止（`degraded=false`，`terminal` 区分三种终态）：`rejected`（闸门拒绝 `scan_disabled` / `target_not_allowed` / `scan_gate_denied`，确认令牌被拒绝 `confirmation_rejected`，或提交阶段异常如 `scan_unavailable` / `tool_failed`）、`cancelled`（用户取消 `confirmation_cancelled`）、`expired`（确认超时 `confirmation_expired`）；**不产生任何扫描**；闸门拒绝的 `reply` 以授权提醒开头 |
| `needs_target` | 用户表达扫描意图但缺少目标或给出多个目标；已先输出授权提醒，需补充单一目标 URL（不调用 `submit_scan`） |
| `needs_confirmation` | 扫描意图且已开启闸门、目标命中白名单：已输出授权提醒并返回 `requires_confirmation`（含 `token` / `schema` / `attempt` / `state: "pending"` / `expires_at`）；**此时未调用 `submit_scan`** |
| `scan_submitted` | 用户确认后闸门再次通过，已调用 `submit_scan` 并提交扫描；`reply` 再次输出授权提醒，`tool_calls` 含 `submit_scan`，`evidence_refs` 含新任务 `task_id`，`attempt` 为本次确认序号并清零该目标+模式的尝试计数 |
| `needs_task_id` | 用户要求取消某个任务但没给出任务 ID：已追问任务 ID，**未取消任何任务**（取消只对白名单内的目标任务生效） |
| `scan_cancelled` | 用户明示取消且取消闸门通过（`--agent-allow-cancel` 已开启 + 目标在白名单内）：已调用 `cancel_scan`，`tool_calls` 含 `cancel_scan`，`reply` 说明任务当前状态 |
| `error` | 请求错误，以 HTTP 400 错误响应返回（如 `message_too_long` / `empty_message`）；响应体含 `error` 与 `detail`，不产生 AI 结论、不发起扫描 |

**扫描闸门与授权提醒**：

- 闸门顺序不可跳过：**Agent 已启用 → 目标命中白名单 → 输出授权提醒 → 用户确认 →
  调用 `submit_scan`**；任一不满足就如实说明并停止，不替代用户操作、不绕过；
- 授权提醒逐字文案固定，出现于三处：系统提示词常驻（`prompts/ai/agent.md`，经
  `lib/ai_prompts.py` 版本化加载）、用户提扫描意图的响应开头、每次调用 `submit_scan`
  前的确认响应开头；
- 确认令牌由服务端生成、**只能使用一次**（约 5 分钟有效）：过期返回 `stopped` +
  `terminal="expired"` + `error="confirmation_expired"`；重放、令牌不匹配、会话不存在
  或确认时闸门失效返回 `stopped` + `terminal="rejected"` + 对应错误码
  （`confirmation_rejected` / `scan_gate_denied`）；用户取消返回 `stopped` +
  `terminal="cancelled"` + `error="confirmation_cancelled"`。带 `confirm_token` 的确认
  请求出现上述终态时 HTTP 状态为 409（响应体保留 `status` / `terminal` / `error` /
  `detail`），且均不发起扫描；意图阶段的闸门拒绝（未带 `confirm_token`）保持 HTTP 200；
- 确认必须由用户本人触发：桌面端点击授权提醒条上的确认按钮，或在 API 调用方显式提交
  `confirm_token`；Agent 不会自答确认。

**只读查询示例**：

```bash
curl -s -X POST http://127.0.0.1:8000/api/agent/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "现在有哪些扫描任务？"}'
```

```json
{
  "session_id": "7f3c…",
  "status": "ok",
  "terminal": "",
  "reply": "已通过工具 list_tasks 查询完毕（引用：list_tasks(task_id=…)）……",
  "authorization_notice": "",
  "requires_confirmation": null,
  "tool_calls": [
    { "name": "list_tasks", "arguments": { "limit": 10 }, "ok": true, "summary": "返回 1 个任务" }
  ],
  "evidence_refs": [
    { "tool": "list_tasks", "tasks": [{ "task_id": "demo-task", "status": "done" }] }
  ],
  "degraded": false,
  "error": "",
  "usage": { "calls": 2, "input_tokens": 0, "output_tokens": 0, "estimated_cost": 0 },
  "prompt_version": "agent-v1.4.0",
  "last_task_id": "demo-task",
  "last_summary": { "task_id": "demo-task", "tool": "list_tasks", "status": "done", "result_count": 1 }
}
```

**发起扫描（意图 → 确认）示例**：

```bash
# 1) 提出扫描意图：只输出授权提醒 + 待确认令牌，不产生扫描
curl -s -X POST http://127.0.0.1:8000/api/agent/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "帮我扫描 http://127.0.0.1:8080/"}'

# 2) 用户本人确认后，用上一步返回的 session_id + confirm_token 提交（令牌仅一次有效）
curl -s -X POST http://127.0.0.1:8000/api/agent/chat \
  -H "Content-Type: application/json" \
  -d '{"session_id": "7f3c…", "confirm_token": "…"}'
```

```json
{
  "session_id": "7f3c…",
  "status": "scan_submitted",
  "terminal": "",
  "attempt": 1,
  "reply": "⚠️ 授权提醒：…… \n\n已确认授权并提交扫描（任务 new-task-id，目标 http://127.0.0.1:8080/，模式 u）。……",
  "authorization_notice": "⚠️ 授权提醒：……",
  "requires_confirmation": null,
  "tool_calls": [
    {
      "name": "submit_scan",
      "arguments": { "target": "http://127.0.0.1:8080/", "mode": "u" },
      "ok": true,
      "summary": "已提交扫描任务 new-task-id"
    }
  ],
  "evidence_refs": [
    { "tool": "submit_scan", "task_id": "new-task-id", "status": "pending", "target": "http://127.0.0.1:8080/" }
  ],
  "degraded": false,
  "error": ""
}
```

**错误响应**：

| HTTP | `error` | 含义 |
|------|----------|------|
| 400 | `invalid_request` | 请求体字段类型错误，或 `message` 与 `confirm_token` 同时为空 |
| 400 | `credentials_not_accepted` | 请求体出现凭据字段（只回显键名，不回显值） |
| 400 | `unknown_field` | 出现 `session_id` / `message` / `confirm_token` 之外的字段 |
| 400 | `message_too_long` | `message` 超过 4000 字符（返回体含 `detail` 说明） |
| 409 | `agent_disabled` | AI 未启用/未配置/kill switch/依赖不可用；响应含 `state` / `reason` / `hint` / `detail` / `label: "未启用（可选）"`，不产生 AI 输出、不发 LLM 请求 |
| 409 | `confirmation_rejected` / `confirmation_expired` / `confirmation_cancelled` | 确认流程终态：拒绝（令牌无效/已使用/会话不匹配/闸门失效）、过期或用户取消；响应体含 `status: "stopped"`、`terminal`（`rejected` / `expired` / `cancelled`）、`error` 与 `detail`，不发起扫描（`confirmation_invalid` 为兼容保留错误码） |
| 500 | `internal_error` | 内部错误（细节已隐藏，不回显堆栈与路径） |
| 503 | `agent_unavailable` | Agent 运行时不可用（`state: "unavailable"`） |

> 意图阶段的闸门拒绝（`status: "stopped"`，`terminal: "rejected"`，`error` 为
> `scan_disabled` / `target_not_allowed`）属于 HTTP 200 响应里的业务状态；带
> `confirm_token` 的确认终态返回 409（响应体同样带 `status` / `terminal` / `error`）；
> 请求参数类错误返回 HTTP 400 响应体（如 `message_too_long`）。

**零配置 / 未启用示例**：

```json
{
  "error": "agent_disabled",
  "state": "not_configured",
  "reason": "not_configured",
  "hint": "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用",
  "detail": "未启用（可选）：AI 未配置完成，可运行 --ai-setup 启用",
  "label": "未启用（可选）"
}
```

### POST /api/agent/chat/stream

SSE 流式对话。**请求体、鉴权（`scan` 权限）、凭据拒绝、扫描闸门与授权提醒口径与
`POST /api/agent/chat` 完全一致**，并复用同一条 `runtime.chat` 护栏路径（同一套
`verify_reply_claims` 声明核验、不可信工具数据包裹、`submit_scan` 默认关闭 + 目标白名单、
单次确认令牌流程）；旧同步接口 `POST /api/agent/chat` 保留兼容。

**请求体**：与 `POST /api/agent/chat` 相同（`session_id` / `message` / `confirm_token`，
校验与错误码一致）。

**预检错误（建立流之前，返回与同步接口相同的 JSON）**：

| HTTP | `error` | 含义 |
|------|----------|------|
| 400 | `invalid_request` / `credentials_not_accepted` / `unknown_field` / `message_too_long` | 请求体校验失败（只回显键名、不回显凭据值） |
| 403 | — | API Key 缺少 `scan` 权限 |
| 409 | `agent_disabled` | AI 未启用/未配置/未就绪；响应字段与同步接口一致（含 `label: "未启用（可选）"`），不建立 SSE 流 |
| 503 | `agent_unavailable` | Agent 运行时不可用（`state: "unavailable"`） |

预检通过后返回 `HTTP 200` + `Content-Type: text/event-stream`（响应头
`Cache-Control: no-cache`、`X-Accel-Buffering: no`）。每个事件帧格式为
`event: <name>\ndata: <JSON>\n\n`。

**SSE 事件表**：

| event | data | 说明 |
|-------|------|------|
| `start` | `{"type":"start"}` | 建立流后的首个事件 |
| `tool_started` | `{"type":"tool_started","name":"<工具名>"}` | 工具开始真实执行时实时发出；**只含工具名**，不含参数、凭据或证据原文 |
| `tool_result` | `{"type":"tool_result","name":"<工具名>","status":"ok"\|"error"}` | 工具执行结束；**只含工具名与状态**（`ok` / `error`） |
| `delta` | `{"type":"delta","text":"<分片>"}` | 最终回复分片（按 24 字符切分）；所有 `delta.text` 按序拼接**严格等于** `done.data.reply` |
| `done` | `{"type":"done","data":{…}}` | 与同步 `POST /api/agent/chat` 成功响应**同形**（含 `session_id` / `status` / `terminal` / `reply` / `tool_calls` / `evidence_refs` / `degraded` / `error` / `prompt_version` 等字段） |
| `error` | `{"type":"error","error":"internal_error","detail":"Agent 处理失败（内部错误详情已隐藏）。"}` | 流内未预期异常（不含堆栈、绝对路径或内部细节）；发完即结束，不再发 `done` |

**事件顺序与核验口径**：

- 正常顺序：`start` →（`tool_started` → `tool_result`）* → `delta`* → `done`；异常顺序：
  `start` →（工具事件）* → `error`。工具步骤事件始终先于终稿 `delta`；
- **声明核验覆盖所有只读回复、针对完整回复执行一次**：所有只读回复（包括寒暄、身份与规则
  问答，不依赖 `data_question`）一律由运行时对完整回复调用 `verify_reply_claims`（任务 ID、
  计数与扫描提交声明），通过后才切成 `delta` 分片；跨分片的伪造声明（例如被切成两片的
  「已为你提交扫描」）会在切片前整体降级为 `fallback`（`error: "claim_mismatch"`），不会以
  任何 `delta` 形式下发；
- 工具事件与 `done.data` 都不含系统提示词、工具参数凭据、工具原始返回或未包裹的不可信内容；
- **确认终态在 `done.data` 中**：流已建立（HTTP 200）后，确认流程的停止终态
  （`status: "stopped"`、`terminal: "rejected"/"cancelled"/"expired"`、`error` 如
  `confirmation_rejected`）通过 `done.data` 返回（字段同成功响应表，不含同步 409 响应
  额外附加的 `detail`；`reply` 即原因说明），不再使用同步接口的 HTTP 409；
  意图阶段闸门拒绝（`scan_disabled` / `target_not_allowed`）同样在 `done.data` 返回；
- 流中模型失败/降级仍由 `runtime.chat` 返回结构化 `fallback` 结果（`degraded: true`），
  放在 `done.data`；SSE 连接中断时服务端不重放确认、不自动重发 `submit_scan`，客户端不得
  自动重试确认请求；
- **预检与内部就绪判定的竞态**：若流式接口预检 `readiness()` 通过后、`runtime.chat` 内部
  再次判定就绪之前闸门状态发生变化（如 AI 配置被关闭或运行时降级），此时 SSE 流已建立、
  无法再改 HTTP 状态码：接口仍返回 HTTP 200，以 `done.data.status: "disabled"`（含
  `state` / `reason` / `hint`，`reply: ""`、`degraded: true`、无任何 `delta`）结束；
  相同竞态下同步 `POST /api/agent/chat` 返回 HTTP 409 `agent_disabled`；
- 说明：当前网关为同步 `complete` 调用，工具进度事件为真实实时发出；回复 `delta` 在完整
  回复通过核验后分片发送（不是模型 token 级流式）；桌面端在流中断时按「保留 partial 并标记
  降级 / 普通消息无 partial 回落同步接口 / 确认请求绝不自动重试」处理。

**示例**：

```bash
curl -N -s -X POST http://127.0.0.1:8000/api/agent/chat/stream \
  -H "Content-Type: application/json" \
  -H "Accept: text/event-stream" \
  -d '{"message": "现在有哪些扫描任务？"}'
```

```text
event: start
data: {"type": "start"}

event: tool_started
data: {"type": "tool_started", "name": "list_tasks"}

event: tool_result
data: {"type": "tool_result", "name": "list_tasks", "status": "ok"}

event: delta
data: {"type": "delta", "text": "已通过工具 list_tasks 查询完毕…"}

event: done
data: {"type": "done", "data": { "session_id": "7f3c…", "status": "ok", "reply": "已通过工具 list_tasks 查询完毕…", "prompt_version": "agent-v1.4.0", "…": "…" }}
```

> 同步接口的确认终态（带 `confirm_token` 的确认请求）仍返回 HTTP 409；流式接口建立流后
> 统一返回 HTTP 200，终态位于 `done.data`。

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

只读工具（11 个）：

| 工具 | 参数 | 返回 |
|------|------|------|
| `list_plugins` | 无 | `{packages, categories, plugins[], count}` |
| `get_capabilities` | 无 | `{capabilities[], counts}` |
| `list_tasks` | `limit?` | `{tasks[], count}` |
| `list_reports` | `limit?` | `{reports[], count}` |
| `get_task` | `task_id` | `{task}` |
| `get_results` | `task_id, offset?, limit?` | `{task_id, total, offset, returned, results[]}` |
| `get_report` | `task_id` | `{task_id, report, findings[], finding_count}` |
| `get_ai_analysis` | `task_id, feature?` | `{task_id, status, enabled, reason, model, prompt_version, disclaimer, analysis}` |
| `plan_rescan` | `task_id` | `{task_id, plan, ai}` |
| `fingerprint` | `target`（必填）、`timeout?` | `{target, cms, version, confidence, matched[], waf, waf_display}` |
| `probe` | `target`（必填）、`timeout?` | `{target, ok, stage, reason, elapsed_ms}` |

主动工具（1 个，默认关闭）：

| 工具 | 参数 | 说明 |
|------|------|------|
| `submit_scan` | `target`（必填）、`mode?`（u/m/p/l）、`timeout?` | 需服务端同时给出 `--mcp-allow-scan` 与 `--mcp-allow-target` |

> 与仓库规划（`docs/plan_v2.6_ai/README.md` WP-G）的两处差异，都是以用户给的范围为准：
> ① 规划里的只读工具集没有「列表」类工具，这里补上 `list_tasks` / `list_reports`
> （“列出扫描任务与报告”是明确要求）；② 规划里还有 `cancel_scan`（取消扫描），
> 现已开放，但**带独立授权模型**——取消是破坏性动作，需要 `--mcp-allow-cancel`
> （默认关闭）与目标白名单，不能借用“发起扫描”的白名单开关顺带放开。

取消工具（1 个，默认关闭、不进默认工具表）：

| 工具 | 参数 | 说明 |
|------|------|------|
| `cancel_scan` | `task_id`（必填） | 需服务端同时给出 `--mcp-allow-cancel` 与 `--mcp-allow-target`；只作用于目标命中白名单的任务 |

拒绝错误码：`cancel_disabled`（取消未开启）/ `cancel_target_not_allowed`（目标不在白名单）/
`task_not_found`（任务不存在）/ `cancel_unavailable`（编排器不可用）——**四种拒绝都不改变任务状态**。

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
  │ ── tools/list ─────────────────────────────▶ │  → 12 个工具（11 只读 / 1 主动）
  │ ◀── tools[] ──────────────────────────────── │
  │                                              │
  │ ── tools/call {name:"plan_rescan", …} ─────▶ │  → 引擎结论
  │ ◀── content[] + structuredContent ────────── │
```

实测握手（真实客户端、真实 stdio 子进程）：

```text
握手完成：server=ruoyi-scan version=2.7.2 protocol=2025-11-25
tools/list 返回 12 个工具：fingerprint, get_ai_analysis, get_capabilities, get_report,
get_results, get_task, list_plugins, list_reports, list_tasks, plan_rescan, probe,
submit_scan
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
