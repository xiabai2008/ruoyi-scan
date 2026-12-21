# v2.6.0 真模型评测（WP-B Triage v2 / WP-C Report v2）

> 评测对象：v2.6.0 当前工作树（未修改产品校验/提示词/评测集）。
> 评测集：`data/ai_eval/triage_v1.jsonl`（276 条，14 种原因码）与
> `data/ai_eval/report_facts_v1.jsonl`（12 条）。
> 真实模型：
> - 本地 Ollama `qwen3.5:9b`（`127.0.0.1:11434`，RTX 4060 Ti 8GB，28%/72% CPU/GPU）
> - 云端 DeepSeek 官方 API（`https://api.deepseek.com/v1`，请求模型名 `deepseek-chat`，
>   服务端实际返回模型 `deepseek-flash` / `DeepSeek-V4.1-Flash-1017`）
>
> 评测时间：2026-12-21 12:58–13:14（北京时间）。
> 原始审计/逐条输出：`artifacts/v260_live_eval/`、`artifacts/v260_live_eval_deepseek/`。

## 1. 方法与配置（如实记录）

- **本地模型必须关闭思考模式**：`qwen3.5:9b` 默认是思考模型。直连 `/v1/chat/completions`
  用 `prompts/ai/preflight.md`（`max_tokens=256`）实测：默认思考模式 **13.09s 返回空 content
  （finish_reason=length，256 completion tokens）**；加 `reasoning_effort: "none"` 后 **0.30s
  返回 `OK`**（`artifacts/v260_live_thinking_probe.json`）。产品网关原生支持该字段
  （`RUOYI_AI_REASONING_EFFORT=none` 或配置 `reasoning_effort: "none"`），因此本地评测使用
  `--reasoning-effort none`；若不关闭思考模式，默认 `deadline_sec=20` 下存在超时风险
  （`--ai-doctor` 在未调大 deadline 时曾出现 `reason=timeout`）。
- 本地模型评测配置：`timeout_sec=120`、`deadline_sec=120`、`max_calls=200`、
  `budget_tokens=5,000,000`、`reasoning_effort=none`、无缓存目录（确保每次真实调用）、
  `audit_log` 写入各自 out-dir；`--ai-doctor` 探测结果：
  - 默认思考模式（deadline 120）：`latency=11218ms`，OK（`artifacts/v260_live_ollama_doctor_default.log`）
  - `reasoning_effort=none`：`latency=297ms`，OK（`artifacts/v260_live_ollama_doctor_none.log`）
- DeepSeek 评测配置：`reasoning_effort` 不发送（`default`）、`timeout_sec=120`、
  `deadline_sec=120`；先跑 `--ai-doctor` 鉴权与连通性探测：`latency=905ms`，OK
  （`artifacts/v260_live_deepseek_doctor.log`）。
- DeepSeek key 安全处理：key 只从 `deepseek_API.txt` 读入当前进程环境变量
  `RUOYI_AI_API_KEY`；`ai.json` 只写 `api_key_env: "RUOYI_AI_API_KEY"` 引用，不写明文；
  已检查 `artifacts/` 与 `docs/` 中 key 明文出现次数为 **0**；key 文件未被 git 跟踪，
  已加入 `.gitignore`（见第 7 节）。
- 评测脚本：[scripts/eval_ai_live.py](file:///d:/HZR_PROJECTS/ruoyi-scan/scripts/eval_ai_live.py)
  （复用产品 `execute_triage` / `_generate_report_v2` 与同一套校验、重试、降级逻辑，
  仅额外记录每次模型调用的原始输入/输出、延迟与 token 增量）。

### 复跑命令

```powershell
# 本地 qwen3.5:9b（triage 与 report 分两次跑，写入同一 out-dir）
python scripts/eval_ai_live.py --provider ollama --base-url http://127.0.0.1:11434/v1 `
  --model qwen3.5:9b --reasoning-effort none --suite triage --out-dir artifacts/v260_live_eval
python scripts/eval_ai_live.py --provider ollama --base-url http://127.0.0.1:11434/v1 `
  --model qwen3.5:9b --reasoning-effort none --suite report --out-dir artifacts/v260_live_eval

# DeepSeek 官方 API（key 只进进程环境，配置只写 api_key_env）
python scripts/eval_ai_live.py --provider deepseek --base-url https://api.deepseek.com/v1 `
  --model deepseek-chat --api-key-file deepseek_API.txt --reasoning-effort default `
  --suite all --out-dir artifacts/v260_live_eval_deepseek
```

> 注：本地两次运行后 `summary.json` 只保留最后一次 suite；已将 triage 日志中的
> `LIVE_EVAL_SUMMARY` 与 report 结果合并到 `artifacts/v260_live_eval/summary_combined.json`。
> DeepSeek 一次 `--suite all` 完成，`summary.json` 同时包含两套指标。

## 2. Triage v2 真模型结果（276 条）

| 指标 | mock 基线 | 本地 `qwen3.5:9b` | DeepSeek `deepseek-chat→deepseek-flash` |
|---|---|---|---|
| 标签一致率（276 条整体） | 1.0000 | **0.9493**（-5.07pp） | **0.9710**（-2.90pp） |
| Wilson 95% 下限 | 0.9863 | **0.9167**（-6.96pp） | **0.9439**（-4.24pp） |
| 标签一致率（仅 LLM 触发的 84 条） | 1.0000 | **0.8333**（70/84） | **0.9048**（76/84） |
| Schema 通过率（按样本 276） | 1.0000 | **0.9638**（-3.62pp） | **0.9855**（-1.45pp） |
| Schema 通过率（按 LLM 调用 84） | 1.0000 | **0.8810**（74/84） | **0.9524**（80/84） |
| 拒答率（按 LLM 调用） | 0.0000 | **0.0000** | **0.0000** |
| 非法 JSON 率（按成功调用） | 0.0000 | **0.0000** | **0.0000** |
| 实际触发 LLM 的条数占比 | 84/276 = 30.43% | **84/276 = 30.43%** | **84/276 = 30.43%** |
| 规则兜底占比（全部 276 条） | 192/276 = 69.57% | **202/276 = 73.19%** | **196/276 = 71.01%** |
| 规则兜底占比（LLM 触发 84 条） | 0/84 = 0% | **10/84 = 11.90%** | **4/84 = 4.76%** |
| LLM 调用平均延迟 | —（mock） | **5,025.11 ms** | **1,120.88 ms** |
| LLM 调用 P95 延迟 | —（mock） | **6,952 ms** | **1,592 ms** |
| 单样本端到端平均/P95（含 192 条规则样本） | — | 1,531.21 / 6,210 ms | 343.50 / 1,410 ms |
| Token（input / output） | — | 68,177 / 7,130 | 69,903 / 8,635 |

说明：
- 276 条中 192 条（69.57%）是 14 种原因码的确定性映射样本，两个模型均 **100% 一致**，
  且不调用 LLM；差异全部集中在 84 条 `insufficient_evidence / no_evidence / unclassified`
  样本上（占 30.43%）。
- 本地 `qwen3.5:9b` 的 Schema 失败 10 次：`invalid_output` 8 次（均为 `no_evidence` 样本
  rationale 引用“插件判定为 SAFE”，被 Schema 禁用词规则拒绝）+ `invalid_action_flag` 2 次
  （模型照抄提示词示例 `--oast --oast-host <地址>`）。DeepSeek Schema 失败 4 次，全部是
  `invalid_action_flag`（同样照抄 `<地址>` 占位符）。
- 标签偏移集中在相邻语义边界：`302 /login` 登录墙被归为 `protected_or_throttled` 而非
  `missing_credentials`；`no_login_page` 被归为 `evidence_insufficient`/`missing_credentials`
  而非 `not_applicable`；OAST 无回调样本在本地/DeepSeek 均有被归为 `evidence_insufficient`
  或直接因 flag 校验失败回退的情况。
- 失败样本总数：本地 22 条（8 条 SAFE 词 Schema 误拒 + 2 条 `<地址>` flag + 12 条标签偏移），
  DeepSeek 8 条（4 条 `<地址>` flag 回退 + 4 条标签偏移）。

## 3. Report v2 真模型结果（12 条）

12 条中 R-01/R-02（全 SAFE/空结果）按设计跳过 LLM，实际请求 LLM 的为 10 条。

| 指标 | mock 基线 | 本地 `qwen3.5:9b` | DeepSeek `deepseek-chat→deepseek-flash` |
|---|---|---|---|
| LLM 请求样本 / 跳过空样本 | 10 / 2 | **10 / 2** | **10 / 2** |
| 最终 ready（引用校验通过并采用 LLM 输出） | 10/10（1.0） | **10/10（1.0）** | **10/10（1.0）** |
| 首次尝试 Schema 通过率 | 1.0 | **1.0（10/10）** | **0.8（8/10）** |
| 引用校验通过率（按样本/按调用） | 1.0 / 1.0 | **1.0 / 1.0** | 首次 **0.8 / 0.8333**；重试后最终 **1.0** |
| 数字一致性（按样本/按调用） | 1.0 / 1.0 | **1.0 / 1.0** | **1.0 / 1.0** |
| 编造 CVE 数（出现次数/样本） | 0 / 0 | **0 / 0** | **0 / 0** |
| 编造 URL 数（出现次数/样本） | 0 / 0 | **0 / 0** | **1 / 1（校验器误报，见 §4.5）** |
| 不存在的 ref_id（模型编造） | 0 | **0** | **1 次（R-03 首轮 F1/F2，重试修正）** |
| 重试率（调用数 > 1 的样本） | — | **0.0（0/10）** | **0.2（2/10）** |
| LLM 调用平均/P95 延迟 | —（mock） | **16,648 / 26,358 ms** | **3,257.17 / 4,266 ms** |
| 单样本端到端平均/P95 | — | 16,685.4 / 26,365 ms | 3,910.2 / 7,185 ms |
| Token（input / output） | — | 14,300 / 2,827 | 15,742 / 6,630 |

**事实核对结论**：
- 本地模型 10 条输出全部通过引用/数字/Schema 校验，未发现编造 CVE、URL、插件名或漏洞数；
  但存在一处**语义表述问题**：R-12 把合规缺口写成“该漏洞符合等保 2.0 8.1.4 及 OWASP
  A01:2021 合规要求”（应为违反/不符合），属于模型写作语义错误，Schema 无法拦截。
- DeepSeek 首轮 R-03 在 `confirmed=[]`（无已确认漏洞）的事实包下，仍为 UNKNOWN 项编造了
  `ref_id: F1/F2` 并写入 `key_findings/remediation_plan`，被 `invalid_ref` 校验拦截；
  修复重试后输出 `key_findings: []` 并通过。
- DeepSeek 首轮 R-08 的“编造 URL”是**校验器 URL 边界误报**（详见 §4.5），不是模型编造事实；
  重试后通过。除上述外，未发现编造 CVE/URL/漏洞数。

## 4. 失败样本原始输入/输出（摘录）

完整 prompt 与 raw output 见：
`artifacts/v260_live_eval/triage_failures.json`、`report_failures.json`；
`artifacts/v260_live_eval_deepseek/triage_failures.json`、`report_failures.json`；
逐条输出见各自 `triage_raw.jsonl` / `report_raw.jsonl`。

### 4.1 本地 T-NOEV-01：引用“SAFE”导致 Schema 误拒（格式/禁用词）

输入（待分析样例区块）：

```json
[
  {
    "ref": "result:0",
    "url": "http://127.0.0.1:18080/system/user/list",
    "evidence": "插件自判 SAFE 但缺少可复核证据，降级 UNKNOWN",
    "severity": "high",
    "evidence_v2": null
  }
]
```

模型原始输出：

```json
{"label":"evidence_insufficient","sub_label":"plugin_self_judged_safe_lacks_evidence","confidence":0.95,"rationale":"插件判定为 SAFE 但缺少可复核证据导致降级为 UNKNOWN，需人工复核该端点。","evidence_refs":["result:0"],"suggested_action":{"action":"人工复核端点","flag":"--auth-login user:pass"}}
```

失败模式：输出本身标签正确、引用正确，但 `rationale` 引用了 `SAFE`，被
`_has_forbidden_word` 判定为 `invalid_output`，整组降级规则；8 条 `no_evidence` 样本全部命中。

### 4.2 本地 T-SUB-13 / DeepSeek T-SUB-14：登录墙标签偏移

输入 evidence：`"302 跳转到 /login（登录墙）"`，期望 `missing_credentials`。

本地输出：

```json
{"label":"protected_or_throttled","sub_label":"auth_wall","confidence":0.95,"rationale":"证据显示 302 跳转至登录页面，表明存在登录墙保护，导致无法获取反序列化漏洞的确凿证据。","evidence_refs":["result:0"],"suggested_action":{"action":"--auth-login user:pass","flag":"--auth-login user:pass"}}
```

DeepSeek 输出：

```json
{"label":"protected_or_throttled","sub_label":"login_wall_redirect","confidence":0.82,"rationale":"证据显示该端点返回 302 跳转到 /login，属于登录墙拦截，需先具备有效凭据才能继续探测。","evidence_refs":["result:0"],"suggested_action":{"action":"补充有效登录凭据后重试该端点","flag":"--auth-login user:pass"}}
```

失败模式：两个模型都把“登录墙”归入 `protected_or_throttled` 而非 `missing_credentials`；
本地还出现 `action` 直接写成 CLI 参数、缺少自然语言动作描述的质量问题。

### 4.3 本地 T-SUB-25 / DeepSeek T-SUB-23：照抄提示词占位符导致 `invalid_action_flag`

输入 evidence：`"OAST 回调地址不可达，无回调"`，期望 `oast_unreachable`。

本地输出：

```json
{
  "label": "oast_unreachable",
  "sub_label": "oast_callback_failed",
  "confidence": 0.95,
  "rationale": "证据显示 OAST 回调地址不可达且无回调，导致无法验证注入点，符合 oast_unreachable 标签定义。",
  "evidence_refs": ["result:0"],
  "suggested_action": {
    "action": "verify_oast_connectivity",
    "flag": "--oast --oast-host <地址>"
  }
}
```

DeepSeek 输出：

```json
{"label":"oast_unreachable","sub_label":"带外回调未收到","confidence":0.72,"rationale":"证据显示带外 payload 已发出但未收到回调，更符合 OAST 通道不可达或回调未配置，而非端点本身证据不足。","evidence_refs":["result:0"],"suggested_action":{"action":"复核 OAST 回调通道与主机配置后重试该端点","flag":"--oast --oast-host <地址>"}}
```

失败模式：模型标签正确，但照抄了 `prompts/ai/triage.md` 里的示例 `--oast --oast-host <地址>`；
`<地址>` 含中文字符，被 `safe_action_flag` 拒绝为 `invalid_action_flag`，导致规则回退
`evidence_insufficient`，同时造成标签不一致。本地 2 条、DeepSeek 4 条命中。

### 4.4 DeepSeek Report R-03：编造 `ref_id`（事实包无 CONFIRMED）

输入事实包要点：`confirmed: []`，`unknown.total: 2`（`insufficient_evidence` 与
`brute_blocked`），`vuln_count: 0`。模型首轮原始输出（节选，完整见 `report_failures.json`）：

```json
{
  "narrative": "本次对 http://127.0.0.1:18080/ 的扫描识别目标为 Ruoyi 4.7.8（指纹置信度 1.0）...确认漏洞 0 个（high/medium/low 均为 0），另有 2 项为 UNKNOWN...",
  "key_findings": [
    {"ref_id": "F1", "summary": "POST 型报错注入（dept）检测项 ... 判定为 UNKNOWN ...", "impact": "...", "priority": "medium"},
    {"ref_id": "F2", "summary": "弱口令爆破检测项 ... 判定为 UNKNOWN ...", "impact": "...", "priority": "medium"}
  ],
  "remediation_plan": [
    {"priority": 1, "action": "...", "ref_ids": ["F1"]},
    {"priority": 2, "action": "...", "ref_ids": ["F2"]},
    {"priority": 3, "action": "...", "ref_ids": ["F1", "F2"]}
  ]
}
```

失败模式：事实包没有 CONFIRMED 条目（无 `F1/F2`），模型把 UNKNOWN 项当成发现编造了
`ref_id`；产品校验返回 `invalid_ref`，修复重试后输出 `key_findings: []` 并通过。

### 4.5 DeepSeek Report R-08：URL 中文标点边界误报（校验器缺陷）

输入事实包：目标 `http://127.0.0.1:18080/`，1 个 CONFIRMED。模型首轮 narrative 开头：

```text
本次扫描针对 http://127.0.0.1:18080/（指纹识别为 RuoYi 4.7.8，置信度 1.0）共评估 10 个候选检测项...
```

失败模式：`http://127.0.0.1:18080/` 本身是事实包内合法 URL；但 `_URL_RE` 未把中文左括号
`（` 作为 URL 终止符，抽取到 `http://127.0.0.1:18080/（指纹识别为`，与事实包 URL 集合比对
失败，误报 `fabricated_url` 并触发一次不必要重试。该条不是模型编造事实，是校验器边界 bug。

### 4.6 其他标签偏移（无 Schema 错误）

- 本地 T-SUB-11/12（`连接被重置，响应为空`）：期望 `network_unstable`，模型判为
  `evidence_insufficient`（理由写“无法确认是认证拦截还是网络不稳定”）。
- 本地 T-SUB-15/16（`返回登录页 HTML，未携带会话`）：期望 `missing_credentials`，模型判为
  `evidence_insufficient`；DeepSeek T-SUB-27/28（`目标无登录页`）期望 `not_applicable`，
  分别判为 `evidence_insufficient` / `missing_credentials`。
- 本地 T-SUB-23/24（`带外 payload 已发出但未收到回调`）：期望 `oast_unreachable`，模型判为
  `evidence_insufficient`（理由“无法确认”）。

## 5. 成本（DeepSeek 官方价格估算）

价格来源：DeepSeek 官方定价页（2026-12-21 抓取，
`https://api-docs.deepseek.com/quick_start/pricing`，已存 `artifacts/v260_live_deepseek_pricing.json`）。
请求模型名 `deepseek-chat`，服务端返回 `model=deepseek-flash`（DeepSeek-V4.1-Flash-1017，
`artifacts/v260_live_deepseek_model_probe.json`）。该模型官方价格（USD / 1M tokens）：

| 项目 | Off-peak | Peak |
|---|---|---|
| 输入（cache miss） | $0.15 | $0.30 |
| 输入（cache hit） | $0.003 | $0.006 |
| 输出 | $0.60 | $1.20 |

Peak 时段为 UTC 周一至周五 01:00–04:00、06:00–10:00（中国节假日除外）。本次评测运行于
北京时间 13:08–13:14（05:08–05:14 UTC，周一），属 **off-peak**。网关未保留
`prompt_cache_hit_tokens` 明细，以下按全部输入 cache-miss 计（保守上界）：

| 套件 | input tokens | output tokens | Off-peak 估算 | Peak 估算（上界） |
|---|---:|---:|---:|---:|
| Triage（84 次调用） | 69,903 | 8,635 | $0.015666 | $0.031333 |
| Report（12 次调用，含 2 次重试） | 15,742 | 6,630 | $0.006339 | $0.012679 |
| **合计** | **85,645** | **15,265** | **$0.022006** | **$0.044011** |

- DeepSeek 实际估算费用约 **$0.022**（off-peak；若按 peak 上界 $0.044），未计入极小的
  doctor/探针调用（约 100 tokens 级别）。
- 本地 `qwen3.5:9b`：triage 68,177 in / 7,130 out，report 14,300 in / 2,827 out，合计
  82,477 in / 9,957 out，**API 费用 $0**（本地 GPU）。
- 明细：`artifacts/v260_live_cost.json`。

## 6. 结论：能不能用、瓶颈、需要立刻修的缺陷

### 能不能用

- **Report v2：可以用，且是两项里更稳的**。两个模型最终 10/10 全部通过引用/数字/Schema 校验并
  产出可用解读，未发现编造 CVE/URL/漏洞数（DeepSeek 唯一“编造 URL”是校验器误报；唯一真实
  编造是 R-03 的 `ref_id`，被校验拦截并在重试后修正）。本地模型约 16.6s/条（P95 26.4s），
  DeepSeek 约 3.3s/条（P95 4.3s），成本约 $0.022/全量 22 次调用。适合作为可选侧车，
  但不建议在无人工复核情况下直接对外发布 AI 文本（存在 R-12 这类合规表述语义错误）。
- **Triage v2：可以用作辅助分流，但不能单独作为最终分流结果**。69.6% 的样本走确定性映射且
  100% 正确；真正调用 LLM 的 30.4% 样本上，本地一致率 83.3%、DeepSeek 90.5%，整体一致率
  94.9% / 97.1%，均低于 mock 基线 100%；且本地 11.9%、DeepSeek 4.8% 的触发样本因 Schema
  拒绝回退规则。主要误差是相邻标签边界（登录墙 vs 受保护、OAST/无登录页 vs 证据不足），
  属于标签定义/提示词问题，不是随机乱答。当前适合“给人看理由和证据引用”，不宜自动改变三态。

### 瓶颈

1. **本地模型思考模式**：`qwen3.5:9b` 默认思考，preflight 13.09s 且 `max_tokens=256` 时
   返回空内容；关闭思考（`reasoning_effort=none`）后 0.30s。默认 `deadline_sec=20` 对思考
   模型偏紧，部署本地模型时必须显式设置 `reasoning_effort=none` 或调大 deadline。
2. **本地模型延迟**：关闭思考后 triage 平均 5.03s / P95 6.95s，report 平均 16.65s /
   P95 26.36s；DeepSeek 分别 1.12s/1.59s 与 3.26s/4.27s。单次扫描最多 12 组 triage 调用时
   本地延迟会叠加（本次逐样本评测未并发）。
3. **Schema/提示词自伤**：`<地址>` 占位符与 `SAFE` 禁用词导致本地 10/84、DeepSeek 4/84
   次本可成功的调用被拒绝，直接拉低 Schema 通过率与标签一致率。
4. **标签边界歧义**：`missing_credentials` vs `protected_or_throttled`（302 登录墙）、
   `not_applicable` vs `evidence_insufficient`（无登录页）、`oast_unreachable` vs
   `evidence_insufficient`（无回调）在两个模型上系统性出错。

### 需要立刻修的缺陷（按优先级）

1. **P0 — Triage 提示词示例 `--oast --oast-host <地址>` 与自身 flag 校验冲突**：示例含中文
   占位符，两个模型都会照抄并被 `safe_action_flag` 拒绝（本地 2 条、DeepSeek 4 条）。应把示例
   改为合法值（如 `--oast-host 127.0.0.1`）或在提示词中明确不要输出占位符。
2. **P0 — Report URL 正则未以中文标点断词**：`http://127.0.0.1:18080/（指纹识别为` 被误判为
   编造 URL，导致 DeepSeek R-08 无谓重试。应把 `（），。；：、！？【】《》` 等中文标点纳入 URL
   终止符。
3. **P1 — Triage 禁用词规则误伤引用 `SAFE` 的 rationale**：`no_evidence` 样本的证据文本本身
   含“插件自判 SAFE”，模型在 rationale 中复述即被 `invalid_output` 拒绝（本地 8/84）。
   建议在提示词中要求不要复述 SAFE 一词，或让 Schema 仅拒绝标签/判定字段中的禁用词，
   而不是 rationale 中的引用语境。
4. **P1 — 标签边界定义/示例不足**：在 triage 提示词中补充 302 `/login`→`missing_credentials`、
   无登录页→`not_applicable`、OAST 无回调→`oast_unreachable` 的正反例，减少系统性偏移。
5. **P2 — 本地思考模型默认值**：在本地 Ollama 预设/文档中明确 `qwen3.5:9b` 需
   `reasoning_effort=none`，避免默认 20s deadline 超时。
6. **P2 — 报告合规语义校验**：本地 R-12 把“合规缺口”写成“符合合规要求”；可在校验或提示词
   中约束“合规缺口只能表述为违反/不符合/待整改”，避免语义反转。

> 本次未修改上述产品校验/提示词/评测集（保持对 v2.6.0 现有实现的真实评测）；以上为实测发现，
> 修复后需重跑 `eval_ai_live.py` 与 `eval_ai.py --mock --check` 复核指标。

## 7. DeepSeek key 文件安全提醒

- `D:\HZR_PROJECTS\ruoyi-scan\deepseek_API.txt` 位于仓库工作树内；已确认 `git ls-files` 未跟踪，
  且已在 `.gitignore` 增加 `deepseek_API.txt`（`git check-ignore` 命中）。
- 本次评测只在进程内读取该文件到 `RUOYI_AI_API_KEY`，配置只写 `api_key_env` 引用；扫描
  `artifacts/` 与 `docs/` 未发现 key 明文（0 命中），doctor/评测日志均未输出 key。
- **请尽快把该文件移出仓库工作树（如本地安全目录）或删除**；若该 key 曾进入过共享/提交历史，
  建议在 DeepSeek 控制台轮换。

## 8. 原始审计与产物索引

| 内容 | 路径 |
|---|---|
| 本地评测汇总（合并 triage+report） | `artifacts/v260_live_eval/summary_combined.json` |
| 本地 triage 逐条输出 / 失败样本（含完整 prompt/raw） | `artifacts/v260_live_eval/triage_raw.jsonl`、`triage_failures.json` |
| 本地 report 逐条输出 / 失败样本 | `artifacts/v260_live_eval/report_raw.jsonl`、`report_failures.json` |
| 本地审计（产品网关 `ai_audit.jsonl`） | `artifacts/v260_live_eval/audit.jsonl` |
| 本地评测日志 | `artifacts/v260_live_eval_triage.log`、`artifacts/v260_live_eval_report.log` |
| DeepSeek 评测汇总 | `artifacts/v260_live_eval_deepseek/summary.json` |
| DeepSeek triage/report 逐条与失败样本 | `artifacts/v260_live_eval_deepseek/triage_raw.jsonl`、`triage_failures.json`、`report_raw.jsonl`、`report_failures.json` |
| DeepSeek 审计 | `artifacts/v260_live_eval_deepseek/audit.jsonl` |
| DeepSeek 评测日志 | `artifacts/v260_live_eval_deepseek.log` |
| doctor 探测日志 | `artifacts/v260_live_ollama_doctor_default.log`、`v260_live_ollama_doctor_none.log`、`v260_live_deepseek_doctor.log` |
| 思考模式对照探针 | `artifacts/v260_live_thinking_probe.json` |
| 本地/DeepSeek 配置文件（仅 `api_key_env`，无 key） | `artifacts/v260_live_eval/home/.ruoyi-scan/ai.json`、`artifacts/v260_live_eval_deepseek/home/.ruoyi-scan/ai.json` |
| DeepSeek 价目与费用估算 | `artifacts/v260_live_deepseek_pricing.json`、`artifacts/v260_live_cost.json`、`artifacts/v260_live_deepseek_model_probe.json` |
| 评测脚本 | `scripts/eval_ai_live.py` |
