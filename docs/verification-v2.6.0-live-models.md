# v2.6.0 真模型评测（WP-B Triage v2 / WP-C Report v2）

> 评测对象：v2.6.0 工作树 @ `7eb88ce`（提示词 `triage-v2.2.0` / `report-v2.2.0`，含 F1–F5 / D5 修复）。
> 评测集：`data/ai_eval/triage_v1.jsonl`（276 条，14 种原因码）与
> `data/ai_eval/report_facts_v1.jsonl`（12 条）。
> 真实模型：
> - 本地 Ollama `qwen3.5:9b`（`127.0.0.1:11434`，RTX 4060 Ti 8GB，28%/72% CPU/GPU）
> - 云端 DeepSeek 官方 API（`https://api.deepseek.com/v1`，请求模型名 `deepseek-chat`，
>   服务端实际返回模型 `deepseek-flash` / `DeepSeek-V4.1-Flash-1017`）
>
> 评测时间（本轮 v2.2.0 重测）：2026-12-21 17:01–17:12（北京时间）。
> 原始审计/逐条输出：`artifacts/v260_live_eval_v220/`、`artifacts/v260_live_eval_deepseek_v220/`。
>
> 上一轮 v2.1.0 基线（修复前）保留在 `artifacts/v260_live_eval/`、`artifacts/v260_live_eval_deepseek/`，
> 本文所有对比表同时列出两轮数字，便于核对 F1–F5 修复效果。

## 0. 本轮重测说明（与 v2.1.0 基线的差异）

- 只重跑了真模型评测，**未修改评测集、校验规则（仅新增/收紧，未放宽）与产品默认行为**。
- 脚本改动 1 处：`scripts/eval_ai_live.py` 的 `_setup_runtime()` 在生成评测配置时显式写入
  `features.triage_llm: true`。原因：D5 之后 `triage_llm` 产品默认 `False`（只走确定性映射），
  评测脚本必须显式开启才能测到 84 条 LLM 触发样本；产品默认（`config/ai_settings.py`
  `DEFAULT_FEATURES['triage_llm'] = False`）未改。
- 本地 `qwen3.5:9b` 仍使用 `--reasoning-effort none`；DeepSeek 仍 `--reasoning-effort default`。
- 本轮 DeepSeek 运行时段为北京时间 17:01–17:03（09:01–09:03 UTC 周一），属 **peak** 时段
  （见 §5 成本）。
- 单轮运行，每个模型各跑一遍（未重复采样，延迟数字有单次波动，见 §2/§3 表）。

## 1. 方法与配置（如实记录）

- **本地模型必须关闭思考模式**：`qwen3.5:9b` 默认是思考模型。直连 `/v1/chat/completions`
  用 `prompts/ai/preflight.md`（`max_tokens=256`）实测：默认思考模式 **13.09s 返回空 content
  （finish_reason=length，256 completion tokens）**；加 `reasoning_effort: "none"` 后 **0.30s
  返回 `OK`**（`artifacts/v260_live_thinking_probe.json`）。产品网关原生支持该字段
  （`RUOYI_AI_REASONING_EFFORT=none` 或配置 `reasoning_effort: "none"`），因此本地评测使用
  `--reasoning-effort none`；`--ai-setup --preset ollama` 现已默认写入
  `reasoning_effort=none` / `timeout_sec=120` / `deadline_sec=120`（F5，只在槽位缺失或仍为内置
  默认值时才写，不覆盖用户手工调过的值）。
- 本地模型评测配置：`timeout_sec=120`、`deadline_sec=120`、`max_calls=200`、
  `budget_tokens=5,000,000`、`reasoning_effort=none`、无缓存目录（确保每次真实调用）、
  `audit_log` 写入各自 out-dir；`--ai-doctor` 探测结果（v2.1.0 轮）：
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
# 本地 qwen3.5:9b（triage 与 report 分两次跑，写入同一 out-dir；脚本会自动开启 triage_llm 供评测）
python scripts/eval_ai_live.py --provider ollama --base-url http://127.0.0.1:11434/v1 `
  --model qwen3.5:9b --reasoning-effort none --suite triage --out-dir artifacts/v260_live_eval_v220
python scripts/eval_ai_live.py --provider ollama --base-url http://127.0.0.1:11434/v1 `
  --model qwen3.5:9b --reasoning-effort none --suite report --out-dir artifacts/v260_live_eval_v220

# DeepSeek 官方 API（key 只进进程环境，配置只写 api_key_env）
python scripts/eval_ai_live.py --provider deepseek --base-url https://api.deepseek.com/v1 `
  --model deepseek-chat --api-key-file deepseek_API.txt --reasoning-effort default `
  --suite all --out-dir artifacts/v260_live_eval_deepseek_v220
```

> 注：本地两次运行后 `summary.json` 只保留最后一次 suite；已将 triage/report 的汇总合并到
> `artifacts/v260_live_eval_v220/summary_combined.json`（并保留 `summary_triage.json`、
> `summary_report.json` 与两份审计 `audit_triage.jsonl`、`audit_report.jsonl`）。
> DeepSeek 一次 `--suite all` 完成，`summary.json` 同时包含两套指标。

## 2. Triage v2 真模型结果（276 条）

| 指标 | mock 基线 | 本地 `qwen3.5:9b` v2.1.0 | 本地 `qwen3.5:9b` v2.2.0 | DeepSeek v2.1.0 | DeepSeek v2.2.0 |
|---|---|---|---|---|---|
| 标签一致率（276 条整体） | 1.0000 | 0.9493 | **1.0000**（276/276） | 0.9710 | **1.0000**（276/276） |
| Wilson 95% 下限 | 0.9863 | 0.9167 | **0.9863** | 0.9439 | **0.9863** |
| 标签一致率（仅 LLM 触发的 84 条） | 1.0000 | 0.8333（70/84） | **1.0000**（84/84） | 0.9048（76/84） | **1.0000**（84/84） |
| Schema 通过率（按样本 276） | 1.0000 | 0.9638 | **1.0000** | 0.9855 | **1.0000** |
| Schema 通过率（按 LLM 调用 84） | 1.0000 | 0.8810（74/84） | **1.0000**（84/84） | 0.9524（80/84） | **1.0000**（84/84） |
| 拒答率（按 LLM 调用） | 0.0000 | 0.0000 | **0.0000** | 0.0000 | **0.0000** |
| 非法 JSON 率（按成功调用） | 0.0000 | 0.0000 | **0.0000** | 0.0000 | **0.0000** |
| 实际触发 LLM 的条数占比 | 84/276 = 30.43% | 84/276 = 30.43% | **84/276 = 30.43%** | 84/276 = 30.43% | **84/276 = 30.43%** |
| 规则兜底占比（全部 276 条） | 192/276 = 69.57% | 202/276 = 73.19% | **192/276 = 69.57%** | 196/276 = 71.01% | **192/276 = 69.57%** |
| 规则兜底占比（LLM 触发 84 条） | 0/84 = 0% | 10/84 = 11.90% | **0/84 = 0%** | 4/84 = 4.76% | **0/84 = 0%** |
| LLM 调用平均延迟 | —（mock） | 5,025.11 ms | **5,902.87 ms** | 1,120.88 ms | **1,128.89 ms** |
| LLM 调用 P95 延迟 | —（mock） | 6,952 ms | **7,235 ms** | 1,592 ms | **1,563 ms** |
| 单样本端到端平均/P95（含 192 条规则样本） | — | 1,531.21 / 6,210 ms | **1,799.07 / 6,636 ms** | 343.50 / 1,410 ms | **345.99 / 1,294 ms** |
| Token（input / output） | — | 68,177 / 7,130 | **105,893 / 9,539** | 69,903 / 8,635 | **106,359 / 9,065** |

说明：
- 276 条中 192 条（69.57%）是 14 种原因码的确定性映射样本，两个模型均 **100% 一致**，
  且 **0 次模型调用**（`triage_raw.jsonl` 中 192 条 `llm_calls=0`、`source=rule`；
  审计里只有 84 条 triage 调用记录）。差异全部集中在 84 条
  `insufficient_evidence / no_evidence / unclassified` 样本上（占 30.43%），本轮两个模型
  **84/84 全部一致且全部通过 Schema**。
- F1（`<地址>` 占位符）修复后 `invalid_action_flag` 归零：两模型 `error_histogram` 均为空。
- F3（禁用词误伤 rationale）修复后 `invalid_output` 归零；`_FORBIDDEN_ALLOWED_RE`
  只放行“插件判定为 SAFE / 引号中的 SAFE”这类引用语境，其余位置仍拒绝，判定字段仍严格拦截。
- F4（标签边界）补入 302 `/login`→`missing_credentials`、无登录页→`not_applicable`、
  OAST 无回调→`oast_unreachable` 等正反例后，上一轮的系统性标签偏移（本地 12 条、DeepSeek 4 条）
  本轮全部消失。
- 代价：提示词 v2.2.0 增加了边界定义与示例，triage 输入 token 明显上升
  （本地 68,177 → 105,893，+55.3%；DeepSeek 69,903 → 106,359，+52.2%），输出 token 小幅上升。
  延迟随之略增：本地平均 5.03s → 5.90s（P95 6.95s → 7.24s）；DeepSeek 基本持平
  （1.12s → 1.13s，P95 1.59s → 1.56s）。
- 口径提醒：样本量小（84 条 LLM 触发、每模型单轮），`1.0000` 只代表本评测集本次结果，
  不构成对所有真实 UNKNOWN 证据的统计保证；mock 基线 `eval_ai.py --mock --check` 仍为 1.0 / 0.9863。

## 3. Report v2 真模型结果（12 条）

12 条中 R-01/R-02（全 SAFE/空结果）按设计跳过 LLM，实际请求 LLM 的为 10 条。

| 指标 | mock 基线 | 本地 `qwen3.5:9b` v2.1.0 | 本地 `qwen3.5:9b` v2.2.0 | DeepSeek v2.1.0 | DeepSeek v2.2.0 |
|---|---|---|---|---|---|
| LLM 请求样本 / 跳过空样本 | 10 / 2 | 10 / 2 | **10 / 2** | 10 / 2 | **10 / 2** |
| 最终 ready（引用校验通过并采用 LLM 输出） | 10/10（1.0） | 10/10（1.0） | **10/10（1.0）** | 10/10（1.0） | **10/10（1.0）** |
| 首次尝试 Schema 通过率 | 1.0 | 1.0（10/10） | **1.0（10/10）** | 0.8（8/10） | **0.9（9/10）** |
| 引用校验通过率（按样本/按调用） | 1.0 / 1.0 | 1.0 / 1.0 | **1.0 / 1.0** | 首次 0.8 / 0.8333；重试后 1.0 | 首次 **0.9 / 0.9091**；重试后 **1.0** |
| 数字一致性（按样本/按调用） | 1.0 / 1.0 | 1.0 / 1.0 | **1.0 / 1.0** | 1.0 / 1.0 | **1.0 / 1.0** |
| 编造 CVE 数（出现次数/样本） | 0 / 0 | 0 / 0 | **0 / 0** | 0 / 0 | **0 / 0** |
| 编造 URL 数（出现次数/样本） | 0 / 0 | 0 / 0 | **0 / 0** | 1 / 1（校验器误报） | **0 / 0** |
| 不存在的 ref_id（模型编造） | 0 | 0 | **0** | 1 次（R-03 首轮 F1/F2，重试修正） | **1 次（R-03 首轮 F1/F2，重试修正）** |
| 重试率（调用数 > 1 的样本） | — | 0.0（0/10） | **0.0（0/10）** | 0.2（2/10） | **0.1（1/10）** |
| LLM 调用平均/P95 延迟 | —（mock） | 16,648 / 26,358 ms | **14,131 / 19,546 ms** | 3,257.17 / 4,266 ms | **2,637.27 / 3,328 ms** |
| 单样本端到端平均/P95 | — | 16,685.4 / 26,365 ms | **14,164.6 / 19,565 ms** | 3,910.2 / 7,185 ms | **2,905.0 / 5,521 ms** |
| Token（input / output） | — | 14,300 / 2,827 | **15,480 / 3,021** | 15,742 / 6,630 | **15,602 / 6,343** |

**事实核对结论**：
- F2（URL 中文标点断词）修复后：DeepSeek R-08 一次通过（1 次调用），两模型
  `fabricated_url_occurrences` 均为 0，不再有“校验器把 `http://127.0.0.1:18080/（指纹识别为`
  当成编造 URL”的误报与无谓重试。
- F5（合规语义反转）修复后：本地 R-12 的 `compliance_gap` 本轮为
  `"违反等保 2.0 8.1.4；不符合 OWASP A01:2021"`（上一轮为“符合…合规要求”）；对两模型全部
  `narrative` / `compliance_gap` 做“符合/满足（非否定）”扫描为 **0 命中**。
  校验器新增的 `compliance_inversion` 规则作为兜底（判定输出出现“符合…合规要求”即拒绝）。
- 本地 10 条全部一次通过（Schema / 引用 / 数字 / 合规语义均未触发问题），未发现编造 CVE、URL、
  插件名或漏洞数。
- DeepSeek 唯一失败仍是 R-03 首轮：`confirmed=[]` 时仍为 UNKNOWN 项编造 `ref_id: F1/F2`，
  被 `invalid_ref` 拦截，修复重试后输出 `key_findings: []` 并通过（`final_ready=1.0`）。
  这是模型行为，校验器按预期工作。

## 4. 失败样本原始输入/输出（本轮）

本轮两模型 **Triage 均无失败样本**（`triage_failures.json` 为空数组 `[]`）。
Report 仅 DeepSeek R-03 首轮失败（见 §4.1），其余无失败。
完整 prompt 与 raw output 见：
`artifacts/v260_live_eval_v220/report_failures.json`（空）、
`artifacts/v260_live_eval_deepseek_v220/report_failures.json`；
逐条输出见各自 `triage_raw.jsonl` / `report_raw.jsonl`。

### 4.1 DeepSeek Report R-03：编造 `ref_id`（事实包无 CONFIRMED）

输入事实包要点：`confirmed: []`，`unknown.total: 2`（`insufficient_evidence` 与
`brute_blocked`），`vuln_count: 0`。模型首轮仍把 2 个 UNKNOWN 项写成 `key_findings`
（`ref_id: F1/F2`）并放进 `remediation_plan`：

```json
{
  "narrative": "本次对 http://127.0.0.1:18080/ 的扫描识别目标为 Ruoyi 4.7.8（指纹置信度 1.0）...确认漏洞 0 个...另有 2 项处于未知状态...",
  "key_findings": [
    {"ref_id": "F1", "summary": "POST 型报错注入（dept）...", "priority": "medium"},
    {"ref_id": "F2", "summary": "弱口令爆破检测项 ...", "priority": "medium"}
  ],
  "remediation_plan": [
    {"priority": 1, "action": "...", "ref_ids": ["F1"]},
    {"priority": 2, "action": "...", "ref_ids": ["F2"]}
  ]
}
```

失败模式：事实包没有 CONFIRMED 条目（无 `F1/F2`），模型把 UNKNOWN 项当成发现编造了
`ref_id`；产品校验返回 `invalid_ref`，修复重试后输出 `key_findings: []` 并通过。
（与 v2.1.0 基线同一行为，未因提示词 v2.2.0 消失，说明该项属于模型固有倾向，靠校验器 + 重试兜底。）

### 4.2 上一轮（v2.1.0）已修复的缺陷对照

| 编号 | v2.1.0 失败模式 | 修复 | v2.2.0 实测 |
|---|---|---|---|
| F1 | 照抄提示词示例 `--oast --oast-host <地址>` → `invalid_action_flag`（本地 2、DeepSeek 4） | 提示词示例改为合法值 `--oast --oast-host 127.0.0.1`，并明确不要输出占位符 | 两模型 `invalid_action_flag` 0 次 |
| F2 | `_URL_RE` 未在中文标点断词 → R-08 误报 `fabricated_url` 并重试 | 正则终止符加入 `（），。；：、！？【】《》「」『』` 等 | 两模型 `fabricated_url` 0 次；DeepSeek R-08 一次通过 |
| F3 | rationale 复述“插件判定为 SAFE”被禁用词规则整组拒绝（本地 8 条） | `_FORBIDDEN_ALLOWED_RE` 放行引用语境，判定字段仍严格 | 两模型 `invalid_output` 0 次 |
| F4 | 302 `/login`、无登录页、OAST 无回调等相邻标签系统性偏移（本地 12、DeepSeek 4） | 提示词补充边界定义与正反例 | 两模型标签一致率 276/276 |
| F5 | R-12 合规缺口语义反转；本地思考模型默认易超时 | 提示词固定否定表述 + 校验器 `compliance_inversion`；ollama preset 默认 `reasoning_effort=none` / `timeout_sec=120` / `deadline_sec=120` | R-12 表述正确；无超时 |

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

Peak 时段为 UTC 周一至周五 01:00–04:00、06:00–10:00（中国节假日除外）。本轮重测运行于
北京时间 17:01–17:03（09:01–09:03 UTC，周一），属 **peak**。网关未保留
`prompt_cache_hit_tokens` 明细，以下按全部输入 cache-miss 计（保守上界）：

| 套件 | input tokens | output tokens | Off-peak 估算 | Peak 估算（上界） |
|---|---:|---:|---:|---:|
| Triage（84 次调用） | 106,359 | 9,065 | $0.021393 | $0.042786 |
| Report（11 次调用，含 1 次重试） | 15,602 | 6,343 | $0.006146 | $0.012292 |
| **合计** | **121,961** | **15,408** | **$0.027539** | **$0.055078** |

- DeepSeek 本轮估算费用约 **$0.055**（peak 上界；若按 off-peak 为 $0.028），未计入极小的
  doctor/探针调用（约 100 tokens 级别）。较 v2.1.0 轮（$0.022 off-peak / $0.044 peak）上升
  主要来自 triage 提示词变长（input +52%）与本次运行处于 peak 时段。
- 本地 `qwen3.5:9b`：triage 105,893 in / 9,539 out，report 15,480 in / 3,021 out，合计
  121,373 in / 12,560 out，**API 费用 $0**（本地 GPU）。
- 明细：`artifacts/v260_live_cost_v220.json`（v2.1.0 基线保留在 `artifacts/v260_live_cost.json`）。

## 6. 结论：能不能用、瓶颈、遗留

### 能不能用

- **Triage v2（v2.2.0 提示词）**：本轮两个模型在 276 条上均 276/276 一致，84 条 LLM 触发样本
  全部一次通过 Schema、0 次规则兜底；确定性 192 条仍 100% 且 0 次模型调用。上一轮的四类
  问题（占位符、禁用词、标签边界、合规语义）均已消除。
  **D5 决策不变**：产品默认仍只走确定性映射（`triage_llm` 默认 `False`），LLM 分流必须显式
  开启，产物标注「AI 建议，仅供参考」。本轮结果说明“显式开启时”质量可用，但样本量小、
  仅单轮，不据此改变默认关闭的保守策略。
- **Report v2**：两个模型最终 10/10 ready，引用/数字/编造 CVE/编造 URL 全部为 0 问题；
  本地一次全过且无重试，DeepSeek 1 次 `invalid_ref` 被校验拦截并重试修正。本地延迟
  平均 14.13s / P95 19.55s（较上轮 16.65s / 26.36s 有下降），DeepSeek 平均 2.64s / P95 3.33s。
  仍建议作为可选侧车、带人工复核使用。

### 瓶颈与代价

1. **本地模型必须关思考**：`qwen3.5:9b` 默认思考模式 13.09s 返回空内容；需
   `reasoning_effort=none`（ollama preset 现已默认写入）或调大 deadline。
2. **本地模型延迟**：关闭思考后 triage 平均 5.90s / P95 7.24s，report 平均 14.13s / P95 19.55s；
   逐样本串行评测，单次扫描多组 triage 时延迟会叠加。
3. **提示词变长的 token 成本**：triage 输入 token +52%~55%，DeepSeek 单轮成本约 +25%（且本轮在 peak）。
4. **模型固有倾向**：DeepSeek 在 `confirmed=[]` 时仍倾向编造 `ref_id`（R-03），靠 `invalid_ref`
   + 重试兜底；属于可接受的已知行为，但会带来一次额外调用延迟。
5. **评测样本量有限**：triage 84 条 LLM 触发、report 10 条，单轮；真模型质量仍未进 CI。

### 遗留（未修，均不阻断）

- 思考型模型的 token 低估（Ollama 思考模式 `output_tokens` 只报 30 上下，预算计数器低估真实消耗）。
- 预算检查在调用前按“已累计用量 + prompt 估算”判断，可能多放一个响应。
- 上一份交接文档 §5 的低危项（重跑 `--ai-setup` 会重置手工开启的 `triage_llm`、F3 语境白名单略宽等）
  仍待后续处理。

## 7. DeepSeek key 文件安全提醒

- `D:\HZR_PROJECTS\ruoyi-scan\deepseek_API.txt` 位于仓库工作树内；已确认 `git ls-files` 未跟踪，
  且已在 `.gitignore` 增加 `deepseek_API.txt`（`git check-ignore` 命中）。
- 本次评测只在进程内读取该文件到 `RUOYI_AI_API_KEY`，配置只写 `api_key_env` 引用；扫描
  `artifacts/` 与 `docs/` 未发现 key 明文（0 命中），doctor/评测日志均未输出 key。
- 用户已说明测试完成后手动删除该文件；本会话未读取其内容、未写入任何配置/日志/报告/提交。

## 8. 原始审计与产物索引

| 内容 | 路径 |
|---|---|
| 本轮（v2.2.0）本地评测汇总（合并 triage+report） | `artifacts/v260_live_eval_v220/summary_combined.json` |
| 本轮本地 triage/report 逐条输出与失败样本 | `artifacts/v260_live_eval_v220/triage_raw.jsonl`、`triage_failures.json`、`report_raw.jsonl`、`report_failures.json` |
| 本轮本地审计（产品网关） | `artifacts/v260_live_eval_v220/audit_triage.jsonl`、`audit_report.jsonl` |
| 本轮本地评测日志 | `artifacts/v260_live_eval_v220_triage.log`、`artifacts/v260_live_eval_v220_report.log` |
| 本轮 DeepSeek 汇总/逐条/审计 | `artifacts/v260_live_eval_deepseek_v220/summary.json`、`triage_raw.jsonl`、`triage_failures.json`、`report_raw.jsonl`、`report_failures.json`、`audit.jsonl` |
| 本轮 DeepSeek 评测日志 | `artifacts/v260_live_eval_deepseek_v220.log` |
| 本轮成本明细 | `artifacts/v260_live_cost_v220.json` |
| 上一轮 v2.1.0 本地汇总/逐条/审计 | `artifacts/v260_live_eval/`（`summary_combined.json` 等） |
| 上一轮 v2.1.0 DeepSeek 汇总/逐条/审计 | `artifacts/v260_live_eval_deepseek/` |
| 上一轮 v2.1.0 日志 | `artifacts/v260_live_eval_triage.log`、`v260_live_eval_report.log`、`v260_live_eval_deepseek.log` |
| 上一轮 doctor 探测日志 | `artifacts/v260_live_ollama_doctor_default.log`、`v260_live_ollama_doctor_none.log`、`v260_live_deepseek_doctor.log` |
| 思考模式对照探针 | `artifacts/v260_live_thinking_probe.json` |
| 本地/DeepSeek 配置文件（仅 `api_key_env`，无 key） | `artifacts/v260_live_eval_v220/home/.ruoyi-scan/ai.json`、`artifacts/v260_live_eval_deepseek_v220/home/.ruoyi-scan/ai.json` |
| DeepSeek 价目与费用估算（v2.1.0） | `artifacts/v260_live_deepseek_pricing.json`、`artifacts/v260_live_cost.json`、`artifacts/v260_live_deepseek_model_probe.json` |
| 评测脚本 | `scripts/eval_ai_live.py` |
