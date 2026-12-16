# v2.5 · GT v1.2 复跑（30 站 + G3 认证视角）

> 数据：`data/verdict_experiment_gt_v12.json`（GT v1.2，369 条，30 站）；
> 报告：`data/verdict_experiment/blind_v25/`（v2.5 代码重扫）；
> 生成：`python scripts/check_gt_v25.py --emit docs/verdict_experiment_v2.5.md`。

## 口径声明（必须连同数字一起读）

- **effective_rate** = `(CONFIRMED + SAFE) / 候选判定项`；候选判定项 = GT 覆盖且本轮扫描**实际加载**（报告里出现该插件结果）的条目；GT `unknown` 标签条目不计入分母。
- **视角**：`anon` = 全部匿名报告（与 v2.1 的 56.47% 同口径，站点 10→30）；`auth` = 仅登录成功报告（G3 认证视角组）；`primary` = 有认证用认证，否则匿名。
- 二态 G1/G2 只在分析层折叠，不改变扫描器运行时的三态语义；G3 是认证视角数据集，不是第四种判定折叠。
- GT v1.2 独立探测：`python scripts/probe_gt.py`（写 `data/verdict_experiment/gt_v12/`），构建：`python scripts/verdict_experiment.py --build-gt-v12`。
- v1.2 对 GT 的修正（均来自独立探测/靶场已知事实，不读扫描器结论）：Druid 弱口令必须真登录成功（不是页面存在）；补充 `/index.bak`、`/config.old` 备份路径；302/401/403 登录墙标记为不可判定；C3 蜜罐诱饵标 safe；Spring Cloud Config 通配响应不当作Actuator/备份文件；批量未授权插件由 actuator 探针映射。

## 数据集

| 视角 | 可评估站点 | GT 条目 | 可判定条目 | CONFIRMED | SAFE | UNKNOWN | 有效判定率 |
|---|---:|---:|---:|---:|---:|---:|---:|
| anon | 30 | 335 | 233 | 73 | 177 | 85 | 85.84% |
| auth | 10 | 117 | 44 | 45 | 64 | 8 | 90.91% |
| primary | 30 | 335 | 233 | 79 | 222 | 34 | 90.56% |

## 主结果（G0 三态；Wilson 95% 区间）

| 视角 | Precision | Precision Wilson 95% | Recall | Recall Wilson 95% | F1 | Youden J | TP/FP/FN/TN |
|---|---:|---|---:|---|---:|---:|---|
| anon | 90.91% | 80.42%–96.05% | 100.00% | 92.86%–100.00% | 0.9524 | 0.9667 | 50/5/0/145 |
| auth | 100.00% | 89.85%–100.00% | 94.44% | 81.86%–98.46% | 0.9714 | 0.9444 | 34/0/2/4 |
| primary | 91.80% | 82.21%–96.45% | 96.55% | 88.27%–99.05% | 0.9412 | 0.9328 | 56/5/2/148 |

## G3：requires_auth 插件确定结论率（auth 视角）

- 插件：POST型报错注入（dept）, POST型报错注入（role）, 时间盲注（dept）
- 确定结论率：**100.00%**（20/20；目标 ≥ 70%）
- 未确定原因：{}
- 说明：时间盲注（dept）是 `--time-based` 显式开启的插件，默认不加载，未进入本分母；当前分母为默认加载的 role/dept 两个 requires_auth 插件。
- G3 SAFE 误报：0（要求 0）
- 说明：primary 视角把未登录站点的 requires_auth 结果也计入了 20/54；G3 验收只看 auth 视角（有真实登录成功的站点）。

## 三组对照（G0/G1/G2，primary 视角）

| 组 | 判定口径 | Precision | Recall | F1 | Specificity | Youden J | TP/FP/FN/TN |
|---|---|---:|---:|---:|---:|---:|---|
| G0 | 三态（原始） | 91.80% | 96.55% | 0.9412 | 96.73% | 0.9328 | 56/5/2/148 |
| G1 | 二态·保守（UNKNOWN→SAFE） | 91.80% | 91.80% | 0.9180 | 97.09% | 0.8890 | 56/5/5/167 |
| G2 | 二态·激进（UNKNOWN→CONFIRMED） | 71.08% | 96.72% | 0.8194 | 86.05% | 0.8277 | 59/24/2/148 |

## UNKNOWN 原因分布（primary 视角）

| 原因码 | 条数 |
|---|---:|
| `insufficient_evidence` | 8 |
| `auth_wall` | 7 |
| `no_lowpriv` | 7 |
| `denied` | 5 |
| `endpoint_absent` | 5 |
| `no_session` | 2 |

## GT 标签 × 扫描器状态（primary）

| GT 标签 | CONFIRMED | SAFE | UNKNOWN | MISSING |
|---|---:|---:|---:|---:|
| vulnerable | 56 | 2 | 3 | 0 |
| safe | 5 | 148 | 19 | 0 |
| unknown | 18 | 72 | 12 | 0 |

## 逐站结果（primary，按站点）

| 站点 | 条目 | G0 Youden J | 采用报告 |
|---|---:|---:|---|
| A2 | 8 | -1.000 | `data/verdict_experiment/blind_v25/A2-anon/report.json` |
| C1-1 | 6 | 1.000 | `data/verdict_experiment/blind_v25/C1-1-anon/report.json` |
| C1-2 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C1-2-anon/report.json` |
| C1-3 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C1-3-anon/report.json` |
| C1-4 | 8 | -0.250 | `data/verdict_experiment/blind_v25/C1-4-anon/report.json` |
| C2-1a | 8 | 1.000 | `data/verdict_experiment/blind_v25/C2-1a-anon/report.json` |
| C2-1b | 6 | 1.000 | `data/verdict_experiment/blind_v25/C2-1b-anon/report.json` |
| C2-2 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C2-2-anon/report.json` |
| C2-3 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C2-3-anon/report.json` |
| C3 | 8 | -0.500 | `data/verdict_experiment/blind_v25/C3-anon/report.json` |
| C4-2 | 9 | 1.000 | `data/verdict_experiment/blind_v25/C4-2-anon/report.json` |
| C4-3 | 9 | 1.000 | `data/verdict_experiment/blind_v25/C4-3-anon/report.json` |
| C4-4 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C4-4-anon/report.json` |
| C4-5 | 8 | 0.000 | `data/verdict_experiment/blind_v25/C4-5-anon/report.json` |
| C4-6 | 8 | -0.125 | `data/verdict_experiment/blind_v25/C4-6-anon/report.json` |
| D1 | 8 | 0.000 | `data/verdict_experiment/blind_v25/D1-anon/report.json` |
| R1 | 10 | 0.333 | `data/verdict_experiment/blind_v25/R1-auth/report.json` |
| R10 | 10 | 1.000 | `data/verdict_experiment/blind_v25/R10-anon/report.json` |
| R11 | 8 | 0.000 | `data/verdict_experiment/blind_v25/R11-anon/report.json` |
| R12 | 10 | 0.000 | `data/verdict_experiment/blind_v25/R12-auth/report.json` |
| R2 | 10 | 0.000 | `data/verdict_experiment/blind_v25/R2-auth/report.json` |
| R3 | 10 | 1.000 | `data/verdict_experiment/blind_v25/R3-auth/report.json` |
| R4 | 10 | 0.000 | `data/verdict_experiment/blind_v25/R4-auth/report.json` |
| R5 | 10 | 1.000 | `data/verdict_experiment/blind_v25/R5-auth/report.json` |
| R6 | 10 | 0.000 | `data/verdict_experiment/blind_v25/R6-auth/report.json` |
| R7 | 10 | 0.000 | `data/verdict_experiment/blind_v25/R7-auth/report.json` |
| R9 | 10 | 1.000 | `data/verdict_experiment/blind_v25/R9-auth/report.json` |
| lab-ruoyi-safe | 54 | 0.000 | `data/verdict_experiment/blind_v25/lab-ruoyi-safe-anon/report.json` |
| lab-ruoyi-vuln | 27 | 0.000 | `data/verdict_experiment/blind_v25/lab-ruoyi-vuln-auth/report.json` |
| lab-spring-vuln | 20 | 0.000 | `data/verdict_experiment/blind_v25/lab-spring-vuln-anon/report.json` |

## 结论与适用边界

- 主口径（primary）有效判定率 **90.56%**，匿名口径 85.84%，认证视角 90.91%。
- 主口径 Precision 91.80%（Wilson 下界 82.21%），未低于 v2.1 的 80% 目标。
- G3 认证视角的 requires_auth 确定结论率 100.00%，证明认证编排把「缺少高权会话」的 UNKNOWN 真正转成了可判定结论（不是放宽判据）。
- GT 条目来自自建靶场与独立探测，结论不外推到生产环境；GT 只覆盖探过的项，GT 未覆盖的扫描器结果不计入混淆矩阵。
- 匿名口径下大量 UNKNOWN 来自登录墙（auth_wall）：这是匿名视角的真实边界，认证视角用同一 GT 重新测量其可判定性。
