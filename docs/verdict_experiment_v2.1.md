# v2.1 · 三态 vs 二态对照实验（R 系列 10 站 / v2.1 代码重跑 / GT v1.1）

## 实验假设

**H1**：在自建靶场 GT 上，三态判定（CONFIRMED / SAFE / UNKNOWN）相对二态判定，
在**不显著抬高漏报**的前提下显著降低误报，综合判别能力（Youden J）更高。

## 数据集

- 报告目录：`data/verdict_experiment/blind_v21`（仅匿名报告：True）
- GT 站点：30，可评估：10
- 评估条目：85
- GT 标签构成：{'safe': 67, 'vulnerable': 18}
- 扫描器状态构成：{'CONFIRMED': 11, 'MISSING': 7, 'SAFE': 30, 'UNKNOWN': 37}
- UNKNOWN 率：43.53%
- 假阴性藏匿率（GT 真漏洞中被标 UNKNOWN 的比例）：5.56%

## UNKNOWN 归因交叉（WP-1）

| 原因码 | 条数 |
|---|---:|
| `auth_wall` | 35 |
| `denied` | 1 |
| `insufficient_evidence` | 1 |

### GT 标签 × 扫描器状态

| GT 标签 | CONFIRMED | SAFE | UNKNOWN | MISSING |
|---|---:|---:|---:|---:|
| vulnerable | 7 | 9 | 1 | 1 |
| safe | 4 | 21 | 36 | 6 |
| unknown | 0 | 0 | 0 | 0 |

### UNKNOWN 原因 × GT 标签（回答「多少 UNKNOWN 其实是真漏洞」）

| 原因码 | GT vulnerable | GT safe | GT unknown |
|---|---:|---:|---:|
| `auth_wall` | 0 | 35 | 0 |
| `denied` | 1 | 0 | 0 |
| `insufficient_evidence` | 0 | 1 | 0 |

> 若 `GT vulnerable` 列在某原因码下为 0，说明该原因下的 UNKNOWN 没有 GT 真漏洞被藏起来；
> 若不为 0，则该数字就是「被降级掉的正确答案」的实测条数。
> 注意：本表只统计 GT 覆盖到的 UNKNOWN（当前 57 条）；全量 567 条 UNKNOWN 的归因见
> `python scripts/unknown_audit.py`。

## 三组判定口径

| 组 | 判定口径 | Precision | Recall | F1 | Specificity | Youden J | TP/FP/FN/TN |
|---|---|---:|---:|---:|---:|---:|---|
| G0 | 三态（原始） | 63.64% | 41.18% | 0.5000 | 87.10% | 0.2827 | 7/4/10/27 |
| G1 | 二态·保守（UNKNOWN→SAFE） | 63.64% | 38.89% | 0.4828 | 94.03% | 0.3292 | 7/4/11/63 |
| G2 | 二态·激进（UNKNOWN→CONFIRMED） | 16.67% | 44.44% | 0.2424 | 40.30% | -0.1526 | 8/40/10/27 |

## 样本量与置信区间（Wilson 95%）

| 组 | 正样本数(GT vulnerable) | 负样本数(GT safe) | Precision 及其区间 | Recall 及其区间 |
|---|---:|---:|---|---|
| G0 | 17 | 31 | 63.64%（35.38%–84.83%） | 41.18%（21.61%–63.99%） |
| G1 | 18 | 67 | 63.64%（35.38%–84.83%） | 38.89%（20.30%–61.38%） |
| G2 | 18 | 67 | 16.67%（8.70%–29.58%） | 44.44%（24.56%–66.28%） |

> 正样本只有个位数时，区间比点估计更接近事实：**不要**用「precision 高于 X%」这种话下结论，
> 除非区间下界也高于 X。这正是 v1.7 报告被要求补区间的原因。


## 结论（按实际数据，不美化）

G0 的 Youden J 与 G1 相差 **-0.0465**，**本数据集不支持 H1 的强形式**：保守二态折叠（UNKNOWN→SAFE）的 P/R 与三态相同，J 甚至略高。三态的价值应表述为「可解释性与风险分层」——它把 UNKNOWN 与 SAFE 分开，避免把 37 条未判定（占 43.5%）伪装成“确认不存在”，而不是在本 GT 上提高 J。
G2（UNKNOWN→CONFIRMED）的 Precision 为 16.67%、J 为 -0.1526，显著差于 G0/G1——激进折叠会把“测不了”批量变成误报，直接验证项目坚持三态的动机。

## 逐站结果（三组 Youden J）

| 站点 | 条目 | G0 | G1 | G2 | 报告 |
|---|---:|---:|---:|---:|---|
| A2 | 0 | — | — | — | 无报告，跳过 |
| C1-1 | 0 | — | — | — | 无报告，跳过 |
| C1-2 | 0 | — | — | — | 无报告，跳过 |
| C1-3 | 0 | — | — | — | 无报告，跳过 |
| C1-4 | 0 | — | — | — | 无报告，跳过 |
| C2-1a | 0 | — | — | — | 无报告，跳过 |
| C2-1b | 0 | — | — | — | 无报告，跳过 |
| C2-2 | 0 | — | — | — | 无报告，跳过 |
| C2-3 | 0 | — | — | — | 无报告，跳过 |
| C3 | 0 | — | — | — | 无报告，跳过 |
| C4-2 | 0 | — | — | — | 无报告，跳过 |
| C4-3 | 0 | — | — | — | 无报告，跳过 |
| C4-4 | 0 | — | — | — | 无报告，跳过 |
| C4-5 | 0 | — | — | — | 无报告，跳过 |
| C4-6 | 0 | — | — | — | 无报告，跳过 |
| D1 | 0 | — | — | — | 无报告，跳过 |
| R1 | 9 | 1.000 | 1.000 | 0.125 | `data/verdict_experiment/blind_v21/R1-anon/report.json` |
| R10 | 8 | 0.000 | 0.000 | 0.000 | `data/verdict_experiment/blind_v21/R10-anon/report.json` |
| R11 | 8 | 0.000 | 0.000 | 0.000 | `data/verdict_experiment/blind_v21/R11-anon/report.json` |
| R12 | 0 | — | — | — | 无报告，跳过 |
| R2 | 9 | 1.000 | 1.000 | 0.125 | `data/verdict_experiment/blind_v21/R2-anon/report.json` |
| R3 | 9 | 1.000 | 1.000 | 0.125 | `data/verdict_experiment/blind_v21/R3-anon/report.json` |
| R4 | 9 | 1.000 | 1.000 | 0.125 | `data/verdict_experiment/blind_v21/R4-anon/report.json` |
| R5 | 9 | 1.000 | 1.000 | 0.125 | `data/verdict_experiment/blind_v21/R5-anon/report.json` |
| R6 | 8 | 0.133 | 0.133 | 0.133 | `data/verdict_experiment/blind_v21/R6-anon/report.json` |
| R7 | 8 | -0.500 | -0.500 | -0.500 | `data/verdict_experiment/blind_v21/R7-anon/report.json` |
| R9 | 8 | 0.000 | 0.000 | 0.000 | `data/verdict_experiment/blind_v21/R9-anon/report.json` |
| lab-ruoyi-safe | 0 | — | — | — | 无报告，跳过 |
| lab-ruoyi-vuln | 0 | — | — | — | 无报告，跳过 |
| lab-spring-vuln | 0 | — | — | — | 无报告，跳过 |

## 适用边界

- 数据来自自建靶场与匿名视角，不能外推到生产环境；
- GT 只覆盖手工探过的项，GT 未覆盖的结果不计入混淆矩阵；当前 GT 表 30 个站点中 10 个有报告，20 个无报告（跳过）；
- 二态 G1/G2 是分析层折叠，不改变扫描器运行时的三态语义；
- 正样本仅 17 条，结论必须连同上表的区间一起读；
- 若 G0 的 Youden J 不高于 G1/G2，应如实写入报告并分析三态的成本，不得美化。
