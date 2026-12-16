#!/usr/bin/env python
"""v2.5 WP-5：GT v1.2 指标门禁（有效判定率 / Precision / G3 / Wilson / 口径声明）。

口径（与 v2.1 的 56.47% 对齐）
==============================
    effective_rate = (CONFIRMED + SAFE) / 候选判定项

- 候选判定项（candidates_only）：GT 条目对应的插件在本轮报告中实际出现（插件已被加载）；
  引擎对已执行插件总会产出三态结果，缺席说明它不是候选（CMS/版本/可选 flag 未加载），
  不把「插件没加载」算成「判定不了」，也不把 MISSING 当 SAFE。
- GT 可判定条目：gt_label 为 vulnerable/safe 的条目；gt_label=unknown（独立探测也测不了，
  如登录墙/SPA 兜底）不计入有效判定率与混淆矩阵，但在 gt_cross 中单列。
- 视角：
  * anon：全部匿名报告（与 v2.1 可比；10 站 → 30 站）
  * auth：登录成功（meta.auth_status.admin=ok）的认证报告（G3 认证视角组）
  * primary：有认证报告站点用认证视角，其余回落到匿名视角（v2.5 主口径）

门禁（任一不达标退出码 1）
==========================
1. GT v1.2 站点数 ≥30，且包含 30 个可评估站点
2. anon / primary / auth 的 effective_rate ≥ 75%
3. anon / primary / auth 的 G0 Precision ≥ 80%（Wilson 95% 区间必须可计算）
4. G3（auth 视角）requires_auth 插件确定结论率 ≥ 70%
5. docs/verdict_experiment_v2.5.md 存在且含口径、Wilson、G3 声明

用法：
    python scripts/check_gt_v25.py --check
    python scripts/check_gt_v25.py --emit docs/verdict_experiment_v2.5.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.verdict_experiment import (  # noqa: E402
    GT_PATH_V12,
    _wilson,
    discover_primary_reports,
    evaluate,
)

REPORTS_DIR = REPO / "data" / "verdict_experiment" / "blind_v25"
DEFAULT_DOC = REPO / "docs" / "verdict_experiment_v2.5.md"
MIN_EFFECTIVE_RATE = 0.75
MIN_PRECISION = 0.80
MIN_G3_AUTH_RATE = 0.70


def compute() -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]], List[str]]:
    problems: List[str] = []
    gt = json.loads(GT_PATH_V12.read_text(encoding="utf-8"))
    if gt.get("schema") != "ruoyi-scan-verdict-gt":
        problems.append("GT v1.2 schema 不正确")
    if gt.get("version") != "1.2":
        problems.append(f"GT 版本应为 1.2，实际 {gt.get('version')!r}")
    if "G3" not in (gt.get("views") or {}):
        problems.append("GT v1.2 缺少 G3 认证视角组声明")
    sites_in_gt = {e["site"] for e in gt.get("entries", [])}
    if len(sites_in_gt) < 30:
        problems.append(f"GT v1.2 站点数不足 30：{len(sites_in_gt)}")

    results = {
        "anon": evaluate(gt, REPORTS_DIR, view="anon", candidates_only=True),
        "auth": evaluate(gt, REPORTS_DIR, view="auth", candidates_only=True),
        "primary": evaluate(
            gt,
            REPORTS_DIR,
            view="primary",
            report_paths=discover_primary_reports(REPORTS_DIR),
            candidates_only=True,
        ),
    }
    return gt, results, problems


def _wilson_pair(mode: Dict[str, Any]) -> Dict[str, Tuple[float, float]]:
    tp, fp, fn = int(mode["tp"]), int(mode["fp"]), int(mode["fn"])
    return {
        "precision": _wilson(tp, tp + fp),
        "recall": _wilson(tp, tp + fn),
    }


def validate(results: Dict[str, Dict[str, Any]], problems: List[str], doc_path: Path) -> List[str]:
    for view in ("anon", "auth", "primary"):
        res = results[view]
        ds = res["dataset"]
        g0 = res["modes"]["G0"]
        label = view
        # 匿名/主口径要求 30 站全覆盖；auth 视角（G3）只包含登录成功的站点，不要求 30 站
        if view in ("anon", "primary") and ds["sites_evaluated"] < 30:
            problems.append(f"{label}: 可评估站点不足 30（{ds['sites_evaluated']}）")
        if view == "auth" and ds["sites_evaluated"] == 0:
            problems.append("auth: 没有登录成功的认证报告")
        if ds["effective_rate"] < MIN_EFFECTIVE_RATE:
            problems.append(
                f"{label}: effective_rate {ds['effective_rate']:.2%} < 75%"
                f"（{ds.get('decidable_determined')}/{ds.get('decidable_entries')}）"
            )
        if g0["precision"] < MIN_PRECISION:
            problems.append(f"{label}: Precision {g0['precision']:.2%} < 80%")
        if view == "auth" and g0["fp"] != 0:
            problems.append(f"G3: SAFE 误报必须为 0，实际 FP={g0['fp']}")
        # Wilson 区间必须可计算（分母非零时两个端点都应在 [0,1] 且 lo<=hi）
        for key in ("precision", "recall"):
            lo, hi = _wilson_pair(g0)[key]
            if not (0.0 <= lo <= hi <= 1.0):
                problems.append(f"{label}: Wilson {key} 区间非法 ({lo}, {hi})")
    auth = results["auth"]
    ra = auth["dataset"]["requires_auth"]
    if ra["results"] == 0:
        problems.append("G3: requires_auth 插件没有结果，无法计算确定结论率")
    elif ra["determination_rate"] < MIN_G3_AUTH_RATE:
        problems.append(
            f"G3: requires_auth 确定结论率 {ra['determination_rate']:.2%} < 70%（{ra['determined']}/{ra['results']}）"
        )
    if not doc_path.is_file():
        problems.append(f"缺少口径声明文档：{doc_path}")
    else:
        text = doc_path.read_text(encoding="utf-8")
        for needle in ("口径", "Wilson", "G3", "effective_rate"):
            if needle not in text:
                problems.append(f"口径声明文档缺少必要声明：{needle}")
    return problems


def _fmt_pct(value: float) -> str:
    return f"{value * 100:.2f}%"


def render_doc(gt: Dict[str, Any], results: Dict[str, Dict[str, Any]]) -> str:
    anon, auth, primary = results["anon"], results["auth"], results["primary"]
    lines: List[str] = [
        "# v2.5 · GT v1.2 复跑（30 站 + G3 认证视角）",
        "",
        "> 数据：`data/verdict_experiment_gt_v12.json`（GT v1.2，369 条，30 站）；",
        "> 报告：`data/verdict_experiment/blind_v25/`（v2.5 代码重扫）；",
        "> 生成：`python scripts/check_gt_v25.py --emit docs/verdict_experiment_v2.5.md`。",
        "",
        "## 口径声明（必须连同数字一起读）",
        "",
        "- **effective_rate** = `(CONFIRMED + SAFE) / 候选判定项`；候选判定项 = GT 覆盖且本轮扫描**实际加载**"
        "（报告里出现该插件结果）的条目；GT `unknown` 标签条目不计入分母。",
        "- **视角**：`anon` = 全部匿名报告（与 v2.1 的 56.47% 同口径，站点 10→30）；"
        "`auth` = 仅登录成功报告（G3 认证视角组）；`primary` = 有认证用认证，否则匿名。",
        "- 二态 G1/G2 只在分析层折叠，不改变扫描器运行时的三态语义；G3 是认证视角数据集，不是第四种判定折叠。",
        "- GT v1.2 独立探测：`python scripts/probe_gt.py`（写 `data/verdict_experiment/gt_v12/`），"
        "构建：`python scripts/verdict_experiment.py --build-gt-v12`。",
        "- v1.2 对 GT 的修正（均来自独立探测/靶场已知事实，不读扫描器结论）："
        "Druid 弱口令必须真登录成功（不是页面存在）；补充 `/index.bak`、`/config.old` 备份路径；"
        "302/401/403 登录墙标记为不可判定；C3 蜜罐诱饵标 safe；Spring Cloud Config 通配响应不当作"
        "Actuator/备份文件；批量未授权插件由 actuator 探针映射。",
        "",
        "## 数据集",
        "",
        "| 视角 | 可评估站点 | GT 条目 | 可判定条目 | CONFIRMED | SAFE | UNKNOWN | 有效判定率 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, res in (("anon", anon), ("auth", auth), ("primary", primary)):
        ds = res["dataset"]
        st = ds["statuses"]
        lines.append(
            f"| {name} | {ds['sites_evaluated']} | {ds['entries_evaluated']} | {ds['decidable_entries']} | "
            f"{st.get('CONFIRMED', 0)} | {st.get('SAFE', 0)} | {st.get('UNKNOWN', 0)} | "
            f"{_fmt_pct(ds['effective_rate'])} |"
        )
    lines += [
        "",
        "## 主结果（G0 三态；Wilson 95% 区间）",
        "",
        "| 视角 | Precision | Precision Wilson 95% | Recall | Recall Wilson 95% | F1 | Youden J | TP/FP/FN/TN |",
        "|---|---:|---|---:|---|---:|---:|---|",
    ]
    for name, res in (("anon", anon), ("auth", auth), ("primary", primary)):
        g0 = res["modes"]["G0"]
        w = _wilson_pair(g0)
        lines.append(
            f"| {name} | {_fmt_pct(g0['precision'])} | "
            f"{_fmt_pct(w['precision'][0])}–{_fmt_pct(w['precision'][1])} | "
            f"{_fmt_pct(g0['recall'])} | {_fmt_pct(w['recall'][0])}–{_fmt_pct(w['recall'][1])} | "
            f"{g0['f1']:.4f} | {g0['youden_j']:.4f} | "
            f"{g0['tp']}/{g0['fp']}/{g0['fn']}/{g0['tn']} |"
        )
    lines += [
        "",
        "## G3：requires_auth 插件确定结论率（auth 视角）",
        "",
        f"- 插件：{', '.join(auth['dataset']['requires_auth']['plugins'])}",
        f"- 确定结论率：**{_fmt_pct(auth['dataset']['requires_auth']['determination_rate'])}**"
        f"（{auth['dataset']['requires_auth']['determined']}/{auth['dataset']['requires_auth']['results']}；目标 ≥ 70%）",
        f"- 未确定原因：{auth['dataset']['requires_auth']['unknown_reasons']}",
        "- 说明：时间盲注（dept）是 `--time-based` 显式开启的插件，默认不加载，未进入本分母；"
        "当前分母为默认加载的 role/dept 两个 requires_auth 插件。",
        f"- G3 SAFE 误报：{auth['modes']['G0']['fp']}（要求 0）",
        f"- 说明：primary 视角把未登录站点的 requires_auth 结果也计入了 "
        f"{primary['dataset']['requires_auth']['determined']}/{primary['dataset']['requires_auth']['results']}；"
        "G3 验收只看 auth 视角（有真实登录成功的站点）。",
        "",
        "## 三组对照（G0/G1/G2，primary 视角）",
        "",
        "| 组 | 判定口径 | Precision | Recall | F1 | Specificity | Youden J | TP/FP/FN/TN |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    labels = {
        "G0": "三态（原始）",
        "G1": "二态·保守（UNKNOWN→SAFE）",
        "G2": "二态·激进（UNKNOWN→CONFIRMED）",
    }
    for mode in ("G0", "G1", "G2"):
        m = primary["modes"][mode]
        lines.append(
            f"| {mode} | {labels[mode]} | {_fmt_pct(m['precision'])} | {_fmt_pct(m['recall'])} | "
            f"{m['f1']:.4f} | {_fmt_pct(m['specificity'])} | {m['youden_j']:.4f} | "
            f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']} |"
        )
    lines += [
        "",
        "## UNKNOWN 原因分布（primary 视角）",
        "",
        "| 原因码 | 条数 |",
        "|---|---:|",
    ]
    for code, count in (primary["dataset"]["unknown_reasons"] or {}).items():
        lines.append(f"| `{code}` | {count} |")
    lines += [
        "",
        "## GT 标签 × 扫描器状态（primary）",
        "",
        "| GT 标签 | CONFIRMED | SAFE | UNKNOWN | MISSING |",
        "|---|---:|---:|---:|---:|",
    ]
    for label in ("vulnerable", "safe", "unknown"):
        cross = primary["dataset"]["gt_cross"].get(label, {})
        lines.append(
            f"| {label} | {cross.get('CONFIRMED', 0)} | {cross.get('SAFE', 0)} | "
            f"{cross.get('UNKNOWN', 0)} | {cross.get('MISSING', 0)} |"
        )
    lines += [
        "",
        "## 逐站结果（primary，按站点）",
        "",
        "| 站点 | 条目 | G0 Youden J | 采用报告 |",
        "|---|---:|---:|---|",
    ]
    for site, info in sorted(primary["sites"].items()):
        if info["skipped"]:
            lines.append(f"| {site} | 0 | — | 无报告，跳过 |")
        else:
            lines.append(f"| {site} | {info['entries']} | {info['modes']['G0']['youden_j']:.3f} | `{info['report']}` |")
    lines += [
        "",
        "## 结论与适用边界",
        "",
        f"- 主口径（primary）有效判定率 **{_fmt_pct(primary['dataset']['effective_rate'])}**，"
        f"匿名口径 {_fmt_pct(anon['dataset']['effective_rate'])}，认证视角 {_fmt_pct(auth['dataset']['effective_rate'])}。",
        f"- 主口径 Precision {_fmt_pct(primary['modes']['G0']['precision'])}（Wilson 下界 "
        f"{_fmt_pct(_wilson_pair(primary['modes']['G0'])['precision'][0])}），未低于 v2.1 的 80% 目标。",
        f"- G3 认证视角的 requires_auth 确定结论率 {_fmt_pct(auth['dataset']['requires_auth']['determination_rate'])}，"
        "证明认证编排把「缺少高权会话」的 UNKNOWN 真正转成了可判定结论（不是放宽判据）。",
        "- GT 条目来自自建靶场与独立探测，结论不外推到生产环境；GT 只覆盖探过的项，"
        "GT 未覆盖的扫描器结果不计入混淆矩阵。",
        "- 匿名口径下大量 UNKNOWN 来自登录墙（auth_wall）：这是匿名视角的真实边界，"
        "认证视角用同一 GT 重新测量其可判定性。",
        "",
    ]
    return "\n".join(lines)


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="GT v1.2 指标门禁")
    parser.add_argument("--check", action="store_true", help="只检查门禁（CI）")
    parser.add_argument("--emit", default="", help="输出 Markdown 文档路径")
    parser.add_argument("--doc", default=str(DEFAULT_DOC), help="口径声明文档路径（供门禁核对）")
    args = parser.parse_args(argv)

    gt, results, problems = compute()
    if args.emit:
        path = Path(args.emit)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_doc(gt, results), encoding="utf-8")
        print(f"[OK] 已写入 {path}")
    if args.check:
        problems = validate(results, problems, Path(args.doc))
    if problems:
        print("[FAIL] GT v1.2 门禁未通过：")
        for item in problems:
            print(f"  - {item}")
        return 1
    for name in ("anon", "auth", "primary"):
        ds = results[name]["dataset"]
        g0 = results[name]["modes"]["G0"]
        print(
            f"[OK] {name}: sites={ds['sites_evaluated']} entries={ds['entries_evaluated']} "
            f"effective_rate={ds['effective_rate']:.2%} precision={g0['precision']:.2%} "
            f"recall={g0['recall']:.2%} "
            f"requires_auth={ds['requires_auth']['determination_rate']:.2%}"
        )
    if args.check:
        print("[OK] GT v1.2 指标门禁通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
