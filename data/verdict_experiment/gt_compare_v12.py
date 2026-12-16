r"""逐站把 ground truth 与扫描器结论做对照，归类 FN / FP / 一致。

判定原则
========
GT 是裁判，但它只覆盖「我手工探过的项」。所以：

- **GT 说存在 + 扫描器 CONFIRMED** → 一致（TP）
- **GT 说存在 + 扫描器非 CONFIRMED** → 漏报（FN）
- **GT 说不存在 + 扫描器 CONFIRMED** → 误报（FP）
- **GT 说「不可判定」（登录墙/SPA 兜底）+ 扫描器 CONFIRMED** → 需人工判断
- **GT 说「不可判定」+ 扫描器 UNKNOWN/SAFE** → 一致（诚实的降级）

注意：GT 没说到的项不能判扫描器错 —— 那是 GT 的覆盖盲区，记为「未覆盖」。

用法：
    python artifacts\blind_v2\gt_compare.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent
GT_DIR = ROOT / "gt"

# GT 探测项 -> 扫描器里对应的插件名（部分匹配即可）
# 没列出的 GT 项只做记录，不参与自动归类
GT_TO_PLUGIN = {
    "g_leh": [".git 源码泄露"],
    "g_lev": [".env 配置文件泄露"],
    "g_lbak": ["备份文件泄露"],
    "g_lsvn": ["IDE/SCM 残留文件泄露"],
    "g_idea": ["IDE/SCM 残留文件泄露"],
    "g_docs_sql": ["备份文件泄露", "IDE/SCM 残留文件泄露"],
    # v1.2：批量插件把 actuator/Druid/Swagger/用户列表任一未授权暴露都算确认；
    # 把 g_actuator 也映射到它（R7/C2-1a 实测由 actuator 触发）。
    "g_actuator": ["Spring Boot Actuator 未授权访问", "未授权访问（批量）"],
    "g_swagger": ["Swagger API 文档泄露", "RuoYi Swagger 未授权访问"],
    # v1.2：Druid 弱口令必须由「默认口令真实登录成功」取证（g_druid_defaultpw）；
    # 仅页面存在（g_druid）不足以证明弱口令，故不再映射到插件。
    "g_druid_defaultpw": ["Druid 弱口令爆破"],
    # v2.1 A2 新增：默认口令由 scripts/probe_gt.py 真登录一次取证（不是看扫描器结论）
    "g_defaultpw": ["后台默认口令（admin/admin123）"],
    "sp_env": ["Spring Boot Actuator 未授权访问"],
    "sp_actuator": ["Spring Boot Actuator 未授权访问"],
    "sp_mappings": ["Spring Boot Actuator /mappings 路由映射泄露"],
    "sp_heapdump": ["Spring Boot Actuator heapdump 敏感信息泄露"],
    "sp_h2": ["Spring Boot Actuator H2 Console 未授权 JNDI RCE"],
    "sp_jolokia": ["Spring Boot Actuator Jolokia 远程代码执行", "Spring Boot Actuator Jolokia MLet 链远程代码执行"],
    "sp_datarest": ["Spring Data REST 信息泄露"],
    "sp_config": ["Spring Cloud Config 配置未授权读取"],
    "sp_sba": ["Spring Boot Admin 未授权访问"],
    "m_listbuckets": ["MinIO 未授权访问"],
    "r_root": ["RocketMQ Dashboard 未授权"],
    "j_doc": ["Swagger API 文档泄露", "RuoYi Swagger 未授权访问"],
    "j_v2api": ["Swagger API 文档泄露"],
    "j_v3api": ["Swagger API 文档泄露"],
}

# P 类站点：阶段 0.4 预发现并已修复，不计入
P_CLASS = {"C4-2", "C4-3", "C4-4", "C4-5"}


def load_scanner(tag: str) -> dict[str, str]:
    """返回 {插件名: status}。"""
    f = ROOT / f"{tag}-anon" / "report.json"
    if not f.exists():
        return {}
    j = json.loads(f.read_text(encoding="utf-8"))
    return {r.get("name", ""): r.get("status", "") for r in j.get("results", [])}


def gt_verdict(item: dict) -> str:
    """把 GT 探测项归一成 exists / absent / undecidable / unknown。"""
    if item.get("exists") is True:
        return "exists"
    if item.get("exists") is False:
        # 有登录墙 / SPA 兜底的，属于「不可判定」而不是「确认不存在」
        if item.get("auth_wall") or item.get("spa_fallback"):
            return "undecidable"
        return "absent"
    # 非「存在性」判据的项（如 SSTI 差分、指纹）
    if item.get("has_49") and not item.get("has_raw"):
        return "exists"
    if item.get("has_xml") and item.get("bucket_count", 0) > 0:
        return "exists"
    if item.get("has_marker") and item.get("status") == 200:
        return "exists"
    if item.get("has_49") and item.get("has_engine"):
        return "exists"
    return "unknown"


def main() -> int:
    gt_files = sorted(GT_DIR.glob("*.json"))
    if not gt_files:
        print("[ERROR] 没有 GT 数据，先跑 gt_probe.py")
        return 1

    summary = []
    details = []
    for gf in gt_files:
        g = json.loads(gf.read_text(encoding="utf-8"))
        tag = g["tag"]
        scanner = load_scanner(tag)
        if not scanner:
            continue

        rows = []
        for it in g.get("items", []):
            pid = it.get("id", "")
            plugins = GT_TO_PLUGIN.get(pid)
            if not plugins:
                continue
            verdict = gt_verdict(it)
            if verdict == "unknown":
                continue

            # 找扫描器对应插件的状态（多个候选取「最强」的：CONFIRMED > UNKNOWN > SAFE）
            states = [scanner.get(p, "") for p in plugins]
            states = [s for s in states if s]
            if not states:
                sc_state = "（插件未加载）"
            elif "CONFIRMED" in states:
                sc_state = "CONFIRMED"
            elif "UNKNOWN" in states:
                sc_state = "UNKNOWN"
            elif "SAFE" in states:
                sc_state = "SAFE"
            else:
                sc_state = "?"

            # 归类
            if verdict == "exists":
                verdict_cn = "漏报 FN" if sc_state != "CONFIRMED" else "一致 TP"
            elif verdict == "absent":
                verdict_cn = "误报 FP" if sc_state == "CONFIRMED" else "一致 TN"
            else:  # undecidable
                if sc_state == "CONFIRMED":
                    verdict_cn = "需人工（GT 不可判定但扫描器 CONFIRMED）"
                elif sc_state in ("UNKNOWN", "SAFE"):
                    verdict_cn = "一致（诚实降级）"
                else:
                    verdict_cn = "—"

            rows.append(
                {
                    "gt_id": pid,
                    "gt_verdict": verdict,
                    "scanner_state": sc_state,
                    "result": verdict_cn,
                    "path": it.get("path", ""),
                }
            )

        fn = sum(1 for r in rows if r["result"].startswith("漏报"))
        fp = sum(1 for r in rows if r["result"].startswith("误报"))
        tp = sum(1 for r in rows if r["result"].startswith("一致 TP"))
        manual = sum(1 for r in rows if r["result"].startswith("需人工"))
        summary.append((tag, tp, fn, fp, manual, tag in P_CLASS))
        details.append((tag, rows))

    # 输出
    lines = [
        "# Ground Truth 逐站对照",
        "",
        "> GT 来自 `gt_probe.py`（不导入扫描器代码）。",
        "> 只对照 GT 覆盖到的项；GT 没探的不判扫描器错。",
        "",
        "## 总表",
        "",
        "| 站点 | 一致TP | 漏报FN | 误报FP | 需人工 | P类 |",
        "|---|---|---|---|---|---|",
    ]
    for tag, tp, fn, fp, manual, p in summary:
        lines.append(f"| {tag} | {tp} | {fn} | {fp} | {manual} | {'是' if p else ''} |")

    non_p = [s for s in summary if not s[5]]
    lines += [
        "",
        f"**非 P 类合计**：TP {sum(s[1] for s in non_p)} / "
        f"FN {sum(s[2] for s in non_p)} / FP {sum(s[3] for s in non_p)} / "
        f"需人工 {sum(s[4] for s in non_p)}",
        "",
        "> 注：FP 数按 GT 项计，同一个 bug 可能在多个 GT 项上重复出现",
        "> （如 C4-6 的 catch-all 回显同时命中 swagger 与 druid 两项），",
        "> 归因时按根因合并，不要按条数理解成多个独立缺陷。",
        "",
        "## 差异明细",
        "",
    ]
    for tag, rows in details:
        bad = [r for r in rows if r["result"].startswith(("漏报", "误报", "需人工"))]
        if not bad:
            continue
        lines.append(f"### {tag}{'  ⚠️ P 类' if tag in P_CLASS else ''}")
        lines.append("")
        lines.append("| GT 项 | GT 判定 | 扫描器 | 归类 |")
        lines.append("|---|---|---|---|")
        for r in bad:
            lines.append(f"| `{r['gt_id']}` | {r['gt_verdict']} | {r['scanner_state']} | **{r['result']}** |")
        lines.append("")

    out = ROOT / "gt_compare.md"
    out.write_text("\n".join(lines), encoding="utf-8")

    print(f"[OK] {out}")
    print()
    print(f"{'站点':<10} {'TP':>4} {'FN':>4} {'FP':>4} {'人工':>4}  P")
    print("-" * 36)
    for tag, tp, fn, fp, manual, p in summary:
        print(f"{tag:<10} {tp:>4} {fn:>4} {fp:>4} {manual:>4}  {'P' if p else ''}")
    print("-" * 36)
    print(
        f"{'非P合计':<10} {sum(s[1] for s in non_p):>4} {sum(s[2] for s in non_p):>4} "
        f"{sum(s[3] for s in non_p):>4} {sum(s[4] for s in non_p):>4}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
