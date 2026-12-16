#!/usr/bin/env python
"""v1.7 WP-2：三态 vs 二态对照实验。

核心约束（方案 §5.2）
=====================
二态折叠只在**本脚本读取 report.json 之后**做映射，绝不修改 `ScanResult.status`，
不加 `--verdict-mode` 到扫描引擎。原因：status 被 20+ 处门禁/报告/指标消费，
改它一次性打挂全部。

用法
====
    # 校验 GT 表与报告集齐备（CI 用）
    python scripts/verdict_experiment.py --check

    # 生成报告
    python scripts/verdict_experiment.py --emit docs/verdict_experiment_v1.7.md

    # 重建 data/verdict_experiment_gt.json（需要 artifacts/blind_v2/gt）
    python scripts/verdict_experiment.py --build-gt

数据集
======
  - data/verdict_experiment_gt.json：GT 站 + 3 个签名靶场 baseline 归一化后的
    (site, plugin, gt_label) 表。
  - data/verdict_experiment/blind_v4/*-anon/report.json：入库的精简匿名报告集
    （v2.1 起随仓库分发，干净 clone 可复跑）。默认只取匿名报告，与 GT 的匿名
    视角一致。
  - 回退：data/ 下没有报告集时使用 artifacts/blind_v4（既有本地工作流不破）。
  - data/verdict_experiment/gt_compare.py：GT→插件映射辅助脚本，`--build-gt` 用。
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

# Windows 的 stdout/stderr 默认走 ANSI 代码页（CI 实测 cp1252），报告是中文
# Markdown，直接 print 会 UnicodeEncodeError 让「可复跑」门禁崩在编码上。
# errors="replace" 保证个别字符不会再中断流程（写文件走 _write_text，显式 UTF-8）。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

from common.models import STATUS_UNKNOWN, ScanResult, UnknownReason  # noqa: E402
from core.orchestrator import fill_unknown_reasons  # noqa: E402

GT_PATH = REPO / "data" / "verdict_experiment_gt.json"
DATA_DIR = REPO / "data" / "verdict_experiment"
# 入库数据集优先；缺失时回退到工作区的 artifacts/（两条路径都不存在才报错）
GT_DIR = DATA_DIR / "gt"
# v2.5 GT v1.2：独立探测记录（probe_gt.py 生成）与结果表；历史 v1.0/v1.1 文件不改
GT_PATH_V12 = REPO / "data" / "verdict_experiment_gt_v12.json"
GT_DIR_V12 = DATA_DIR / "gt_v12"
LEGACY_GT_DIR = REPO / "artifacts" / "blind_v2" / "gt"
REPORTS_DIR = DATA_DIR / "blind_v4"
LEGACY_REPORTS_DIR = REPO / "artifacts" / "blind_v4"
BASELINE_PATH = REPO / "data" / "acceptance_baseline.json"

LABEL_VULN = "vulnerable"
LABEL_SAFE = "safe"
LABEL_UNKNOWN = "unknown"
VALID_LABELS = {LABEL_VULN, LABEL_SAFE, LABEL_UNKNOWN}

_VARIANT_SUFFIX = re.compile(
    r"^(?P<site>.+?)-(?:anon|auth|surface|exploit|basepath-.+|contextpath|backup|nacos-anon|plusjob)$"
)


# ─────────────────────────────────────────────────────────────
# GT 表构建
# ─────────────────────────────────────────────────────────────
def _resolve_gt_dir() -> Path:
    """GT 原始探测记录目录：入库的 data/ 优先，其次工作区 artifacts/。"""
    return GT_DIR if GT_DIR.is_dir() else LEGACY_GT_DIR


def _resolve_reports_dir() -> Path:
    """匿名报告集目录：入库的 data/ 优先，其次工作区 artifacts/。"""
    return REPORTS_DIR if REPORTS_DIR.is_dir() else LEGACY_REPORTS_DIR


def _load_gt_compare(ref_path: Path | None = None) -> Any:
    """只读复用 gt_compare.py 的 GT→插件映射与判定逻辑。"""
    path = ref_path or (_resolve_gt_dir().parent / "gt_compare.py")
    spec = importlib.util.spec_from_file_location("_gt_compare_ref", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"[ERROR] 无法加载 {path}（需要 gt_compare.py / gt_compare_v12.py）")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _merge_label(old: str, new: str) -> str:
    """同一插件被多个 GT 项覆盖时的合并优先级：vulnerable > unknown > safe。"""
    rank = {LABEL_SAFE: 0, LABEL_UNKNOWN: 1, LABEL_VULN: 2}
    if not old:
        return new
    return old if rank.get(old, -1) >= rank.get(new, -1) else new


def build_gt_table(
    gt_dir: Path | None = None,
    ref_path: Path | None = None,
    version: str = "1.1",
    views: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    gt_dir = gt_dir or _resolve_gt_dir()
    if not gt_dir.is_dir():
        raise SystemExit(f"[ERROR] GT 目录不存在：{GT_DIR} 与 {LEGACY_GT_DIR} 都没有")
    ref = _load_gt_compare(ref_path)
    entries: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for gf in sorted(gt_dir.glob("*.json")):
        data = json.loads(gf.read_text(encoding="utf-8"))
        tag = data.get("tag", "")
        if not tag:
            continue
        for item in data.get("items", []):
            gt_id = item.get("id", "")
            plugins = ref.GT_TO_PLUGIN.get(gt_id)
            if not plugins:
                continue
            verdict = ref.gt_verdict(item)
            label = {"exists": LABEL_VULN, "absent": LABEL_SAFE, "undecidable": LABEL_UNKNOWN}.get(verdict)
            if not label:
                continue
            for plugin in plugins:
                key = (tag, plugin)
                rec = entries.setdefault(
                    key,
                    {"site": tag, "plugin": plugin, "gt_label": label, "sources": []},
                )
                rec["gt_label"] = _merge_label(rec["gt_label"], label)
                rec["sources"].append(f"{_rel(gf)}#{gt_id}")

    # 三个签名靶场：expected=漏洞；allowed=容忍（unknown，排除出混淆矩阵）；
    # safe 靶场 expected_safe_all=true 时把全部插件标为 safe（用于误报门禁）。
    if BASELINE_PATH.is_file():
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        all_plugins = {p["name"] for p in _runtime_plugins()}
        for target in baseline.get("targets", []):
            site = target.get("name", "")
            if not site:
                continue
            for name in target.get("expected_confirmed", []):
                entries[(site, name)] = {
                    "site": site,
                    "plugin": name,
                    "gt_label": LABEL_VULN,
                    "sources": [f"data/acceptance_baseline.json#{site}:expected_confirmed"],
                }
            for name in target.get("allowed_confirmed", []):
                entries.setdefault(
                    (site, name),
                    {
                        "site": site,
                        "plugin": name,
                        "gt_label": LABEL_UNKNOWN,
                        "sources": [f"data/acceptance_baseline.json#{site}:allowed_confirmed"],
                    },
                )
            if target.get("expected_safe_all"):
                for name in all_plugins:
                    entries.setdefault(
                        (site, name),
                        {
                            "site": site,
                            "plugin": name,
                            "gt_label": LABEL_SAFE,
                            "sources": [f"data/acceptance_baseline.json#{site}:expected_safe_all"],
                        },
                    )

    rows = []
    for rec in sorted(entries.values(), key=lambda r: (r["site"], r["plugin"])):
        rec["sources"] = sorted(set(rec["sources"]))
        rows.append(rec)
    table: Dict[str, Any] = {
        "schema": "ruoyi-scan-verdict-gt",
        # 1.0 → 1.1（v2.1 A2）：GT 扩容。新增 10 个 R 站点的独立探测（默认口令 /
        # Swagger / Actuator / Druid / .git 等），vulnerable 11 → 26。
        # 版本号必须跟着变：v1.7 文档的数字对应 1.0，拿 1.1 的 GT 去复跑会得到不同结果，
        # 不标版本就会变成「同一份文档两种数字」的经典口径事故。
        "version": version,
        "description": "WP-2 三态/二态对照实验 GT 表：site × plugin → vulnerable/safe/unknown；逐条注明来源",
        "entries": rows,
    }
    if views:
        table["views"] = views
    return table


def build_gt_table_v12() -> Dict[str, Any]:
    """v2.5：用独立探测记录（gt_v12）+ 修正后的映射构建 GT v1.2。"""
    views = {
        "G0": "三态原始判定（CONFIRMED/SAFE/UNKNOWN）",
        "G1": "二态保守折叠（UNKNOWN→SAFE）",
        "G2": "二态激进折叠（UNKNOWN→CONFIRMED）",
        "G3": "认证视角组：有登录成功报告的站点采用 auth 报告；requires_auth 插件确定结论率 ≥70%",
    }
    return build_gt_table(
        gt_dir=GT_DIR_V12,
        ref_path=DATA_DIR / "gt_compare_v12.py",
        version="1.2",
        views=views,
    )


def _runtime_plugins() -> List[Dict[str, Any]]:
    from scripts.export_plugin_list import collect

    return collect()


# ─────────────────────────────────────────────────────────────
# 报告发现与指标
# ─────────────────────────────────────────────────────────────
def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return path.as_posix()


def _site_from_dir(name: str) -> str:
    m = _VARIANT_SUFFIX.match(name)
    return m.group("site") if m else name


def discover_reports(reports_dir: Path, anon_only: bool = True) -> Dict[str, Path]:
    """返回 {site: report.json 路径}。默认只取 -anon，避免 auth/surface 污染 GT 对照。"""
    found: Dict[str, Path] = {}
    for path in sorted(reports_dir.glob("*/report.json")):
        site = _site_from_dir(path.parent.name)
        if anon_only and not path.parent.name.endswith("-anon"):
            continue
        # 同名多报告时优先 anon；其他变体不覆盖
        if site not in found:
            found[site] = path
    return found


def discover_reports_by_view(reports_dir: Path, view: str) -> Dict[str, Path]:
    """按视角发现报告（v2.5）：`anon` = 匿名视角，`auth` = 认证视角。

    认证视角只接受 `meta.auth_status.admin == "ok"` 的报告——口令错误导致
    auth_status=failed 的扫描等同匿名，混入 G3 会伪造成「认证后的改善」。
    若目录里没有 auth 报告（旧数据集），返回空 dict。
    """
    suffix = f"-{view}"
    found: Dict[str, Path] = {}
    for path in sorted(reports_dir.glob(f"*{suffix}/report.json")):
        site = _site_from_dir(path.parent.name)
        if view == "auth":
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            auth = (data.get("meta") or {}).get("auth_status") or {}
            if auth.get("admin") != "ok":
                continue
        if site not in found:
            found[site] = path
    return found


def discover_primary_reports(reports_dir: Path) -> Dict[str, Path]:
    """v2.5 主口径：有认证视角报告的站点用认证视角，其余回落到匿名视角。"""
    found = discover_reports(reports_dir, anon_only=True)
    found.update(discover_reports_by_view(reports_dir, "auth"))
    return found


def _requires_auth_names() -> set:
    """需要高权会话才能给出 CONFIRMED/SAFE 的插件名集合（G3 判定率用）。"""
    try:
        from core.orchestrator import load_plugins

        names = set()
        for pkg in ("plugins.ruoyi", "plugins.spring", "plugins.common", "plugins.jeecgboot", "plugins.yudao"):
            try:
                for cls in load_plugins(pkg):
                    if getattr(cls, "requires_auth", False):
                        names.add(str(getattr(cls, "name", cls.__name__)))
            except Exception:
                continue
        return names
    except Exception:
        return set()


def validate_reports(reports: Dict[str, Path]) -> List[str]:
    """断言报告里仍有本脚本读取的字段。

    入库数据集由 `scripts/build_verdict_dataset.py` 按字段白名单裁剪，白名单与
    本脚本的读取逻辑是两处维护的契约。少了这道检查，白名单一旦漏字段，指标会
    静默变化（甚至把插件判成 MISSING）而不是报错——v2.1 的可复现性就没意义了。
    """
    problems: List[str] = []
    for site, path in sorted(reports.items()):
        try:
            rows = json.loads(path.read_text(encoding="utf-8")).get("results", [])
        except (OSError, ValueError) as exc:
            problems.append(f"{site}: 无法解析 {_rel(path)}（{exc}）")
            continue
        if not rows:
            problems.append(f"{site}: {_rel(path)} 没有任何 results")
            continue
        missing = {k for row in rows for k in ("name", "status") if k not in row}
        if missing:
            problems.append(f"{site}: 结果条目缺少字段 {sorted(missing)}")
    return problems


def load_statuses(path: Path) -> Dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rank = {"SAFE": 0, "UNKNOWN": 1, "CONFIRMED": 2}
    out: Dict[str, str] = {}
    for row in data.get("results", []):
        name = row.get("name", "")
        status = row.get("status", "")
        if name and rank.get(status, -1) > rank.get(out.get(name, ""), -1):
            out[name] = status
    return out


def load_unknown_reasons(path: Path) -> Dict[str, str]:
    """读取报告并按 WP-1 同一套逻辑补齐 UNKNOWN 原因码（只读，不改报告）。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    results = []
    for row in data.get("results", []):
        if row.get("status") != STATUS_UNKNOWN:
            continue
        results.append(
            ScanResult(
                kind=row.get("kind", "info"),
                name=row.get("name", ""),
                severity=row.get("severity", "low"),
                status=STATUS_UNKNOWN,
                url=row.get("url", ""),
                evidence=row.get("evidence", ""),
                extra=row.get("extra") or {},
                unknown_reason=row.get("unknown_reason", ""),
            )
        )
    fill_unknown_reasons(results)
    return {r.name: r.unknown_reason for r in results}


def _confusion(gt: str, status: str, mode: str) -> str:
    if gt == LABEL_UNKNOWN:
        return "excluded"
    positive = status == "CONFIRMED" or (mode == "G2" and status == "UNKNOWN")
    negative = status == "SAFE" or (mode == "G1" and status == "UNKNOWN") or status == "MISSING"
    if mode == "G0" and status == "UNKNOWN":
        return "unknown"
    if positive:
        return "TP" if gt == LABEL_VULN else "FP"
    if negative:
        return "FN" if gt == LABEL_VULN else "TN"
    return "unknown"


def _wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    """Wilson 区间：小样本下比正态近似可靠（本实验 TP 常只有一二十条）。

    必须给区间：v1.7 的报告只写点估计，recall=81.8% 看起来不错，但 n=11 时
    95% 区间宽到 52%–95%，「优于」这种结论根本立不住。
    """
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _metrics(counts: Dict[str, int]) -> Dict[str, float]:
    tp, fp, fn, tn = counts.get("TP", 0), counts.get("FP", 0), counts.get("FN", 0), counts.get("TN", 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "specificity": round(specificity, 4),
        "youden_j": round(recall + specificity - 1, 4),
    }


def evaluate(
    gt: Dict[str, Any],
    reports_dir: Path,
    anon_only: bool = True,
    view: str = "",
    report_paths: Dict[str, Path] | None = None,
    candidates_only: bool = False,
) -> Dict[str, Any]:
    by_site: Dict[str, Dict[str, str]] = defaultdict(dict)
    for rec in gt.get("entries", []):
        by_site[rec["site"]][rec["plugin"]] = rec["gt_label"]

    if report_paths is not None:
        reports = dict(report_paths)
    elif view:
        reports = discover_reports_by_view(reports_dir, view)
    else:
        reports = discover_reports(reports_dir, anon_only=anon_only)
    sites = {}
    aggregate = {m: defaultdict(int) for m in ("G0", "G1", "G2")}
    unknown_total = 0
    entry_total = 0
    hidden = 0
    vuln_gt = 0
    requires_auth_names = _requires_auth_names()
    ra_total = 0
    ra_determined = 0
    ra_reasons: Dict[str, int] = defaultdict(int)
    decidable_total = 0
    decidable_determined = 0

    label_counts: Dict[str, int] = defaultdict(int)
    status_counts: Dict[str, int] = defaultdict(int)
    reason_counts: Dict[str, int] = defaultdict(int)
    gt_cross: Dict[str, Dict[str, int]] = {
        LABEL_VULN: defaultdict(int),
        LABEL_SAFE: defaultdict(int),
        LABEL_UNKNOWN: defaultdict(int),
    }
    unknown_reason_by_gt: Dict[str, Dict[str, int]] = {
        LABEL_VULN: defaultdict(int),
        LABEL_SAFE: defaultdict(int),
        LABEL_UNKNOWN: defaultdict(int),
    }

    for site, labels in sorted(by_site.items()):
        path = reports.get(site)
        if path is None:
            sites[site] = {"report": "", "entries": 0, "skipped": True}
            continue
        statuses = load_statuses(path)
        reasons = load_unknown_reasons(path)
        # v2.5 G3：requires_auth 插件在本次视角下的确定结论率（按报告里实际出现的插件结果计）
        for pname in requires_auth_names:
            st = statuses.get(pname)
            if st is None:
                continue
            ra_total += 1
            if st in ("CONFIRMED", "SAFE"):
                ra_determined += 1
            else:
                ra_reasons[reasons.get(pname, "unclassified")] += 1
        site_counts = {m: defaultdict(int) for m in ("G0", "G1", "G2")}
        counted_entries = 0
        for plugin, label in labels.items():
            status = statuses.get(plugin, "MISSING")
            # v2.5：候选判定项 = GT 覆盖且本次扫描实际加载（有结果）的插件。
            # MISSING 代表插件不是候选（CMS/版本/可选 flag 未加载），不是「没测就安全」；
            # 引擎对所有已执行插件都会产出三态结果（含异常/预算为 UNKNOWN），
            # 所以缺席只能说明不是候选。严格口径（candidates_only=False）保留 MISSING 以做对照。
            if candidates_only and status == "MISSING":
                continue
            counted_entries += 1
            entry_total += 1
            if label != LABEL_UNKNOWN:
                decidable_total += 1
                if status in ("CONFIRMED", "SAFE"):
                    decidable_determined += 1
            label_counts[label] += 1
            status_counts[status] += 1
            gt_cross[label][status] += 1
            if status == "UNKNOWN":
                unknown_total += 1
                reason = reasons.get(plugin, UnknownReason.UNCLASSIFIED.value)
                reason_counts[reason] += 1
                unknown_reason_by_gt[label][reason] += 1
            if label == LABEL_VULN:
                vuln_gt += 1
                if status == "UNKNOWN":
                    hidden += 1
            for mode in ("G0", "G1", "G2"):
                cell = _confusion(label, status, mode)
                if cell in ("TP", "FP", "FN", "TN"):
                    site_counts[mode][cell] += 1
                    aggregate[mode][cell] += 1
        sites[site] = {
            "report": _rel(path),
            "entries": counted_entries,
            "skipped": False,
            "modes": {m: _metrics(site_counts[m]) for m in ("G0", "G1", "G2")},
        }

    try:
        reports_dir_label = reports_dir.resolve().relative_to(REPO).as_posix()
    except ValueError:
        reports_dir_label = reports_dir.as_posix()
    return {
        "dataset": {
            "reports_dir": reports_dir_label,
            "anon_only": anon_only,
            "view": view or ("anon" if anon_only else "all"),
            "candidates_only": candidates_only,
            "sites_total": len(by_site),
            "sites_evaluated": sum(1 for s in sites.values() if not s["skipped"]),
            "entries_evaluated": entry_total,
            "labels": dict(sorted(label_counts.items())),
            "statuses": dict(sorted(status_counts.items())),
            # v2.5 北极星：有效判定率 = (CONFIRMED+SAFE) / GT 可判定条目数
            # 口径与 v2.1（56.47% = 48/85，85 = GT safe 67 + vulnerable 18）完全一致：
            # GT 自认「不可判定」（gt_label=unknown）的条目不进分母，单独在 gt_cross 里观测。
            "determined": int(status_counts.get("CONFIRMED", 0) + status_counts.get("SAFE", 0)),
            "decidable_entries": decidable_total,
            "decidable_determined": decidable_determined,
            "effective_rate": round(decidable_determined / decidable_total, 4) if decidable_total else 0.0,
            # 更保守的对照：连 GT unknown 标签条目也算进分母
            "effective_rate_all_entries": round(
                (status_counts.get("CONFIRMED", 0) + status_counts.get("SAFE", 0)) / entry_total, 4
            )
            if entry_total
            else 0.0,
            "unknown_reasons": dict(sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "unknown_reason_by_gt": {
                label: dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))
                for label, counter in unknown_reason_by_gt.items()
            },
            "gt_cross": {label: dict(sorted(counter.items())) for label, counter in gt_cross.items()},
            "unknown_rate": round(unknown_total / entry_total, 4) if entry_total else 0.0,
            "false_negative_hiding_rate": round(hidden / vuln_gt, 4) if vuln_gt else 0.0,
            # v2.5 G3：默认加载的 requires_auth 插件在本次视角下的确定结论率
            "requires_auth": {
                "plugins": sorted(requires_auth_names),
                "results": ra_total,
                "determined": ra_determined,
                "determination_rate": round(ra_determined / ra_total, 4) if ra_total else 0.0,
                "unknown_reasons": dict(sorted(ra_reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
            },
        },
        "modes": {m: _metrics(aggregate[m]) for m in ("G0", "G1", "G2")},
        "sites": sites,
    }


# ─────────────────────────────────────────────────────────────
# 输出
# ─────────────────────────────────────────────────────────────
def render_markdown(result: Dict[str, Any], title: str = "三态 vs 二态对照实验") -> str:
    ds = result["dataset"]
    lines = [
        "# %s" % title,
        "",
        "## 实验假设",
        "",
        "**H1**：在自建靶场 GT 上，三态判定（CONFIRMED / SAFE / UNKNOWN）相对二态判定，",
        "在**不显著抬高漏报**的前提下显著降低误报，综合判别能力（Youden J）更高。",
        "",
        "## 数据集",
        "",
        f"- 报告目录：`{ds['reports_dir']}`（仅匿名报告：{ds['anon_only']}；视角：`{ds.get('view', '')}`）",
        f"- GT 站点：{ds['sites_total']}，可评估：{ds['sites_evaluated']}",
        f"- 评估条目：{ds['entries_evaluated']}",
        f"- GT 标签构成：{ds.get('labels', {})}",
        f"- 扫描器状态构成：{ds.get('statuses', {})}",
        f"- 有效判定率（CONFIRMED+SAFE / GT 可判定条目）：{ds.get('effective_rate', 0.0):.2%}"
        f"（{ds.get('decidable_determined', 0)} / {ds.get('decidable_entries', 0)}；"
        f"GT unknown 标签 {ds['entries_evaluated'] - ds.get('decidable_entries', 0)} 条不计入分母）",
        f"- UNKNOWN 率：{ds['unknown_rate']:.2%}",
        f"- 假阴性藏匿率（GT 真漏洞中被标 UNKNOWN 的比例）：{ds['false_negative_hiding_rate']:.2%}",
        "",
        "## UNKNOWN 归因交叉（WP-1）",
        "",
        "| 原因码 | 条数 |",
        "|---|---:|",
    ]
    for code, n in (ds.get("unknown_reasons") or {}).items():
        lines.append(f"| `{code}` | {n} |")
    ra = ds.get("requires_auth") or {}
    if ra.get("results"):
        lines += [
            "",
            f"### G3：requires_auth 插件确定结论率（{ds.get('view', '')} 视角）",
            "",
            f"- 确定结论率：**{ra.get('determination_rate', 0.0):.2%}**"
            f"（{ra.get('determined', 0)} / {ra.get('results', 0)}；目标 ≥ 70%）",
            f"- 未确定原因：{ra.get('unknown_reasons', {})}",
        ]
    lines += [
        "",
        "### GT 标签 × 扫描器状态",
        "",
        "| GT 标签 | CONFIRMED | SAFE | UNKNOWN | MISSING |",
        "|---|---:|---:|---:|---:|",
    ]
    for label in (LABEL_VULN, LABEL_SAFE, LABEL_UNKNOWN):
        row = ds.get("gt_cross", {}).get(label, {})
        lines.append(
            f"| {label} | {row.get('CONFIRMED', 0)} | {row.get('SAFE', 0)} | "
            f"{row.get('UNKNOWN', 0)} | {row.get('MISSING', 0)} |"
        )
    lines += [
        "",
        "### UNKNOWN 原因 × GT 标签（回答「多少 UNKNOWN 其实是真漏洞」）",
        "",
        "| 原因码 | GT vulnerable | GT safe | GT unknown |",
        "|---|---:|---:|---:|",
    ]
    by_gt = ds.get("unknown_reason_by_gt", {})
    codes = sorted(set().union(*(set(v) for v in by_gt.values()))) if by_gt else []
    for code in codes:
        lines.append(
            f"| `{code}` | {by_gt.get(LABEL_VULN, {}).get(code, 0)} | "
            f"{by_gt.get(LABEL_SAFE, {}).get(code, 0)} | {by_gt.get(LABEL_UNKNOWN, {}).get(code, 0)} |"
        )
    lines += [
        "",
        "> 若 `GT vulnerable` 列在某原因码下为 0，说明该原因下的 UNKNOWN 没有 GT 真漏洞被藏起来；",
        "> 若不为 0，则该数字就是「被降级掉的正确答案」的实测条数。",
        "> 注意：本表只统计 GT 覆盖到的 UNKNOWN（当前 57 条）；全量 567 条 UNKNOWN 的归因见",
        "> `python scripts/unknown_audit.py`。",
        "",
        "## 三组判定口径",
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
        m = result["modes"][mode]
        lines.append(
            f"| {mode} | {labels[mode]} | {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.4f} | "
            f"{m['specificity']:.2%} | {m['youden_j']:.4f} | {m['tp']}/{m['fp']}/{m['fn']}/{m['tn']} |"
        )
    g0 = result["modes"]["G0"]
    g1 = result["modes"]["G1"]
    g2 = result["modes"]["G2"]

    # 样本量与区间：只给点估计等于掩盖不确定性（n=11 时 recall 的 95% 区间能宽到 40 个点）
    lines += [
        "",
        "## 样本量与置信区间（Wilson 95%）",
        "",
        "| 组 | 正样本数(GT vulnerable) | 负样本数(GT safe) | Precision 及其区间 | Recall 及其区间 |",
        "|---|---:|---:|---|---|",
    ]
    for mode in ("G0", "G1", "G2"):
        m = result["modes"][mode]
        pos = m["tp"] + m["fn"]
        neg = m["tn"] + m["fp"]
        p_lo, p_hi = _wilson(m["tp"], m["tp"] + m["fp"])
        r_lo, r_hi = _wilson(m["tp"], pos)
        lines.append(
            "| %s | %d | %d | %.2f%%（%.2f%%–%.2f%%） | %.2f%%（%.2f%%–%.2f%%） |"
            % (mode, pos, neg, m["precision"] * 100, p_lo * 100, p_hi * 100, m["recall"] * 100, r_lo * 100, r_hi * 100)
        )
    lines += [
        "",
        "> 正样本只有个位数时，区间比点估计更接近事实：**不要**用「precision 高于 X%」这种话下结论，",
        "> 除非区间下界也高于 X。这正是 v1.7 报告被要求补区间的原因。",
        "",
    ]

    delta_g1 = round(g0["youden_j"] - g1["youden_j"], 4)
    unknown_n = ds.get("statuses", {}).get("UNKNOWN", 0)
    if g0["youden_j"] > g1["youden_j"] + 0.01:
        verdict = f"G0 的 Youden J 比 G1 高 **{delta_g1:+.4f}**，在本数据集上支持 H1：三态在保持召回的同时降低了误报。"
    else:
        verdict = (
            f"G0 的 Youden J 与 G1 相差 **{delta_g1:+.4f}**，**本数据集不支持 H1 的强形式**："
            "保守二态折叠（UNKNOWN→SAFE）的 P/R 与三态相同，J 甚至略高。"
            "三态的价值应表述为「可解释性与风险分层」——它把 UNKNOWN 与 SAFE 分开，"
            f"避免把 {unknown_n} 条未判定（占 {ds['unknown_rate']:.1%}）伪装成“确认不存在”，"
            "而不是在本 GT 上提高 J。"
        )
    lines += [
        "",
        "## 结论（按实际数据，不美化）",
        "",
        verdict,
        f"G2（UNKNOWN→CONFIRMED）的 Precision 为 {g2['precision']:.2%}、J 为 {g2['youden_j']:.4f}，"
        "显著差于 G0/G1——激进折叠会把“测不了”批量变成误报，直接验证项目坚持三态的动机。",
        "",
        "## 逐站结果（三组 Youden J）",
        "",
        "| 站点 | 条目 | G0 | G1 | G2 | 报告 |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for site, info in sorted(result["sites"].items()):
        if info["skipped"]:
            lines.append(f"| {site} | {info['entries']} | — | — | — | 无报告，跳过 |")
            continue
        g0, g1, g2 = (info["modes"][m]["youden_j"] for m in ("G0", "G1", "G2"))
        lines.append(f"| {site} | {info['entries']} | {g0:.3f} | {g1:.3f} | {g2:.3f} | `{info['report']}` |")
    skipped = ds["sites_total"] - ds["sites_evaluated"]
    lines += [
        "",
        "## 适用边界",
        "",
        f"- 数据来自自建靶场与 `{ds.get('view', '')}` 视角，不能外推到生产环境；",
        f"- GT 只覆盖手工探过的项，GT 未覆盖的结果不计入混淆矩阵；当前 GT 表 {ds['sites_total']} 个站点中 "
        f"{ds['sites_evaluated']} 个有报告，{skipped} 个无报告（跳过）；",
        "- 二态 G1/G2 是分析层折叠，不改变扫描器运行时的三态语义；",
        f"- 正样本仅 {result['modes']['G0']['tp'] + result['modes']['G0']['fn']} 条，结论必须连同上表的区间一起读；",
        "- 若 G0 的 Youden J 不高于 G1/G2，应如实写入报告并分析三态的成本，不得美化。",
        "",
    ]
    return "\n".join(lines)


def _write_text(path: Path, text: str) -> None:
    """固定 LF 写盘（Path.write_text 的 newline 参数是 3.10+，项目仍支持 3.8）。"""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="Ruoyi-Scan 三态/二态对照实验")
    parser.add_argument("--gt", default=str(GT_PATH), help="GT 表路径")
    parser.add_argument(
        "--reports-dir",
        default="",
        help="匿名报告集目录（默认 data/verdict_experiment，缺失时回退 artifacts/blind_v4）",
    )
    parser.add_argument("--all-variants", action="store_true", help="包含 auth/surface 等非匿名报告")
    parser.add_argument(
        "--view",
        choices=["anon", "auth", "primary"],
        default="",
        help="v2.5 视角：anon=匿名；auth=仅认证成功报告（G3）；primary=有认证用认证否则匿名",
    )
    parser.add_argument(
        "--candidates-only",
        action="store_true",
        help="v2.5 候选口径：GT 条目仅在报告里实际出现（插件已加载）时计入分母",
    )
    parser.add_argument("--build-gt", action="store_true", help="重建 GT 表")
    parser.add_argument(
        "--build-gt-v12",
        action="store_true",
        help="用 data/verdict_experiment/gt_v12 的独立探测重建 GT v1.2（不改历史 v1.1 文件）",
    )
    parser.add_argument("--emit", default="", help="输出 Markdown 路径")
    parser.add_argument("--check", action="store_true", help="只校验数据/指标可计算，退出码 0/1")
    parser.add_argument("--json", action="store_true", help="同时输出机器可读 JSON")
    parser.add_argument("--title", default="三态 vs 二态对照实验", help="报告标题（区分不同数据集/版本的复跑）")
    args = parser.parse_args(argv)

    if args.build_gt_v12:
        table = build_gt_table_v12()
        _write_text(GT_PATH_V12, json.dumps(table, ensure_ascii=False, indent=2) + "\n")
        print(f"[OK] 已生成 {GT_PATH_V12}：{len(table['entries'])} 条 (site, plugin, gt_label)")
        return 0
    if args.build_gt:
        table = build_gt_table()
        _write_text(GT_PATH, json.dumps(table, ensure_ascii=False, indent=2) + "\n")
        print(f"[OK] 已生成 {GT_PATH}：{len(table['entries'])} 条 (site, plugin, gt_label)")
        return 0

    gt_path = Path(args.gt)
    if not gt_path.is_file():
        print(f"[ERROR] GT 表不存在：{gt_path}（先运行 --build-gt）", file=sys.stderr)
        return 1
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    if gt.get("schema") != "ruoyi-scan-verdict-gt":
        print("[ERROR] GT schema 不正确", file=sys.stderr)
        return 1
    keys = [(e["site"], e["plugin"]) for e in gt.get("entries", [])]
    if len(keys) != len(set(keys)):
        print("[ERROR] GT 表存在重复 (site, plugin)", file=sys.stderr)
        return 1
    if not all(e.get("gt_label") in VALID_LABELS for e in gt.get("entries", [])):
        print("[ERROR] GT 表存在非法 gt_label", file=sys.stderr)
        return 1

    reports_dir = Path(args.reports_dir) if args.reports_dir else _resolve_reports_dir()
    selected_reports: Dict[str, Path] | None = None
    if args.view == "primary":
        selected_reports = discover_primary_reports(reports_dir)
    elif args.view:
        selected_reports = discover_reports_by_view(reports_dir, args.view)
    if selected_reports is not None:
        problems = validate_reports(selected_reports)
    else:
        problems = validate_reports(discover_reports(reports_dir, anon_only=not args.all_variants))
    if problems:
        print("[ERROR] 报告集字段不完整（数据集与脚本的字段契约漂移）：", file=sys.stderr)
        for p in problems[:10]:
            print("  " + p, file=sys.stderr)
        return 1

    result = evaluate(
        gt,
        reports_dir,
        anon_only=not args.all_variants,
        view=args.view if args.view in ("auth", "primary") else "",
        report_paths=selected_reports,
        candidates_only=args.candidates_only,
    )
    if result["dataset"]["sites_evaluated"] == 0:
        print("[ERROR] 没有任何站点可评估（报告集与 GT 站点不匹配）", file=sys.stderr)
        return 1

    md = render_markdown(result, title=args.title)
    print(md)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if args.emit:
        _write_text(Path(args.emit), md)
        print(f"[OK] 已写入 {args.emit}")
    if args.check:
        print("[OK] 实验数据齐备，指标可计算", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
