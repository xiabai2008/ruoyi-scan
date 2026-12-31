#!/usr/bin/env python3
"""第三批：GT v1.2 同口径回归（工具层 mcp_tools.call_tool 输出 vs 直接调用引擎输出逐字一致）。

口径
====
- 数据集：data/verdict_experiment/blind_v25 下 30 个 GT v1.2 主口径站点报告（discover_primary_reports）；
- 每站把报告里的 results / coverage 等原样灌入临时 Storage（task_id = 站点名），
  然后对每个站点逐字对拍 3 个只读工具：
  1. get_report：mcp_tools.call_tool 输出的 report（去掉 results）与直接调用
     core.report.ReportBuilder 的输出逐字一致；findings 与 ReportBuilder.sorted_results() 一致；
  2. get_results（limit=1000）：工具输出与直接读取 rows 构造的同形状字典逐字一致；
  3. plan_rescan：冻结时间后，工具输出的 plan 与直接调用 lib.rescan_planner.build_rescan_plan
     的输出逐字一致（generated_at 用同一冻结时钟）；
- 一致性比较方式：json.dumps(value, ensure_ascii=False, sort_keys=True, default=str) 逐字相等。

用法：
    python scripts/check_agent_gt_v12.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from core.report import ReportBuilder  # noqa: E402
from core.storage import Storage  # noqa: E402
from lib import mcp_tools, rescan_planner  # noqa: E402
from scripts.verdict_experiment import discover_primary_reports  # noqa: E402

REPORTS_DIR = REPO / "data" / "verdict_experiment" / "blind_v25"
MIN_SITES = 30
FROZEN_TIME = 1700000000.0
_ROW_FIELDS = (
    "kind",
    "name",
    "severity",
    "status",
    "url",
    "evidence",
    "extra",
    "fix",
    "fix_detail",
    "reproduce",
    "cve",
    "cvss_score",
    "cvss_vector",
    "compliance",
    "unknown_reason",
)


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _to_scan_results(rows: List[Dict[str, Any]]) -> List[Any]:
    """按结果行契约独立还原引擎 ScanResult（与工具层转换互相校验）。"""
    from common.models import Evidence, ScanResult

    out: List[Any] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        kwargs: Dict[str, Any] = {name: row[name] for name in _ROW_FIELDS if name in row}
        kwargs.setdefault("kind", "info")
        kwargs.setdefault("name", "")
        evidence_v2 = row.get("evidence_v2")
        if isinstance(evidence_v2, dict):
            kwargs["evidence_v2"] = Evidence.from_dict(evidence_v2)
        try:
            out.append(ScanResult(**kwargs))
        except TypeError:
            continue
    return out


def _task_from_report(site: str, report: Dict[str, Any]) -> Dict[str, Any]:
    coverage = report.get("coverage") if isinstance(report.get("coverage"), dict) else None
    rows = report.get("results") if isinstance(report.get("results"), list) else []
    return {
        "task_id": site,
        "status": "done",
        "target": str(report.get("target") or ""),
        "mode": str(report.get("mode") or ""),
        "started_at": report.get("scan_time") or 0.0,
        "finished_at": 0.0,
        "duration": 0.0,
        "request_count": int((coverage or {}).get("request_count") or 0),
        "result_count": len(rows),
        "fingerprint": {},
        "plugin_metrics": [],
        "coverage": coverage,
    }


def _direct_report(
    site: str, task: Dict[str, Any], rows: List[Dict[str, Any]]
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    builder = ReportBuilder(
        _to_scan_results(rows),
        target=str(task.get("target") or ""),
        summary={
            "started_at": task.get("started_at", 0.0),
            "duration": task.get("duration", 0.0),
            "request_count": task.get("request_count", 0),
            "mode": task.get("mode", ""),
            "fingerprint": task.get("fingerprint") or {},
            "plugin_metrics": task.get("plugin_metrics") or [],
        },
        coverage=task.get("coverage"),
    )
    report = builder.to_dict()
    report.pop("results", None)
    findings = [
        {
            "name": str(getattr(item, "name", "") or ""),
            "status": str(getattr(item, "status", "") or ""),
            "severity": str(getattr(item, "severity", "") or ""),
            "url": str(getattr(item, "url", "") or ""),
        }
        for item in builder.sorted_results()[:20]
    ]
    return report, findings


def _check_site(
    store: Storage,
    ctx: mcp_tools.ToolContext,
    site: str,
    report: Dict[str, Any],
) -> Tuple[int, List[str]]:
    problems: List[str] = []
    comparisons = 0
    rows = [row for row in (report.get("results") or []) if isinstance(row, dict)]
    task = _task_from_report(site, report)
    store.save_task(site, task)
    store.save_results(site, json.loads(json.dumps(rows, ensure_ascii=False)))

    # 1) get_report
    tool_report = mcp_tools.call_tool(ctx, "get_report", {"task_id": site})
    direct_report, direct_findings = _direct_report(site, task, rows)
    comparisons += 1
    if _canonical(tool_report.get("report")) != _canonical(direct_report):
        problems.append("%s get_report: report 与直接调用 ReportBuilder 不一致" % site)
    if _canonical(tool_report.get("findings")) != _canonical(direct_findings):
        problems.append("%s get_report: findings 与 ReportBuilder.sorted_results 不一致" % site)
    if int(tool_report.get("finding_count") or 0) != len(rows):
        problems.append(
            "%s get_report: finding_count=%r 与结果行数 %d 不一致" % (site, tool_report.get("finding_count"), len(rows))
        )
    if str(tool_report.get("task_id") or "") != site:
        problems.append("%s get_report: task_id=%r 不一致" % (site, tool_report.get("task_id")))

    # 2) get_results
    tool_results = mcp_tools.call_tool(ctx, "get_results", {"task_id": site, "limit": 1000})
    direct_results = {
        "task_id": site,
        "total": len(rows),
        "offset": 0,
        "returned": len(rows),
        "results": rows,
    }
    comparisons += 1
    if _canonical(tool_results) != _canonical(direct_results):
        problems.append("%s get_results: 工具输出与直接构造结果不一致" % site)

    # 3) plan_rescan（冻结时钟，generated_at 可逐字比较）
    with mock.patch.object(rescan_planner.time, "time", return_value=FROZEN_TIME):
        tool_plan = mcp_tools.call_tool(ctx, "plan_rescan", {"task_id": site})
        direct_plan = rescan_planner.build_rescan_plan(
            [row for row in store.get_results(site) if isinstance(row, dict)],
            target=str(task.get("target") or ""),
            mode=str(task.get("mode") or ""),
            source=site,
            source_kind="task",
            coverage=task.get("coverage") if isinstance(task.get("coverage"), dict) else None,
            request_count=int(task.get("request_count") or 0),
        )
    comparisons += 1
    if _canonical(tool_plan.get("plan")) != _canonical(direct_plan):
        problems.append("%s plan_rescan: plan 与直接调用 build_rescan_plan 不一致" % site)
    ai = tool_plan.get("ai")
    if not isinstance(ai, dict) or set(ai.keys()) != {"enabled", "status", "reason", "advisory"}:
        problems.append("%s plan_rescan: ai 包装字段结构异常 %r" % (site, ai))
    return comparisons, problems


def check_parity(reports_dir: Path = REPORTS_DIR) -> Tuple[int, int, List[str]]:
    """返回 (站点数, 对拍项数, 问题列表)。"""
    found = discover_primary_reports(reports_dir)
    sites = sorted(found.items())
    if not sites:
        return 0, 0, ["未发现任何 GT v1.2 站点报告：%s" % reports_dir]
    comparisons = 0
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="ruoyi-agent-gt-parity-") as tmp:
        store = Storage(str(Path(tmp) / "tasks.db"))
        ctx = mcp_tools.ToolContext(storage=store)
        for site, path in sites:
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                problems.append("%s: 读取报告失败：%s" % (site, exc))
                continue
            if not isinstance(report, dict):
                problems.append("%s: 报告不是 JSON 对象" % site)
                continue
            site_comparisons, site_problems = _check_site(store, ctx, site, report)
            comparisons += site_comparisons
            problems.extend(site_problems)
    if len(sites) < MIN_SITES:
        problems.append("GT v1.2 站点数 %d < %d" % (len(sites), MIN_SITES))
    return len(sites), comparisons, problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GT v1.2 工具层与直接调用引擎逐字对拍")
    parser.add_argument("--check", action="store_true", help="门禁模式（默认行为即门禁）")
    parser.add_argument("--reports-dir", default=str(REPORTS_DIR), help="GT 报告目录")
    args = parser.parse_args(argv)
    sites, comparisons, problems = check_parity(Path(args.reports_dir))
    if problems:
        print("[FAIL] GT v1.2 工具层逐字对拍未通过（%d 项问题）：" % len(problems))
        for item in problems[:40]:
            print("  - %s" % item)
        return 1
    print("[OK] GT v1.2 工具层逐字对拍：%d 站点 × 3 工具 = %d/%d 一致" % (sites, comparisons, sites * 3))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
