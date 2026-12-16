#!/usr/bin/env python
"""v2.5 WP-2：报告级证据契约门禁（真实靶场扫描产物校验）。

校验对象是 `run_e2e.py` / CLI 生成的 report.json：
1. 所有 CONFIRMED / SAFE 结果必须带 `evidence_v2`（结构化字段齐全，
   摘要为 sha256，CONFIRMED 有正向特征、SAFE 有负向排除项）；
2. 报告必须带 `coverage` 块，且 `effective_rate = determined / total_candidates`、
   `determined = by_status.CONFIRMED + by_status.SAFE`、
   `executed = sum(by_status)`（有效判定率可复算）；
3. `unknown` 结果的原因码必须是非空的 14 个登记值之一（兜底码 unclassified 允许）。

用法：
    python scripts/check_evidence_contract.py /tmp/e2e/ruoyi/report.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, List

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common.models import ALL_UNKNOWN_REASONS, STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN  # noqa: E402

EVIDENCE_REQUIRED_KEYS = (
    "schema_version",
    "request_digest",
    "response_digest",
    "matched_features",
    "negative_exclusions",
    "soft404_baseline",
    "session_id",
    "retry_count",
    "attribution",
    "plugin_version",
    "target_base",
    "timestamp",
)


def validate_report(data: Any, require_coverage: bool = True) -> List[str]:
    """校验一份 report.json，返回问题列表（空列表=通过）。"""
    problems: List[str] = []
    if not isinstance(data, dict):
        return ["报告顶层不是 JSON 对象"]
    results = data.get("results")
    if not isinstance(results, list):
        return ["报告缺少 results 列表"]

    for index, row in enumerate(results):
        if not isinstance(row, dict):
            problems.append(f"results[{index}] 不是对象")
            continue
        name = row.get("name", "")
        status = str(row.get("status", "") or "")
        where = f"results[{index}] {name}"
        if status not in (STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN):
            problems.append(f"{where} status 非法: {status!r}")
        if status in (STATUS_CONFIRMED, STATUS_SAFE):
            evidence = row.get("evidence_v2")
            if not isinstance(evidence, dict):
                problems.append(f"{where} 状态={status} 缺 evidence_v2")
                continue
            missing = [key for key in EVIDENCE_REQUIRED_KEYS if key not in evidence]
            if missing:
                problems.append(f"{where} evidence_v2 缺字段: {missing}")
            for key in ("request_digest", "response_digest"):
                if not str(evidence.get(key, "") or "").startswith("sha256:"):
                    problems.append(f"{where} evidence_v2.{key} 不是 sha256 摘要")
            if status == STATUS_CONFIRMED and not (evidence.get("matched_features") or []):
                problems.append(f"{where} CONFIRMED 缺 matched_features")
            if status == STATUS_SAFE and not (evidence.get("negative_exclusions") or []):
                problems.append(f"{where} SAFE 缺 negative_exclusions")
        if status == STATUS_UNKNOWN:
            reason = str(row.get("unknown_reason", "") or "")
            if not reason:
                problems.append(f"{where} UNKNOWN 缺 unknown_reason")
            elif reason not in ALL_UNKNOWN_REASONS:
                problems.append(f"{where} UNKNOWN 原因码未登记: {reason!r}")

    if require_coverage:
        coverage = data.get("coverage")
        if not isinstance(coverage, dict):
            problems.append("报告缺少 coverage 块")
        else:
            try:
                total = int(coverage.get("total_candidates", 0) or 0)
                executed = int(coverage.get("executed", 0) or 0)
                determined = int(coverage.get("determined", 0) or 0)
                rate = float(coverage.get("effective_rate", 0.0) or 0.0)
                by_status = coverage.get("by_status") or {}
                confirmed = int(by_status.get(STATUS_CONFIRMED, 0) or 0)
                safe = int(by_status.get(STATUS_SAFE, 0) or 0)
                unknown = int(by_status.get(STATUS_UNKNOWN, 0) or 0)
            except (TypeError, ValueError):
                problems.append("coverage 字段类型非法")
            else:
                if total <= 0:
                    problems.append("coverage.total_candidates 必须 > 0")
                expected_rate = (determined / total) if total else 0.0
                if abs(rate - expected_rate) > 1e-9:
                    problems.append(f"coverage.effective_rate 不可复算: {rate} != {expected_rate}")
                if determined != confirmed + safe:
                    problems.append(f"coverage.determined 与 by_status 不自洽: {determined} != {confirmed + safe}")
                if executed != confirmed + safe + unknown:
                    problems.append(
                        f"coverage.executed 与 by_status 不自洽: {executed} != {confirmed + safe + unknown}"
                    )
    return problems


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="报告级证据与覆盖度契约门禁")
    parser.add_argument("reports", nargs="+", help="report.json 文件路径")
    parser.add_argument("--no-require-coverage", action="store_true", help="旧报告集：不要求 coverage 块")
    args = parser.parse_args(argv)
    import json

    failed = False
    for raw in args.reports:
        path = Path(raw)
        if not path.is_file():
            print(f"[FAIL] {path}: 文件不存在")
            failed = True
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] {path}: 解析失败: {e}")
            failed = True
            continue
        problems = validate_report(data, require_coverage=not args.no_require_coverage)
        if problems:
            failed = True
            print(f"[FAIL] {path}: {len(problems)} 个问题")
            for item in problems[:30]:
                print(f"  - {item}")
            if len(problems) > 30:
                print(f"  ... 其余 {len(problems) - 30} 条省略")
        else:
            results = data.get("results") or []
            confirmed = sum(1 for r in results if r.get("status") == STATUS_CONFIRMED)
            safe = sum(1 for r in results if r.get("status") == STATUS_SAFE)
            print(f"[OK] {path}: 证据契约通过（CONFIRMED {confirmed} / SAFE {safe} / 总 {len(results)}）")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
