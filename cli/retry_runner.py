"""v2.5 WP-3：UNKNOWN 复扫闭环（--retry-unknown）。

设计边界
========
- 只重跑来源中 `status=UNKNOWN` 且 `actionability=auto` 的插件；`manual`（如
  `brute_blocked`）与 `not_applicable` 不进入自动复扫集合。
- 复扫只是**补齐前置条件后重跑**（会话/低权账号/预算等由用户显式提供），
  不改变判定判据，不新增第二套限速/预算/缓存：仍走 ScanRequest 既有通路，
  复用 TokenBucket、deadline、FingerprintCache 与 ReportBuilder。
- 来源可以是报告 JSON 文件或任务 id（从持久化 findings 读取）。
- 每次复扫递增 attempt（写入证据 retry_count 与结果 extra.attempt 便于审计）。
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import fields
from typing import Any, Dict, List, Optional, Sequence

from common.models import STATUS_UNKNOWN, Evidence, ScanResult, unknown_reason_action
from core.coverage import ACTION_AUTO, CoverageReport, actionability, build_coverage, coverage_diff
from core.storage import DEFAULT_DB_PATH
from lib.colors import GREEN, RED, RESET, SEPARATOR, YELLOW

MODE_ARGS = ("u", "m", "p", "l")


def _field(row: Any, key: str, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(key, default)
    return getattr(row, key, default)


def load_retry_source(source: str, db_path: str = "") -> Dict[str, Any]:
    """读取复扫来源（报告 JSON 文件或持久化任务 id）。

    Returns:
        {"kind", "source", "target", "mode", "results": [...], "coverage", "request_count"}

    Raises:
        ValueError: 来源为空 / 文件不存在 / 任务不存在 / JSON 非法
    """
    src = str(source or "").strip()
    if not src:
        raise ValueError("复扫来源不能为空")
    if os.path.isfile(src):
        try:
            with open(src, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except json.JSONDecodeError as e:
            raise ValueError(f"报告 JSON 解析失败: {src}: {e}") from e
        if not isinstance(data, dict):
            raise ValueError(f"报告 JSON 顶层必须是对象: {src}")
        return {
            "kind": "report",
            "source": src,
            "target": str(data.get("target", "") or ""),
            "mode": str(data.get("mode", "") or ""),
            "results": list(data.get("results") or []),
            "coverage": data.get("coverage"),
            "request_count": int(data.get("request_count", 0) or 0),
        }

    # 不是文件 → 按任务 id 查询持久化 findings
    db = db_path or DEFAULT_DB_PATH
    if not os.path.isfile(db):
        raise ValueError(f"未找到报告文件或任务库：{src}（任务库 {db} 不存在）")
    from core.storage import Storage

    storage = Storage(db)
    task = storage.get_task(src)
    if not task:
        raise ValueError(f"未找到任务: {src}（也不是存在的报告 JSON 文件）")
    rows = storage.get_results(src)
    return {
        "kind": "task",
        "source": src,
        "target": str(task.get("target", "") or ""),
        "mode": str(task.get("mode", "") or ""),
        "results": list(rows or []),
        "coverage": task.get("coverage"),
        "request_count": int(task.get("request_count", 0) or 0),
    }


def rows_to_scan_results(rows: Sequence[Any]) -> List[ScanResult]:
    """把报告/落盘的结果字典恢复为 ScanResult（过滤展示字段，兼容旧行）。"""
    allowed = {f.name for f in fields(ScanResult)}
    out: List[ScanResult] = []
    for row in rows:
        if isinstance(row, ScanResult):
            out.append(row)
            continue
        if not isinstance(row, dict):
            continue
        payload = {k: v for k, v in row.items() if k in allowed}
        payload.setdefault("kind", "")
        payload.setdefault("name", "")
        evidence = payload.get("evidence_v2")
        if isinstance(evidence, dict):
            payload["evidence_v2"] = Evidence.from_dict(evidence)
        out.append(ScanResult(**payload))
    return out


def select_retry_plugins(rows: Sequence[Any]) -> List[str]:
    """筛出可自动复扫的 UNKNOWN 对应插件名（去重保序）。"""
    plugins: List[str] = []
    seen = set()
    for row in rows:
        if str(_field(row, "status", "") or "") != STATUS_UNKNOWN:
            continue
        reason = str(_field(row, "unknown_reason", "") or "unclassified")
        if actionability(reason) != ACTION_AUTO:
            continue
        name = str(_field(row, "name", "") or "")
        if name and name not in seen:
            seen.add(name)
            plugins.append(name)
    return plugins


def source_attempt(rows: Sequence[Any]) -> int:
    """来源报告的最大 attempt（旧报告无该字段时按 1 处理）。"""
    best = 1
    for row in rows:
        extra = _field(row, "extra", {}) or {}
        attempt = 1
        if isinstance(extra, dict) and extra.get("attempt"):
            try:
                attempt = max(attempt, int(extra["attempt"]))
            except (TypeError, ValueError):
                pass
        evidence = _field(row, "evidence_v2", None)
        if isinstance(evidence, Evidence):
            evidence = evidence.to_dict()
        if isinstance(evidence, dict):
            try:
                attempt = max(attempt, int(evidence.get("retry_count", 0) or 0) + 1)
            except (TypeError, ValueError):
                pass
        best = max(best, attempt)
    return best


def retry_source_coverage(info: Dict[str, Any]) -> CoverageReport:
    """来源报告的覆盖度：优先读报告 coverage 块；旧报告按结果推导。"""
    cov = info.get("coverage")
    if isinstance(cov, CoverageReport):
        return cov
    if isinstance(cov, dict) and cov:
        try:
            return CoverageReport.from_dict(cov)
        except Exception:
            pass
    results = rows_to_scan_results(info.get("results") or [])
    names = [r.name for r in results if getattr(r, "name", "")]
    return build_coverage(results, candidates=names, request_count=int(info.get("request_count", 0) or 0))


def apply_retry_target(args: Any) -> Optional[Dict[str, Any]]:
    """解析 --retry-unknown 来源并写回 args（目标/插件/attempt）。

    未显式给目标时从来源报告读取 target/mode；没有可自动复扫项时提前退出，
    不发起任何扫描请求。
    """
    source = str(getattr(args, "retry_unknown", "") or "")
    if not source:
        return None
    if getattr(args, "file", None):
        print(f"{RED}[!]--retry-unknown 仅支持单目标复扫，不能与 -f 批量模式同用{RESET}")
        sys.exit(2)
    try:
        info = load_retry_source(source, getattr(args, "db_path", "") or "")
    except (OSError, ValueError) as e:
        print(f"{RED}[!]无法读取复扫来源：{e}{RESET}")
        sys.exit(2)

    # v2.7 WP-D：复扫计划联动（--with-ai-plan / --plan-step）——计划只出建议，
    # 执行集合仍由 select_retry_plugins 白名单决定；AI 不参与执行参数。
    plan: Optional[Dict[str, Any]] = None
    want_plan = bool(getattr(args, "with_ai_plan", False) or getattr(args, "plan_step", None))
    if want_plan:
        from cli.plan_runner import build_plan_for_source, write_plan_outputs
        from lib import rescan_planner

        plan, envelope = build_plan_for_source(info, args, source=source)
        print(rescan_planner.render_plan_text(plan))
        setattr(args, "_rescan_plan", plan)
        if isinstance(envelope, dict):
            setattr(args, "_rescan_plan_envelope", envelope)
            setattr(args, "_ai_last_envelope", envelope)
        report_dir = getattr(args, "report", None)
        if report_dir:
            plan_path, _env_path = write_plan_outputs(report_dir, plan, envelope)
            print(f"{GREEN}[*]复扫计划已写入：{plan_path}{RESET}")

    plugins = select_retry_plugins(info.get("results") or [])
    plan_step_selector = getattr(args, "plan_step", None)
    if plan_step_selector not in (None, ""):
        from lib import rescan_planner

        try:
            step = rescan_planner.select_plan_step(plan or {}, str(plan_step_selector))
        except ValueError as e:
            print(f"{RED}[!]{e}{RESET}")
            sys.exit(2)
        step_plugins = {str(name) for name in (step.get("plugins") or [])}
        plugins = [name for name in plugins if name in step_plugins]
        if not plugins:
            print(f"{RED}[!]复扫计划步骤 {step.get('step_id', '')} 没有可自动复扫的插件{RESET}")
            sys.exit(2)
        info["plan_step"] = str(step.get("step_id", ""))

    if not plugins:
        print(
            f"{YELLOW}[*]复扫来源中没有可自动复扫的 UNKNOWN（仅 actionability=auto 可复扫，"
            f"brute_blocked 等需人工复核）；无需执行{RESET}"
        )
        sys.exit(0)

    info["plugins"] = plugins
    info["attempt"] = source_attempt(info.get("results") or []) + 1

    has_target = any(getattr(args, k, None) not in (None, "__flag__") for k in MODE_ARGS)
    if not has_target:
        target = str(info.get("target", "") or "")
        if not target:
            print(f"{RED}[!]复扫来源缺少 target，请显式指定 -u <target>{RESET}")
            sys.exit(2)
        bare = [k for k in MODE_ARGS if getattr(args, k, None) == "__flag__"]
        src_mode = str(info.get("mode", "") or "")
        mode = bare[0] if bare else (src_mode if src_mode in MODE_ARGS else "u")
        setattr(args, mode, target)

    args._retry_info = info
    plan_step_txt = f"，计划步骤 {info['plan_step']}" if info.get("plan_step") else ""
    print(
        f"{YELLOW}[*]UNKNOWN 复扫（attempt {info['attempt']}{plan_step_txt}）：来源 {source}，"
        f"只重跑 {len(plugins)} 个插件（{', '.join(plugins[:5])}{' 等' if len(plugins) > 5 else ''}）{RESET}"
    )
    return info


def emit_retry_report(
    results: Sequence[ScanResult],
    coverage: Optional[CoverageReport],
    args: Any,
) -> Dict[str, Any]:
    """输出复扫 coverage_diff 与仍 UNKNOWN 清单；有 --report 时写 coverage_diff.json。"""
    info = getattr(args, "_retry_info", None)
    if not isinstance(info, dict):
        return {}
    before = retry_source_coverage(info)
    after = coverage
    if after is None:
        names = [str(getattr(r, "name", "") or "") for r in results]
        after = build_coverage(results, candidates=names)
    # v2.7：--plan-step 只重跑计划步骤子集时，after 只覆盖本次子集插件；
    # 直接拿来源全量覆盖率对比会把未重跑插件算成「丢失」（如 65.5% → 0%）。
    # 子集场景不给出全局有效判定率（N/A），只报告本次重跑子集的判定率变化；
    # 全量复扫（未带 plan_step）保持原有算法与输出结构不变。
    plan_step_id = str(info.get("plan_step") or "")
    subset_mode = bool(plan_step_id)
    if subset_mode:
        subset_plugins = [str(name) for name in (info.get("plugins") or [])]
        before_subset = build_coverage(
            rows_to_scan_results(info.get("results") or []),
            candidates=subset_plugins,
            request_count=int(info.get("request_count", 0) or 0),
        )
        subset_diff = coverage_diff(before_subset, after)
        diff: Dict[str, Any] = {
            "before_effective_rate": None,
            "after_effective_rate": None,
            "determined_delta": subset_diff["determined_delta"],
            "executed_delta": subset_diff["executed_delta"],
            "unknown_delta": subset_diff["unknown_delta"],
            "reason_delta": subset_diff["reason_delta"],
            "still_unknown": subset_diff["still_unknown"],
            "scope": "subset",
            "comparison": "N/A",
            "plan_step": plan_step_id,
            "subset_plugins": subset_plugins,
            "subset_before_effective_rate": subset_diff["before_effective_rate"],
            "subset_after_effective_rate": subset_diff["after_effective_rate"],
            "source_effective_rate": before.effective_rate,
        }
    else:
        diff = coverage_diff(before, after)
    still: List[Dict[str, str]] = []
    for r in results:
        if getattr(r, "status", "") != STATUS_UNKNOWN:
            continue
        code = str(getattr(r, "unknown_reason", "") or "unclassified")
        still.append(
            {
                "name": str(getattr(r, "name", "") or ""),
                "unknown_reason": code,
                "next_action_flag": unknown_reason_action(code).get("flag", ""),
            }
        )
    payload: Dict[str, Any] = {
        "attempt": info.get("attempt", 1),
        "plugins": list(info.get("plugins") or []),
        "coverage_diff": diff,
        "still_unknown": still,
    }
    print(SEPARATOR)
    if subset_mode:
        print(
            f"{YELLOW}[*]复扫结果（attempt {payload['attempt']}，计划步骤 {plan_step_id}，"
            f"仅重跑子集 {len(info.get('plugins') or [])} 个插件）：全局有效判定率 N/A"
            f"（子集复扫，未重跑插件不计作丢失；来源全量 {before.effective_rate * 100:.1f}% 不变）；"
            f"本次子集有效判定率 {diff['subset_before_effective_rate'] * 100:.1f}% → "
            f"{diff['subset_after_effective_rate'] * 100:.1f}%，"
            f"确定结论 {diff['determined_delta']:+d}{RESET}"
        )
    else:
        print(
            f"{YELLOW}[*]复扫结果（attempt {payload['attempt']}）：有效判定率 "
            f"{diff['before_effective_rate'] * 100:.1f}% → {diff['after_effective_rate'] * 100:.1f}%，"
            f"确定结论 {diff['determined_delta']:+d}{RESET}"
        )
    if still:
        print(f"{YELLOW}[*]仍 UNKNOWN {len(still)} 条（需人工复核或继续补条件）：{RESET}")
        for item in still[:20]:
            flag = f" 下一步 {item['next_action_flag']}" if item["next_action_flag"] else ""
            print(f"{YELLOW}  - {item['name']} [{item['unknown_reason']}]{flag}{RESET}")
        if len(still) > 20:
            print(f"{YELLOW}  ...（共 {len(still)} 条，完整清单见 coverage_diff.json）{RESET}")
    else:
        print(f"{GREEN}[*]复扫后无剩余 UNKNOWN{RESET}")

    report_dir = getattr(args, "report", None)
    if report_dir:
        os.makedirs(report_dir, exist_ok=True)
        out = os.path.join(report_dir, "coverage_diff.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print(f"{GREEN}[*]复扫差异已写入：{out}{RESET}")
    args._retry_report = payload
    return payload
