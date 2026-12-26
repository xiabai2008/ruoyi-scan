"""v2.7 WP-D：复扫计划 CLI 入口（--ai-rescan-plan 与 --retry-unknown 联动共用）。

层：控制层（cli）｜下游：lib.rescan_planner（确定性） / lib.ai_planner（可选说明）
边界：只出计划不执行扫描；AI 只补说明，不改变顺序/插件/参数；未配置或失败时静默回退规则计划。
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from lib import rescan_planner


def build_plan_for_source(
    info: Dict[str, Any],
    args: Any,
    *,
    source: str,
    use_ai: bool = True,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """从 load_retry_source 结果生成计划（AI 可选；失败/未配置回退确定性计划）。"""
    rows_raw = info.get("results")
    rows: List[Any] = list(rows_raw) if isinstance(rows_raw, list) else []
    kwargs: Dict[str, Any] = {
        "target": str(info.get("target", "") or ""),
        "mode": str(info.get("mode", "") or ""),
        "source": source,
        "source_kind": str(info.get("kind", "") or ""),
        "coverage": info.get("coverage"),
        "request_count": int(info.get("request_count", 0) or 0),
    }
    if not use_ai:
        return rescan_planner.build_rescan_plan(rows, **kwargs), None

    from lib import ai_bootstrap

    planner_mod = ai_bootstrap.load_ai_module("planner")
    if planner_mod is None:
        return rescan_planner.build_rescan_plan(rows, **kwargs), None
    runtime = ai_bootstrap.resolve_runtime(args, feature=rescan_planner.PLAN_FEATURE, explicit=True)
    from lib.ai_feedback import emit_runtime_hint

    emit_runtime_hint(args, runtime)
    task_id = str(getattr(args, "_task_id", "") or "")
    if not task_id and str(info.get("kind", "")) == "task":
        task_id = source
    plan, envelope, _errors, _version = planner_mod.execute_rescan_plan(rows, runtime, task_id=task_id, **kwargs)
    from lib.ai_feedback import emit_verbose_fallback

    emit_verbose_fallback(args, envelope, feature=rescan_planner.PLAN_FEATURE)
    return plan, envelope


def write_plan_outputs(
    out_dir: str,
    plan: Dict[str, Any],
    envelope: Optional[Dict[str, Any]],
) -> Tuple[str, str]:
    """写入 rescan_plan.json（确定性计划）与 rescan_plan.ai.json（AIEnvelope 侧车）。"""
    directory = out_dir or "reports"
    os.makedirs(directory, exist_ok=True)
    plan_path = rescan_planner.write_plan_file(directory, plan)
    envelope_path = ""
    if isinstance(envelope, dict):
        from lib import ai_bootstrap

        render_mod = ai_bootstrap.load_ai_module("render")
        if render_mod is not None:
            try:
                envelope_path = str(
                    render_mod.write_sidecar(
                        directory,
                        envelope,
                        filename=rescan_planner.PLAN_ENVELOPE_FILENAME,
                    )
                )
            except Exception:  # noqa: BLE001 - 侧车写入失败不影响计划主体
                envelope_path = ""
    return plan_path, envelope_path


def run_rescan_plan_mode(args: Any) -> int:
    """--ai-rescan-plan <report.json|task_id>：只生成计划并落盘，不发起扫描。"""
    from cli.retry_runner import load_retry_source
    from lib.colors import GREEN, RED, RESET, YELLOW

    source = str(getattr(args, "ai_rescan_plan", "") or "").strip()
    if not source:
        print(f"{RED}[!]--ai-rescan-plan 需要报告 JSON 或任务 id{RESET}")
        return 2
    try:
        info = load_retry_source(source, getattr(args, "db_path", "") or "")
    except (OSError, ValueError) as e:
        print(f"{RED}[!]无法读取计划来源：{e}{RESET}")
        return 2

    plan, envelope = build_plan_for_source(info, args, source=source)
    out_dir = getattr(args, "report", None) or "reports"
    plan_path, _envelope_path = write_plan_outputs(out_dir, plan, envelope)
    print(rescan_planner.render_plan_text(plan))

    if envelope is None:
        print(f"{GREEN}[*]复扫计划已写入（确定性规则）：{plan_path}{RESET}")
        return 0
    status = str(envelope.get("status") or "")
    reason = str(envelope.get("reason") or "-")
    if status == "ready":
        mode_label = (
            "LLM 辅助说明（AI 建议，仅供参考）" if plan.get("plan_mode") == "llm_assisted" else "确定性规则计划"
        )
        print(f"{GREEN}[*]复扫计划已写入（{mode_label}）：{plan_path}{RESET}")
    else:
        print(
            f"{YELLOW}[!]复扫计划已写入（AI 不可用：status={status or 'unknown'}，reason={reason}；"
            f"已使用确定性规则计划）：{plan_path}{RESET}"
        )
    try:
        setattr(args, "_ai_last_envelope", envelope)
    except Exception:  # noqa: BLE001
        pass
    from cli.reporting import _maybe_ai_strict_exit

    _maybe_ai_strict_exit(args)
    return 0


__all__ = [
    "build_plan_for_source",
    "run_rescan_plan_mode",
    "write_plan_outputs",
]
