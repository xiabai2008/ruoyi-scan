"""v2.7 WP-D：UNKNOWN 复扫规划器（确定性规则层，不依赖 AI）。

定位与边界
==========
- 输入是一次扫描的结果（报告 JSON / 任务持久化 findings），输出按**预期收益**排序的
  RescanPlan（写入 `rescan_plan.json` 并可接 `--retry-unknown` 执行）。
- 规划器只出计划、不执行扫描；不改变三态判定，不改变 `select_retry_plugins` 白名单。
- 排序完全由确定性规则决定：`expected_gain`（可转化插件数）降序，同收益按"补齐条件
  成本"升序（低→中→高），再按 step_id 升序。AI 只负责补充说明文字（见 lib/ai_planner.py），
  不得改变顺序、插件集合、参数或预期收益——避免把可能过拟合的模型输出当成可靠输入。
- 原因码 → 可自动复扫由 `core.coverage.actionability` 唯一裁决；`manual` /
  `not_applicable` 永不进入 steps，`brute_blocked` 永不自动复扫。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from common.models import STATUS_UNKNOWN, UNKNOWN_REASON_HINTS, unknown_reason_action
from core.coverage import ACTION_AUTO, ACTION_MANUAL, ACTION_NOT_APPLICABLE, actionability

PLAN_SCHEMA_VERSION = "1.0"
PLAN_FEATURE = "rescan_plan"
PLAN_FILENAME = "rescan_plan.json"
PLAN_ENVELOPE_FILENAME = "rescan_plan.ai.json"

ADVISORY_RULE = "确定性规则排序（未调用大模型）"
ADVISORY_AI = "AI 建议，仅供参考"
DISCLAIMER = "计划仅为建议，不会自动执行；凭据与授权由用户提供。"
AI_DISCLAIMER = "AI 建议，仅供参考；计划不会自动执行，凭据与授权由用户提供；最终判定以三态引擎与人工复核为准。"
RANKING_DESCRIPTION = "按预期收益（可转化插件数）降序；同收益按补齐成本（低→中→高）升序，再按 step_id 稳定排序"

# 补齐条件（precondition）规格：同一前置条件的多个原因码聚合为一步，
# 补齐一次条件即可同时转化该步内的全部 UNKNOWN 插件（"同因聚合"）。
# flag 与 common.models.UNKNOWN_REASON_ACTIONS 保持一致（由单测守门）。
PRECONDITIONS: Dict[str, Dict[str, Any]] = {
    "time_budget": {
        "reasons": ("budget_exceeded",),
        "kind": "budget",
        "description": "调大扫描时间预算后重扫",
        "flag": "--time-budget 900",
        "requires_user_authorization": False,
        "risk_level": "low",
        "risk_notes": "仅增加单次扫描耗时；不新增凭据或攻击面",
        "cost_rank": 1,
        "cost_label": "低",
    },
    "network": {
        "reasons": ("unreachable",),
        "kind": "network",
        "description": "检查目标连通性/代理/超时后重扫",
        "flag": "--proxy 或 --timeout 30",
        "requires_user_authorization": False,
        "risk_level": "low",
        "risk_notes": "需确认目标当前可达且代理在授权范围内",
        "cost_rank": 1,
        "cost_label": "低",
    },
    "access_denied": {
        "reasons": ("denied",),
        "kind": "credential_or_budget",
        "description": "端点拒绝访问（401/403/429）：提高预算或换会话后重扫",
        "flag": "--auth-login user:pass 或 --time-budget 600",
        "requires_user_authorization": True,
        "risk_level": "medium",
        "risk_notes": "若使用账号需在授权范围内；仅提高预算不改变攻击面",
        "cost_rank": 2,
        "cost_label": "中",
    },
    "waf_bypass": {
        "reasons": ("blocked",),
        "kind": "bypass_or_throttle",
        "description": "启用 WAF 绕过或降低速率后重扫",
        "flag": "--bypass-waf",
        "requires_user_authorization": False,
        "risk_level": "medium",
        "risk_notes": "绕过/降速可能触发防护告警，需确认在授权测试窗口内",
        "cost_rank": 2,
        "cost_label": "中",
    },
    "oast_callback": {
        "reasons": ("oast_no_callback",),
        "kind": "oast_host",
        "description": "提供目标可达的带外回调地址后重扫",
        "flag": "--oast --oast-host <可达地址>",
        "requires_user_authorization": False,
        "risk_level": "medium",
        "risk_notes": "需确认回调地址从目标侧可达且属于你的受控资产",
        "cost_rank": 2,
        "cost_label": "中",
    },
    "auth_session": {
        "reasons": ("auth_wall", "no_session"),
        "kind": "credential",
        "description": "提供高权账号建立会话（登录墙/缺高权会话）",
        "flag": "--auth-login user:pass",
        "requires_user_authorization": True,
        "risk_level": "high",
        "risk_notes": "需确认账号在授权范围内；凭据必须由用户显式提供，规划器不会自动添加",
        "cost_rank": 3,
        "cost_label": "高",
    },
    "low_priv_account": {
        "reasons": ("no_lowpriv",),
        "kind": "credential",
        "description": "提供低权账号做垂直越权对照",
        "flag": "--surface-account user:pass",
        "requires_user_authorization": True,
        "risk_level": "high",
        "risk_notes": "需确认低权账号在授权范围内；凭据必须由用户显式提供，规划器不会自动添加",
        "cost_rank": 3,
        "cost_label": "高",
    },
}

_REASON_TO_PRECONDITION: Dict[str, str] = {
    str(reason): key for key, spec in PRECONDITIONS.items() for reason in spec["reasons"]
}


def _field(row: Any, key: str, default: Any = None) -> Any:
    if isinstance(row, Mapping):
        return row.get(key, default)
    return getattr(row, key, default)


def _text(value: Any, default: str = "") -> str:
    text = str(value if value is not None else "").strip()
    return text or default


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _resolve_reason(row: Any) -> str:
    """与 cli.retry_runner.select_retry_plugins 同一口径：空原因码记 unclassified（manual）。"""
    return _text(_field(row, "unknown_reason", ""), "unclassified")


def _row_attempt(row: Any) -> int:
    extra = _field(row, "extra", None)
    attempt = 1
    if isinstance(extra, Mapping):
        try:
            attempt = max(1, int(extra.get("attempt", 1) or 1))
        except (TypeError, ValueError):
            attempt = 1
    evidence = _field(row, "evidence_v2", None)
    if hasattr(evidence, "to_dict") and callable(getattr(evidence, "to_dict")):
        try:
            evidence = evidence.to_dict()
        except Exception:  # noqa: BLE001 - 证据摘要异常不影响规划
            evidence = None
    if isinstance(evidence, Mapping):
        try:
            attempt = max(attempt, int(evidence.get("retry_count", 0) or 0) + 1)
        except (TypeError, ValueError):
            pass
    return attempt


def _canonical_rows(rows: Sequence[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in rows:
        out.append(
            {
                "name": _text(_field(row, "name", "")),
                "status": _text(_field(row, "status", "")),
                "unknown_reason": _text(_field(row, "unknown_reason", "")),
                "url": _text(_field(row, "url", "")),
                "severity": _text(_field(row, "severity", "")),
                "attempt": _row_attempt(row),
            }
        )
    return out


def report_hash(rows: Sequence[Any]) -> str:
    """来源报告的稳定哈希（用于计划可复算/缓存键）。"""
    payload = json.dumps(_canonical_rows(rows), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _spec_for_reason(reason: str) -> Tuple[str, Dict[str, Any]]:
    key = _REASON_TO_PRECONDITION.get(reason)
    if key is not None:
        return key, PRECONDITIONS[key]
    # 兜底：未来新增的 auto 原因码若未登记，仍可生成计划（但不会改变既有排序口径）
    action = unknown_reason_action(reason)
    return "reason_" + (reason or "unclassified"), {
        "reasons": (reason,),
        "kind": "other",
        "description": _text(action.get("action"), "按建议补齐条件后重扫"),
        "flag": _text(action.get("flag"), ""),
        "requires_user_authorization": False,
        "risk_level": "medium",
        "risk_notes": "未登记补齐条件，请人工确认参数与授权",
        "cost_rank": 2,
        "cost_label": "中",
    }


def _plugin_list(acc: Dict[str, Any], name: str) -> None:
    if name and name not in acc["plugins"]:
        acc["plugins"].append(name)


def _build_step(acc: Dict[str, Any], priority: int, source_token: str) -> Dict[str, Any]:
    spec = acc["spec"]
    reasons: Dict[str, int] = dict(sorted(acc["reasons"].items(), key=lambda kv: (-int(kv[1]), str(kv[0]))))
    plugins = list(acc["plugins"])
    gain = len(plugins)
    reason_actions: Dict[str, Dict[str, str]] = {code: dict(unknown_reason_action(code)) for code in reasons}
    first_reason = next(iter(reasons), "")
    flag = _text(spec.get("flag"), "") or _text(reason_actions.get(first_reason, {}).get("flag"), "")
    action = _text(spec.get("description"), "")
    if not action:
        action = _text(reason_actions.get(first_reason, {}).get("action"), "按建议补齐条件后重扫")
    reasons_text = "、".join("%s×%d" % (code, int(count)) for code, count in reasons.items())
    rationale = "同因聚合：%s；补齐该条件可同时转化 %d 个插件（预期收益 %d，补齐成本 %s）" % (
        reasons_text or "未归类",
        gain,
        gain,
        _text(spec.get("cost_label"), "中"),
    )
    flag_part = (" " + flag) if flag else ""
    command_hint = "ruoyi-scan --retry-unknown %s --plan-step %d%s" % (source_token, priority, flag_part)
    return {
        "priority": priority,
        "rule_priority": priority,
        "step_id": str(acc["step_id"]),
        "actionability": ACTION_AUTO,
        "executable": True,
        "plugins": plugins,
        "count": int(acc["entries"]),
        "expected_gain": gain,
        "unknown_reasons": reasons,
        "preconditions": [
            {
                "kind": _text(spec.get("kind"), "other"),
                "description": _text(spec.get("description"), action),
                "flag": flag,
                "requires_user_authorization": bool(spec.get("requires_user_authorization", False)),
            }
        ],
        "action": action,
        "next_action_flag": flag,
        "reason_actions": reason_actions,
        "risk_level": _text(spec.get("risk_level"), "medium"),
        "risk_notes": _text(spec.get("risk_notes"), ""),
        "cost_rank": int(spec.get("cost_rank", 2)),
        "cost_label": _text(spec.get("cost_label"), "中"),
        "command_hint": command_hint,
        "rationale": rationale,
        "source": "rule",
        "ai_explanation": "",
    }


def _group_reason_reasons(acc: Dict[str, Dict[str, Any]], row: Any, reason: str) -> None:
    item = acc.setdefault(
        reason,
        {
            "reason": reason,
            "plugins": [],
            "count": 0,
            "next_action_flag": "",
            "why": "",
        },
    )
    name = _text(_field(row, "name", ""))
    if name and name not in item["plugins"]:
        item["plugins"].append(name)
    item["count"] = int(item["count"]) + 1
    action = unknown_reason_action(reason)
    hint = _text(UNKNOWN_REASON_HINTS.get(reason, ""), "")
    why = _text(action.get("action"), "") or hint or "需人工复核"
    item["why"] = why
    item["next_action_flag"] = _text(action.get("flag"), "")


def build_rescan_plan(
    rows: Sequence[Any],
    *,
    target: str = "",
    mode: str = "",
    source: str = "",
    source_kind: str = "",
    coverage: Any = None,
    request_count: int = 0,
) -> Dict[str, Any]:
    """从扫描结果构建确定性 RescanPlan（纯规则、可复算、不含任何 AI 输出）。"""
    auto_steps: Dict[str, Dict[str, Any]] = {}
    manual_acc: Dict[str, Dict[str, Any]] = {}
    na_acc: Dict[str, Dict[str, Any]] = {}
    unknown_total = 0
    auto_entries = 0
    manual_entries = 0
    na_entries = 0
    all_auto_plugins: List[str] = []

    for row in rows:
        status = _text(_field(row, "status", ""))
        if status != STATUS_UNKNOWN:
            continue
        unknown_total += 1
        reason = _resolve_reason(row)
        act = actionability(reason)
        if act == ACTION_AUTO:
            auto_entries += 1
            pre_key, spec = _spec_for_reason(reason)
            acc = auto_steps.get(pre_key)
            if acc is None:
                acc = {
                    "step_id": pre_key,
                    "spec": spec,
                    "reasons": {},
                    "plugins": [],
                    "entries": 0,
                }
                auto_steps[pre_key] = acc
            reasons_map: Dict[str, int] = acc["reasons"]
            reasons_map[reason] = int(reasons_map.get(reason, 0)) + 1
            name = _text(_field(row, "name", ""))
            _plugin_list(acc, name)
            if name and name not in all_auto_plugins:
                all_auto_plugins.append(name)
            acc["entries"] = int(acc["entries"]) + 1
        elif act == ACTION_MANUAL:
            manual_entries += 1
            _group_reason_reasons(manual_acc, row, reason)
        elif act == ACTION_NOT_APPLICABLE:
            na_entries += 1
            _group_reason_reasons(na_acc, row, reason)
        else:
            manual_entries += 1
            _group_reason_reasons(manual_acc, row, reason)

    # 只保留有插件名的步骤（与 --retry-unknown 按插件名重跑一致）
    usable = [acc for acc in auto_steps.values() if acc["plugins"]]
    usable.sort(
        key=lambda acc: (
            -len(acc["plugins"]),
            int(acc["spec"].get("cost_rank", 2)),
            str(acc["step_id"]),
        )
    )
    source_token = _text(source, "report.json")
    steps: List[Dict[str, Any]] = [_build_step(acc, idx, source_token) for idx, acc in enumerate(usable, start=1)]

    def _finish_groups(groups: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        items = list(groups.values())
        items.sort(key=lambda item: (-int(item["count"]), str(item["reason"])))
        out: List[Dict[str, Any]] = []
        for item in items:
            out.append(
                {
                    "reason": item["reason"],
                    "plugins": list(item["plugins"]),
                    "count": int(item["count"]),
                    "why_manual": str(item["why"]),
                    "next_action_flag": str(item["next_action_flag"]),
                }
            )
        return out

    manual_items = _finish_groups(manual_acc)
    na_items = _finish_groups(na_acc)

    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "feature": PLAN_FEATURE,
        "target": _text(target),
        "mode": _text(mode),
        "source": _text(source),
        "source_kind": _text(source_kind),
        "report_hash": report_hash(rows),
        "request_count": int(request_count or 0),
        "generated_at": time.time(),
        "plan_mode": "deterministic",
        "advisory": ADVISORY_RULE,
        "disclaimer": DISCLAIMER,
        "ranking": {"rule": "expected_gain desc, cost asc, step_id asc", "description": RANKING_DESCRIPTION},
        "summary": {
            "unknown_total": unknown_total,
            "auto": auto_entries,
            "manual": manual_entries,
            "not_applicable": na_entries,
            "steps": len(steps),
            "actionable_plugins": len(all_auto_plugins),
            "manual_groups": len(manual_items),
            "not_applicable_groups": len(na_items),
        },
        "steps": steps,
        "manual_items": manual_items,
        "not_applicable_items": na_items,
        "ai_summary": "",
    }


def select_plan_step(plan: Mapping[str, Any], selector: str) -> Dict[str, Any]:
    """按第 N 步（1-based 优先级）或 step_id 选择计划步骤；非法选择抛 ValueError。"""
    raw = _text(selector)
    steps_raw = plan.get("steps")
    steps: List[Dict[str, Any]] = [step for step in (steps_raw or []) if isinstance(step, dict)]
    if not steps:
        raise ValueError("复扫计划中没有可自动复扫的步骤")
    if raw:
        for step in steps:
            if str(step.get("step_id", "")) == raw:
                return step
    try:
        number = int(raw)
    except (TypeError, ValueError):
        raise ValueError(
            "无效的计划步骤：%s（可用第 1-%d 步或 step_id：%s）"
            % (
                raw or "(空)",
                len(steps),
                " / ".join(str(step.get("step_id", "")) for step in steps),
            )
        ) from None
    for step in steps:
        try:
            priority = int(step.get("priority", 0))
        except (TypeError, ValueError):
            priority = 0
        if priority == number:
            return step
    raise ValueError("复扫计划没有第 %s 步（共 %d 步）" % (raw, len(steps)))


def write_plan_file(out_dir: str, plan: Mapping[str, Any]) -> str:
    """把计划写入 out_dir/rescan_plan.json（原子写，不触碰基础报告）。"""
    directory = out_dir or "."
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, PLAN_FILENAME)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(dict(plan), fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    return path


def render_plan_text(plan: Mapping[str, Any], *, use_color: bool = True) -> str:
    """渲染终端可读计划文本（命令行呈现）。"""
    from lib.colors import RED, RESET, SEPARATOR, YELLOW

    def paint(color: str, text: str) -> str:
        return "%s%s%s" % (color, text, RESET) if use_color else text

    summary = _as_dict(plan.get("summary"))
    steps: List[Dict[str, Any]] = [step for step in _as_list(plan.get("steps")) if isinstance(step, dict)]
    manual: List[Dict[str, Any]] = [item for item in _as_list(plan.get("manual_items")) if isinstance(item, dict)]
    na: List[Dict[str, Any]] = [item for item in _as_list(plan.get("not_applicable_items")) if isinstance(item, dict)]
    mode_text = (
        "LLM 辅助说明（AI 建议，仅供参考；排序仍由规则决定）"
        if str(plan.get("plan_mode", "")) == "llm_assisted"
        else ADVISORY_RULE
    )
    lines: List[str] = [
        SEPARATOR if use_color else "=" * 60,
        paint(
            YELLOW,
            "[*]UNKNOWN 复扫计划：target=%s；UNKNOWN %s 条（可自动复扫 %s / 需人工 %s / 不适用 %s）；模式：%s"
            % (
                plan.get("target") or "-",
                summary.get("unknown_total", 0),
                summary.get("auto", 0),
                summary.get("manual", 0),
                summary.get("not_applicable", 0),
                mode_text,
            ),
        ),
        paint(YELLOW, "[*]排序依据：%s" % RANKING_DESCRIPTION),
    ]
    ai_summary = _text(plan.get("ai_summary"), "")
    if ai_summary:
        lines.append(paint(YELLOW, "[*]AI 概览（仅供参考）：%s" % ai_summary))
    if not steps:
        lines.append(paint(YELLOW, "[!]没有可自动复扫的 UNKNOWN 步骤（仅需人工复核或不适用项）"))
    for step in steps:
        preconditions = _as_list(step.get("preconditions"))
        needs_auth = any(isinstance(p, Mapping) and bool(p.get("requires_user_authorization")) for p in preconditions)
        auth_txt = "，需用户授权" if needs_auth else ""
        lines.append(
            paint(
                YELLOW,
                "  %s. [%s] 预期收益 %s 个插件（风险 %s%s）· 条件 %s"
                % (
                    step.get("priority", ""),
                    step.get("step_id", ""),
                    step.get("expected_gain", 0),
                    step.get("risk_level", ""),
                    auth_txt,
                    step.get("next_action_flag") or "（无）",
                ),
            )
        )
        reasons_raw = _as_dict(step.get("unknown_reasons"))
        reasons_txt = "、".join("%s×%s" % (k, v) for k, v in reasons_raw.items()) or "未归类"
        plugins = _as_list(step.get("plugins"))
        lines.append("     原因：%s；插件：%s" % (reasons_txt, "、".join(str(p) for p in plugins)))
        rationale = _text(step.get("rationale"), "")
        if rationale:
            lines.append("     规则说明：%s" % rationale)
        ai_expl = _text(step.get("ai_explanation"), "")
        if ai_expl:
            lines.append(paint(YELLOW, "     AI 说明（仅供参考）：%s" % ai_expl))
        lines.append("     命令：%s" % step.get("command_hint", ""))
    if manual:
        lines.append(paint(RED, "[!]人工复核（不进入自动复扫）："))
        for item in manual[:10]:
            plugins = _as_list(item.get("plugins"))
            lines.append(
                paint(
                    YELLOW,
                    "  - %s × %s：%s — %s"
                    % (
                        item.get("reason", ""),
                        item.get("count", 0),
                        "、".join(str(p) for p in plugins),
                        item.get("why_manual", ""),
                    ),
                )
            )
        if len(manual) > 10:
            lines.append("  ...（共 %d 组，完整清单见 %s）" % (len(manual), PLAN_FILENAME))
    if na:
        lines.append(paint(YELLOW, "[*]不适用/正确行为：%d 组（不计入可提升空间）" % len(na)))
    lines.append(paint(YELLOW, "[!]%s" % plan.get("disclaimer", DISCLAIMER)))
    return "\n".join(lines)


__all__ = [
    "ADVISORY_AI",
    "ADVISORY_RULE",
    "AI_DISCLAIMER",
    "DISCLAIMER",
    "PLAN_ENVELOPE_FILENAME",
    "PLAN_FEATURE",
    "PLAN_FILENAME",
    "PLAN_SCHEMA_VERSION",
    "PRECONDITIONS",
    "RANKING_DESCRIPTION",
    "build_rescan_plan",
    "render_plan_text",
    "report_hash",
    "select_plan_step",
    "write_plan_file",
]
