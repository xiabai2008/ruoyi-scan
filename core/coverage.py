"""判定覆盖率（v2.5 WP-1）：把「有多少项真正被判定」变成一等指标。

北极星指标「有效判定率」口径
============================
    effective_rate = (CONFIRMED + SAFE) / total_candidates

- 分母固定为**本轮加载并分组后的候选插件数**，不是 executed。
  预算耗尽、协作式取消、插件未启动时，分母不能缩水——否则「跑得越少、
  判定率越好看」的指标会欺骗读者。
- 分子只认三态中的 CONFIRMED 与 SAFE；UNKNOWN 永不降级为 SAFE。
- 组件检测结果（非插件）不进入本指标：`total_candidates` 的反事实主体是插件。
- 结果与候选插件按 `name` 对齐：`PluginBase.enrich()` 保证 `ScanResult.name`
  默认等于插件 `name`，且仓库内插件名唯一（由测试守门）。

归属维度（by_host）
==================
沿用 `lib/attribution.py` 的既有口径：`extra["attribution"]["scope"]` 为
`site`（站点级）/ `host`（宿主级，目标主机的其它端口）。本模块只消费
引擎已写入的标注结果，不重做 URL/端口归属判断。

actionability 三分类
====================
原因码 → 能否自动复扫是 WP-3 复扫闭环的输入，也是本模块统计
`actionable_unknown / manual_unknown / not_applicable_unknown` 的唯一事实源
（`UNKNOWN_REASON_ACTIONS` 保持不动，避免两处维护）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, UnknownReason
from lib.attribution import scope_of

COVERAGE_SCHEMA_VERSION = "1.0"

# 归属维度（与 lib/attribution.SCOPE_SITE / SCOPE_HOST 取值一致）
SCOPE_SITE = "site"
SCOPE_HOST = "host"

# actionability 三分类
ACTION_AUTO = "auto"  # 补齐 flag/凭据后可自动复扫
ACTION_MANUAL = "manual"  # 必须人工复核，不得自动重跑
ACTION_NOT_APPLICABLE = "not_applicable"  # 正确行为/不适用，不计入可提升空间

# 原因码 → actionability。必须覆盖 common.models.UnknownReason 的全部取值，
# 由 tests/test_coverage.py 断言无遗漏；未知/新增码默认 manual（安全侧：
# 宁可不自动重跑，也不把未知原因送进自动复扫）。
UNKNOWN_ACTIONABILITY: Dict[str, str] = {
    UnknownReason.AUTH_WALL.value: ACTION_AUTO,
    UnknownReason.NO_SESSION.value: ACTION_AUTO,
    UnknownReason.NO_LOWPRIV.value: ACTION_AUTO,
    UnknownReason.BUDGET_EXCEEDED.value: ACTION_AUTO,
    UnknownReason.BLOCKED.value: ACTION_AUTO,
    UnknownReason.DENIED.value: ACTION_AUTO,
    UnknownReason.UNREACHABLE.value: ACTION_AUTO,
    UnknownReason.OAST_NO_CALLBACK.value: ACTION_AUTO,
    UnknownReason.NO_EVIDENCE.value: ACTION_MANUAL,
    UnknownReason.INSUFFICIENT_EVIDENCE.value: ACTION_MANUAL,
    UnknownReason.UNCLASSIFIED.value: ACTION_MANUAL,
    UnknownReason.BRUTE_BLOCKED.value: ACTION_MANUAL,
    UnknownReason.ENDPOINT_ABSENT.value: ACTION_NOT_APPLICABLE,
    UnknownReason.NO_LOGIN_PAGE.value: ACTION_NOT_APPLICABLE,
}


def actionability(code: str) -> str:
    """原因码 → auto / manual / not_applicable。

    未知码按 manual 处理：自动复扫只对明确可补齐前置条件的白名单开放。
    """
    return UNKNOWN_ACTIONABILITY.get(str(code or ""), ACTION_MANUAL)


@dataclass
class CoverageReport:
    """一次扫描的判定覆盖度（可 JSON 序列化，报告/API/落盘共用同一形状）。"""

    schema_version: str = COVERAGE_SCHEMA_VERSION
    total_candidates: int = 0  # 本轮加载并分组后的候选插件数
    executed: int = 0  # 有结果返回的候选插件数（三态之一）
    determined: int = 0  # CONFIRMED + SAFE
    effective_rate: float = 0.0  # determined / total_candidates
    by_status: Dict[str, int] = field(default_factory=dict)
    by_reason: Dict[str, int] = field(default_factory=dict)  # unknown_reason -> count
    by_plugin: Dict[str, str] = field(default_factory=dict)  # plugin name -> status
    by_host: Dict[str, Dict[str, int]] = field(default_factory=dict)  # 归属维度 -> 状态计数
    actionable_unknown: int = 0
    manual_unknown: int = 0
    not_applicable_unknown: int = 0
    request_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转成 JSON 友好的字典（键序固定，additive 演进）。"""
        return {
            "schema_version": self.schema_version,
            "total_candidates": self.total_candidates,
            "executed": self.executed,
            "determined": self.determined,
            "effective_rate": self.effective_rate,
            "by_status": dict(self.by_status),
            "by_reason": dict(self.by_reason),
            "by_plugin": dict(self.by_plugin),
            "by_host": {key: dict(value) for key, value in self.by_host.items()},
            "actionable_unknown": self.actionable_unknown,
            "manual_unknown": self.manual_unknown,
            "not_applicable_unknown": self.not_applicable_unknown,
            "request_count": self.request_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CoverageReport":
        """从字典反序列化（旧报告缺少新字段时按默认值兼容）。"""
        by_host_raw = data.get("by_host") or {}
        by_host: Dict[str, Dict[str, int]] = {
            str(key): {str(status): int(count) for status, count in (value or {}).items()}
            for key, value in dict(by_host_raw).items()
        }
        return cls(
            schema_version=str(data.get("schema_version", COVERAGE_SCHEMA_VERSION)),
            total_candidates=int(data.get("total_candidates", 0) or 0),
            executed=int(data.get("executed", 0) or 0),
            determined=int(data.get("determined", 0) or 0),
            effective_rate=float(data.get("effective_rate", 0.0) or 0.0),
            by_status={str(k): int(v) for k, v in (data.get("by_status") or {}).items()},
            by_reason={str(k): int(v) for k, v in (data.get("by_reason") or {}).items()},
            by_plugin={str(k): str(v) for k, v in (data.get("by_plugin") or {}).items()},
            by_host=by_host,
            actionable_unknown=int(data.get("actionable_unknown", 0) or 0),
            manual_unknown=int(data.get("manual_unknown", 0) or 0),
            not_applicable_unknown=int(data.get("not_applicable_unknown", 0) or 0),
            request_count=int(data.get("request_count", 0) or 0),
        )


def _candidate_names(candidates: Optional[Iterable[str]]) -> List[str]:
    """候选插件名去重保序（空名不进入分母）。"""
    if candidates is None:
        return []
    names: List[str] = []
    seen = set()
    for raw in candidates:
        name = str(raw or "")
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def build_coverage(
    results: Sequence[Any],
    candidates: Optional[Iterable[str]] = None,
    request_count: int = 0,
) -> CoverageReport:
    """按结果与候选插件清单构建 CoverageReport。

    Args:
        results: 扫描结果列表（可包含组件结果、重复结果，非候选的会被忽略）
        candidates: 本轮候选插件名（加载并分组后的全量清单）。启动/预算/取消
            导致未产出结果的插件仍在分母中。为 None 时退化为按结果去重名推导
            （仅用于无候选上下文的调用方，不用于编排器口径）。
        request_count: 本轮实际请求数（仅记录，不参与率值计算）

    Returns:
        CoverageReport
    """
    result_list = list(results or [])
    names = _candidate_names(candidates)
    if candidates is None:
        inferred = _candidate_names(str(getattr(r, "name", "") or "") for r in result_list)
        names = inferred

    # 每个候选只取第一条结果：引擎对每个插件只产出一条；组件结果等非候选名
    # 不进入指标。重复结果（不应出现）按候选名去重，避免 executed > total。
    # 归属键优先取引擎写入的 extra["source_plugin_name"]（插件注册名），再回退 result.name：
    # 部分插件会按触发维度改 ScanResult.name（如 file_upload 的「任意扩展名上传（需登录）」），
    # 只按显示名匹配会把已执行且 CONFIRMED 的结果从 coverage 里漏掉，造成 by_status 与明细行不一致。
    per_candidate: Dict[str, Any] = {}
    name_set = set(names)
    for result in result_list:
        extra = getattr(result, "extra", None)
        source_name = str(extra.get("source_plugin_name") or "") if isinstance(extra, dict) else ""
        display_name = str(getattr(result, "name", "") or "")
        if source_name in name_set:
            cand_name = source_name
        elif display_name in name_set:
            cand_name = display_name
        else:
            continue
        if cand_name not in per_candidate:
            per_candidate[cand_name] = result

    by_status: Dict[str, int] = {STATUS_CONFIRMED: 0, STATUS_SAFE: 0, STATUS_UNKNOWN: 0}
    by_reason: Dict[str, int] = {}
    by_plugin: Dict[str, str] = {}
    by_host: Dict[str, Dict[str, int]] = {
        SCOPE_SITE: {STATUS_CONFIRMED: 0, STATUS_SAFE: 0, STATUS_UNKNOWN: 0},
        SCOPE_HOST: {STATUS_CONFIRMED: 0, STATUS_SAFE: 0, STATUS_UNKNOWN: 0},
    }
    actionable = manual = not_applicable = 0
    determined = 0

    for name in names:
        result = per_candidate.get(name)
        if result is None:
            continue  # 未执行/未产出结果：仍在分母，但不计 executed
        status = str(getattr(result, "status", "") or "")
        if status in by_status:
            by_status[status] += 1
        else:
            by_status[status] = by_status.get(status, 0) + 1
        by_plugin[name] = status

        scope = scope_of(result)
        if scope not in by_host:
            by_host[scope] = {}
        host_counts = by_host[scope]
        host_counts[status] = host_counts.get(status, 0) + 1

        if status in (STATUS_CONFIRMED, STATUS_SAFE):
            determined += 1
        elif status == STATUS_UNKNOWN:
            reason = str(getattr(result, "unknown_reason", "") or UnknownReason.UNCLASSIFIED.value)
            by_reason[reason] = by_reason.get(reason, 0) + 1
            kind = actionability(reason)
            if kind == ACTION_AUTO:
                actionable += 1
            elif kind == ACTION_NOT_APPLICABLE:
                not_applicable += 1
            else:
                manual += 1

    total = len(names)
    executed = len(per_candidate)
    effective_rate = (determined / total) if total else 0.0

    return CoverageReport(
        schema_version=COVERAGE_SCHEMA_VERSION,
        total_candidates=total,
        executed=executed,
        determined=determined,
        effective_rate=effective_rate,
        by_status=by_status,
        by_reason=by_reason,
        by_plugin=by_plugin,
        by_host=by_host,
        actionable_unknown=actionable,
        manual_unknown=manual,
        not_applicable_unknown=not_applicable,
        request_count=int(request_count or 0),
    )


def top_reasons(report: CoverageReport, limit: int = 3) -> List[Tuple[str, int]]:
    """按数量倒序返回 (原因码, 数量) 列表（并列按码名排序，结果确定）。"""
    ordered = sorted(report.by_reason.items(), key=lambda kv: (-kv[1], kv[0]))
    return ordered[: max(0, int(limit))]


def coverage_diff(before: CoverageReport, after: CoverageReport) -> Dict[str, Any]:
    """对比两次扫描的覆盖度（WP-3 复扫闭环的 coverage_diff 输出）。"""
    before_status = dict(before.by_status)
    after_status = dict(after.by_status)
    before_reason = dict(before.by_reason)
    after_reason = dict(after.by_reason)
    reason_delta: Dict[str, int] = {}
    for code in sorted(set(before_reason) | set(after_reason)):
        delta = int(after_reason.get(code, 0)) - int(before_reason.get(code, 0))
        if delta:
            reason_delta[code] = delta
    return {
        "before_effective_rate": before.effective_rate,
        "after_effective_rate": after.effective_rate,
        "determined_delta": int(after.determined) - int(before.determined),
        "executed_delta": int(after.executed) - int(before.executed),
        "unknown_delta": int(after_status.get(STATUS_UNKNOWN, 0)) - int(before_status.get(STATUS_UNKNOWN, 0)),
        "reason_delta": reason_delta,
        "still_unknown": int(after_status.get(STATUS_UNKNOWN, 0)),
    }
