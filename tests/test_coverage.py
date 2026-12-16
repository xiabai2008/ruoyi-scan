"""v2.5 WP-1：判定覆盖率（有效判定率）单元测试。

覆盖口径：
- 分母固定为候选插件数（取消/预算/未执行时不得缩水）
- effective_rate 与 by_status / by_plugin 自洽
- actionability 三分类（auto / manual / not_applicable）无遗漏
- 归属维度（site/host）沿用 lib.attribution 口径
- 序列化 / 反序列化 / coverage_diff
"""

from __future__ import annotations

import json

from common.models import (
    ALL_UNKNOWN_REASONS,
    STATUS_CONFIRMED,
    STATUS_SAFE,
    STATUS_UNKNOWN,
    ScanResult,
    UnknownReason,
)
from core.coverage import (
    ACTION_AUTO,
    ACTION_MANUAL,
    ACTION_NOT_APPLICABLE,
    UNKNOWN_ACTIONABILITY,
    CoverageReport,
    actionability,
    build_coverage,
    coverage_diff,
    top_reasons,
)
from lib.attribution import ATTR_KEY, SCOPE_HOST, SCOPE_SITE


def _result(name: str, status: str, reason: str = "", url: str = "", scope: str = "") -> ScanResult:
    extra = {ATTR_KEY: {"scope": scope}} if scope else {}
    return ScanResult(
        kind="vuln" if status == STATUS_CONFIRMED else "info",
        name=name,
        status=status,
        url=url,
        evidence="证据",
        unknown_reason=reason,
        extra=extra,
    )


def test_actionability_covers_every_reason_code():
    """14 个原因码必须全部有分类，且分类集合恰为三种枚举。"""
    assert set(UNKNOWN_ACTIONABILITY) == set(ALL_UNKNOWN_REASONS)
    assert set(UNKNOWN_ACTIONABILITY.values()) == {ACTION_AUTO, ACTION_MANUAL, ACTION_NOT_APPLICABLE}


def test_actionability_classification_matches_plan():
    auto = {
        "auth_wall",
        "no_session",
        "no_lowpriv",
        "budget_exceeded",
        "blocked",
        "denied",
        "unreachable",
        "oast_no_callback",
    }
    manual = {"no_evidence", "insufficient_evidence", "unclassified", "brute_blocked"}
    not_applicable = {"endpoint_absent", "no_login_page"}
    for code in auto:
        assert actionability(code) == ACTION_AUTO
    for code in manual:
        assert actionability(code) == ACTION_MANUAL
    for code in not_applicable:
        assert actionability(code) == ACTION_NOT_APPLICABLE
    # 未知码/新增码不得进入自动复扫集合
    assert actionability("not_a_real_reason") == ACTION_MANUAL
    assert actionability("") == ACTION_MANUAL


def test_denominator_is_total_candidates_not_executed():
    """预算/取消/未执行的候选仍在分母：56.47% 的提升不能靠少跑插件换来。"""
    results = [
        _result("a", STATUS_CONFIRMED),
        _result("b", STATUS_SAFE),
        _result("c", STATUS_UNKNOWN, UnknownReason.BUDGET_EXCEEDED.value),
    ]
    cov = build_coverage(results, candidates=["a", "b", "c", "d", "e"], request_count=7)
    assert cov.total_candidates == 5
    assert cov.executed == 3
    assert cov.determined == 2
    assert cov.effective_rate == 2 / 5
    assert sum(cov.by_status.values()) == cov.executed
    assert cov.by_status[STATUS_CONFIRMED] == 1
    assert cov.by_status[STATUS_SAFE] == 1
    assert cov.by_status[STATUS_UNKNOWN] == 1
    assert cov.by_plugin == {"a": "CONFIRMED", "b": "SAFE", "c": "UNKNOWN"}
    assert "d" not in cov.by_plugin and "e" not in cov.by_plugin
    assert cov.request_count == 7


def test_effective_rate_zero_when_no_candidates_or_results():
    cov = build_coverage([], candidates=[], request_count=0)
    assert cov.total_candidates == 0
    assert cov.executed == 0
    assert cov.effective_rate == 0.0
    assert sum(cov.by_status.values()) == 0

    # 取消场景：候选已知但一条结果都没有产出
    cancelled = build_coverage([], candidates=["a", "b"], request_count=1)
    assert cancelled.total_candidates == 2
    assert cancelled.executed == 0
    assert cancelled.determined == 0
    assert cancelled.effective_rate == 0.0


def test_budget_exceeded_is_actionable_unknown_and_never_determined():
    results = [
        _result("a", STATUS_UNKNOWN, UnknownReason.BUDGET_EXCEEDED.value),
        _result("b", STATUS_UNKNOWN, UnknownReason.AUTH_WALL.value),
    ]
    cov = build_coverage(results, candidates=["a", "b"])
    assert cov.determined == 0
    assert cov.effective_rate == 0.0
    assert cov.actionable_unknown == 2
    assert cov.manual_unknown == 0
    assert cov.not_applicable_unknown == 0
    assert cov.by_reason == {"budget_exceeded": 1, "auth_wall": 1}
    # UNKNOWN 永不降级为 SAFE：by_status 中 SAFE 恒为 0
    assert cov.by_status[STATUS_SAFE] == 0


def test_three_way_actionability_counts():
    results = [
        _result("a", STATUS_UNKNOWN, UnknownReason.AUTH_WALL.value),
        _result("b", STATUS_UNKNOWN, UnknownReason.BRUTE_BLOCKED.value),
        _result("c", STATUS_UNKNOWN, UnknownReason.NO_LOGIN_PAGE.value),
        _result("d", STATUS_UNKNOWN, UnknownReason.UNCLASSIFIED.value),
        _result("e", STATUS_CONFIRMED),
    ]
    cov = build_coverage(results, candidates=["a", "b", "c", "d", "e"])
    assert cov.actionable_unknown == 1
    assert cov.manual_unknown == 2  # brute_blocked + unclassified
    assert cov.not_applicable_unknown == 1
    assert cov.determined == 1
    assert cov.effective_rate == 1 / 5


def test_non_candidate_results_are_ignored():
    """组件检测结果（非插件）与非候选结果不得进入插件口径指标。"""
    results = [
        _result("a", STATUS_CONFIRMED),
        _result("component-fastjson", STATUS_CONFIRMED),
        _result("ghost", STATUS_SAFE),
    ]
    cov = build_coverage(results, candidates=["a"])
    assert cov.total_candidates == 1
    assert cov.executed == 1
    assert cov.determined == 1
    assert cov.effective_rate == 1.0
    assert cov.by_plugin == {"a": "CONFIRMED"}


def test_duplicate_candidates_and_results_do_not_inflate_totals():
    results = [
        _result("a", STATUS_CONFIRMED),
        _result("a", STATUS_SAFE),  # 同候选的重复结果只取第一条
    ]
    cov = build_coverage(results, candidates=["a", "a", ""])
    assert cov.total_candidates == 1
    assert cov.executed == 1
    assert cov.determined == 1
    assert cov.effective_rate == 1.0
    assert cov.by_plugin == {"a": "CONFIRMED"}


def test_by_host_uses_attribution_scope():
    results = [
        _result("site-ok", STATUS_CONFIRMED, url="http://t/1", scope=SCOPE_SITE),
        _result("host-ok", STATUS_CONFIRMED, url="http://t:16379/", scope=SCOPE_HOST),
        _result("unknown-site", STATUS_UNKNOWN, UnknownReason.NO_SESSION.value, url="http://t/2"),
    ]
    cov = build_coverage(results, candidates=["site-ok", "host-ok", "unknown-site"])
    assert cov.by_host[SCOPE_SITE] == {"CONFIRMED": 1, "SAFE": 0, "UNKNOWN": 1}
    assert cov.by_host[SCOPE_HOST] == {"CONFIRMED": 1, "SAFE": 0, "UNKNOWN": 0}


def test_unknown_reason_defaults_to_unclassified():
    r = ScanResult(kind="info", name="x", status=STATUS_UNKNOWN, evidence="?")
    cov = build_coverage([r], candidates=["x"])
    assert cov.by_reason == {"unclassified": 1}
    assert cov.manual_unknown == 1


def test_roundtrip_serialization_and_rate_recomputable():
    results = [
        _result("a", STATUS_CONFIRMED),
        _result("b", STATUS_UNKNOWN, UnknownReason.AUTH_WALL.value),
    ]
    cov = build_coverage(results, candidates=["a", "b", "c"], request_count=12)
    data = cov.to_dict()
    encoded = json.dumps(data, ensure_ascii=False)
    restored = CoverageReport.from_dict(json.loads(encoded))
    assert restored == cov
    assert restored.total_candidates == 3
    assert restored.determined == 1
    assert restored.effective_rate == restored.determined / restored.total_candidates
    assert sum(restored.by_status.values()) == restored.executed
    # 键序固定（additive schema）
    assert list(data) == [
        "schema_version",
        "total_candidates",
        "executed",
        "determined",
        "effective_rate",
        "by_status",
        "by_reason",
        "by_plugin",
        "by_host",
        "actionable_unknown",
        "manual_unknown",
        "not_applicable_unknown",
        "request_count",
    ]


def test_from_dict_tolerates_old_shape():
    restored = CoverageReport.from_dict({"schema_version": "1.0", "total_candidates": 4})
    assert restored.total_candidates == 4
    assert restored.executed == 0
    assert restored.by_host == {}
    assert restored.effective_rate == 0.0


def test_top_reasons_is_deterministic_and_capped():
    cov = CoverageReport(
        by_reason={"b": 2, "a": 2, "c": 1, "d": 5},
    )
    assert top_reasons(cov, 3) == [("d", 5), ("a", 2), ("b", 2)]
    assert top_reasons(cov, 0) == []


def test_coverage_diff_reports_deltas():
    before = build_coverage(
        [_result("a", STATUS_UNKNOWN, UnknownReason.AUTH_WALL.value)],
        candidates=["a", "b"],
    )
    after = build_coverage(
        [
            _result("a", STATUS_CONFIRMED),
            _result("b", STATUS_UNKNOWN, UnknownReason.NO_SESSION.value),
        ],
        candidates=["a", "b"],
    )
    diff = coverage_diff(before, after)
    assert diff["determined_delta"] == 1
    assert diff["executed_delta"] == 1
    assert diff["before_effective_rate"] == 0.0
    assert diff["after_effective_rate"] == 0.5
    assert diff["still_unknown"] == 1
    assert diff["reason_delta"] == {"no_session": 1, "auth_wall": -1}
