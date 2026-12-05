# v2.1 A4：UNKNOWN「补什么条件可判定」的契约测试
#
# 背景：v1.7 的 UNKNOWN 只有原因码，没有下一步。567 条里 363 条（64%）不是「测不了」
# 而是缺外部条件（登录墙/低权账号/高权会话/预算），报告却不告诉用户缺什么。
#
# 这里锁三件事：
#   1. 每个原因码都必须有下一步动作（新增原因码漏配会静默变成「需人工复核」）
#   2. 报告单条结果的序列化形状固定（消费方不必判空键）
#   3. 报告摘要带 UNKNOWN 归因与动作分布

from common.models import (
    ALL_UNKNOWN_REASONS,
    STATUS_CONFIRMED,
    STATUS_UNKNOWN,
    UNKNOWN_REASON_ACTIONS,
    ScanResult,
    unknown_reason_action,
)
from core.report import ReportBuilder


def test_every_reason_has_next_action():
    """新增原因码必须同时给出「下一步动作」，否则报告会退化成「需人工复核」。"""
    missing = [code for code in ALL_UNKNOWN_REASONS if code not in UNKNOWN_REASON_ACTIONS]
    assert not missing, "以下原因码缺下一步动作：%s" % missing


def test_unknown_result_serializes_next_action():
    r = ScanResult(
        kind="vuln",
        name="部门树越权访问",
        status=STATUS_UNKNOWN,
        unknown_reason="no_lowpriv",
    )
    d = r.to_dict()
    assert d["unknown_reason"] == "no_lowpriv"
    assert "低权账号" in d["next_action"]
    assert "--surface-account" in d["next_action_flag"]


def test_confirmed_result_has_empty_next_action():
    """非 UNKNOWN 不该带「补条件」提示——否则报告里全是无关建议。"""
    r = ScanResult(kind="vuln", name="SQL 注入", status=STATUS_CONFIRMED)
    d = r.to_dict()
    assert d["next_action"] == "" and d["next_action_flag"] == ""


def test_unknown_reason_action_falls_back_for_unknown_code():
    """未知码不能抛异常（旧报告可能带已删除的原因码）。"""
    assert unknown_reason_action("legacy_code")["action"]


def test_report_summary_has_unknown_distributions():
    results = [
        ScanResult(kind="vuln", name="A", status=STATUS_UNKNOWN, unknown_reason="auth_wall"),
        ScanResult(kind="vuln", name="B", status=STATUS_UNKNOWN, unknown_reason="auth_wall"),
        ScanResult(kind="vuln", name="C", status=STATUS_UNKNOWN, unknown_reason="budget_exceeded"),
        ScanResult(kind="vuln", name="D", status=STATUS_CONFIRMED),
    ]
    data = ReportBuilder(results=results, target="http://127.0.0.1:19101/").to_dict()
    assert data["unknown_reasons"] == {"auth_wall": 2, "budget_exceeded": 1}
    actions = data["unknown_next_actions"]
    assert sum(actions.values()) == 3
    # 同类原因合并成一条动作（键是动作文案，参数在单条结果的 next_action_flag 里）
    assert any("登录墙" in action for action in actions), actions
