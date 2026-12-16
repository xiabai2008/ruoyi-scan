"""v2.5 WP-2：报告级证据契约门禁测试（scripts/check_evidence_contract.py）。

用 ReportBuilder 生成的 v2 报告验证：
- 正常报告通过
- CONFIRMED/SAFE 缺 evidence_v2 被拦
- coverage 不可复算 / 与 by_status 不自洽被拦
- UNKNOWN 未登记原因码被拦
"""

from __future__ import annotations

import copy

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, Evidence, ScanResult
from core.coverage import build_coverage
from core.report import ReportBuilder
from scripts.check_evidence_contract import validate_report


def _report() -> dict:
    confirmed = ScanResult(
        kind="vuln",
        name="契约-确认项",
        status=STATUS_CONFIRMED,
        url="http://target.test/x",
        evidence="命中",
        extra={"vuln_type": "sqli"},
    )
    confirmed.evidence_v2 = Evidence(
        request_digest="sha256:1111111111111111",
        response_digest="sha256:2222222222222222",
        matched_features=["vuln_type=sqli"],
    )
    safe = ScanResult(kind="info", name="契约-排除项", status=STATUS_SAFE, url="http://target.test/y", evidence="排除")
    safe.evidence_v2 = Evidence(
        request_digest="sha256:3333333333333333",
        response_digest="sha256:4444444444444444",
        negative_exclusions=["evidence: 排除"],
    )
    unknown = ScanResult(
        kind="info",
        name="契约-未知项",
        status=STATUS_UNKNOWN,
        url="http://target.test/z",
        evidence="登录墙",
        unknown_reason="auth_wall",
    )
    coverage = build_coverage(
        [confirmed, safe, unknown],
        candidates=["契约-确认项", "契约-排除项", "契约-未知项"],
        request_count=3,
    )
    builder = ReportBuilder(
        results=[confirmed, safe, unknown],
        target="http://target.test/",
        summary={"started_at": "2026-12-16", "duration": 1.0, "request_count": 3, "mode": "p"},
        dedup=False,
        coverage=coverage,
    )
    return builder.to_dict()


def test_valid_report_passes_contract():
    assert validate_report(_report()) == []


def test_missing_evidence_is_rejected():
    data = _report()
    data["results"][0].pop("evidence_v2")
    problems = validate_report(data)
    assert any("evidence_v2" in p for p in problems)


def test_missing_matched_features_for_confirmed_is_rejected():
    data = _report()
    data["results"][0]["evidence_v2"]["matched_features"] = []
    problems = validate_report(data)
    assert any("matched_features" in p for p in problems)


def test_missing_negative_exclusions_for_safe_is_rejected():
    data = _report()
    data["results"][1]["evidence_v2"]["negative_exclusions"] = []
    problems = validate_report(data)
    assert any("negative_exclusions" in p for p in problems)


def test_bad_effective_rate_is_rejected():
    data = _report()
    data["coverage"]["effective_rate"] = 0.99
    problems = validate_report(data)
    assert any("effective_rate" in p for p in problems)


def test_inconsistent_status_counts_are_rejected():
    data = _report()
    data["coverage"]["by_status"]["CONFIRMED"] += 1
    problems = validate_report(data)
    assert any("不自洽" in p for p in problems)


def test_missing_coverage_can_be_tolerated_for_legacy_reports():
    data = _report()
    del data["coverage"]
    assert validate_report(data, require_coverage=False) == []
    assert any("coverage" in p for p in validate_report(data))


def test_unregistered_unknown_reason_is_rejected():
    data = copy.deepcopy(_report())
    data["results"][2]["unknown_reason"] = "made_up_reason"
    problems = validate_report(data)
    assert any("未登记" in p for p in problems)


def test_missing_unknown_reason_is_rejected():
    data = copy.deepcopy(_report())
    data["results"][2]["unknown_reason"] = ""
    problems = validate_report(data)
    assert any("UNKNOWN 缺 unknown_reason" in p for p in problems)
