"""v2.5 WP-2：结构化证据 v2 的模型、引擎封装与报告形状测试。

覆盖：
- Evidence 字段/键序/默认值/序列化
- ScanResult.to_dict() 的 evidence_v2 位置（unknown_reason 之后）与固定形状
- 引擎在 enrich/classify 之后统一封装，异常路径带 exception_class 摘要
- 脱敏红线：摘要不含 Cookie/口令/Token 原文
- --report-schema v1 省略新字段；v2 输出 coverage + evidence_v2
- SARIF properties 追加 evidence_v2 摘要与 coverage 引用，fingerprint 不变
"""

from __future__ import annotations

import hashlib
import json

from common.models import (
    STATUS_CONFIRMED,
    STATUS_SAFE,
    STATUS_UNKNOWN,
    Evidence,
    ScanResult,
    UnknownReason,
)
from core.coverage import build_coverage
from core.engine import ScanEngine
from core.evidence import build_evidence, build_exception_evidence
from core.report import ReportBuilder
from core.report_sarif import to_sarif

EVIDENCE_KEYS = [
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
]


class _StubSession:
    """最小会话桩：只提供证据需要的随机 session_id，不实现任何 HTTP 能力。"""

    session_id = "sess-test"
    authenticated = None

    def request(self, *args, **kwargs):
        raise AssertionError("证据封装不得发起 HTTP 请求")


class _ConfirmedPlugin:
    name = "证据测试-确认项"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_CONFIRMED,
            url=target + "confirmed",
            evidence="命中 marker=ok",
            extra={"vuln_type": "sqli", "status_code": 200, "payload_class": "sqli-error"},
        )


class _SafePlugin:
    name = "证据测试-排除项"
    path_scope = "root"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_SAFE,
            url=target + "safe",
            evidence="负向排除：响应与基线一致",
            extra={"baseline": "soft404: 200/len=1234"},
        )


class _RaisesPlugin:
    name = "证据测试-异常项"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        raise RuntimeError("boom token=supersecret")


def test_evidence_defaults_and_key_order():
    ev = Evidence()
    assert ev.schema_version == "1.0"
    assert ev.matched_features == [] and ev.negative_exclusions == []
    assert list(ev.to_dict()) == EVIDENCE_KEYS
    assert Evidence.from_dict(ev.to_dict()) == ev
    assert Evidence.from_dict({}) == Evidence()


def test_scan_result_to_dict_has_evidence_v2_after_unknown_reason():
    plain = ScanResult(kind="info", name="x", status=STATUS_UNKNOWN)
    data = plain.to_dict()
    keys = list(data)
    assert "next_action" in keys and "next_action_flag" in keys
    assert "evidence_v2" in keys
    assert keys.index("unknown_reason") < keys.index("evidence_v2") < keys.index("next_action")
    assert data["evidence_v2"] is None

    ev = Evidence(request_digest="sha256:aaa", response_digest="sha256:bbb", matched_features=["m"])
    with_ev = ScanResult(kind="vuln", name="y", status=STATUS_CONFIRMED, evidence_v2=ev)
    data2 = with_ev.to_dict()
    assert data2["evidence_v2"] == ev.to_dict()
    json.dumps(data2, ensure_ascii=False)  # 必须可 JSON 序列化


def test_engine_wraps_evidence_for_confirmed_and_safe():
    engine = ScanEngine(threads=1)
    session = _StubSession()
    results = engine.run([_ConfirmedPlugin, _SafePlugin], "http://target.test/", session)
    by_name = {r.name: r for r in results}

    confirmed = by_name["证据测试-确认项"]
    assert confirmed.status == STATUS_CONFIRMED
    ev = confirmed.evidence_v2
    assert isinstance(ev, Evidence)
    assert ev.request_digest.startswith("sha256:")
    assert ev.response_digest.startswith("sha256:")
    assert ev.session_id == "sess-test"
    assert ev.attribution == "site"
    assert ev.target_base == "api"
    assert ev.retry_count == 0
    assert ev.timestamp > 0
    assert any("vuln_type=sqli" in f for f in ev.matched_features)
    assert any("status_code=200" in f for f in ev.matched_features)
    assert "payload_class=sqli-error" in ev.matched_features
    # 终端与报告读同一份 to_dict
    assert confirmed.to_dict()["evidence_v2"]["request_digest"] == ev.request_digest

    safe = by_name["证据测试-排除项"]
    safe_ev = safe.evidence_v2
    assert safe_ev is not None
    assert safe_ev.target_base == "root"
    assert safe_ev.soft404_baseline == "soft404: 200/len=1234"
    assert safe_ev.negative_exclusions, "SAFE 必须有负向排除项"
    assert safe_ev.matched_features == []


def test_engine_exception_path_keeps_reason_and_hides_message():
    engine = ScanEngine(threads=1)
    results = engine.run([_RaisesPlugin], "http://target.test/", _StubSession())
    assert len(results) == 1
    result = results[0]
    assert result.status == STATUS_UNKNOWN
    assert result.unknown_reason == UnknownReason.INSUFFICIENT_EVIDENCE.value
    ev = result.evidence_v2
    assert isinstance(ev, Evidence)
    assert "exception_class=RuntimeError" in ev.negative_exclusions
    dumped = json.dumps(ev.to_dict(), ensure_ascii=False)
    assert "supersecret" not in dumped
    assert "supersecret" not in json.dumps(result.to_dict()["evidence_v2"], ensure_ascii=False)


def test_evidence_redacts_credentials_and_whitelists_extra():
    result = ScanResult(
        kind="vuln",
        name="x",
        status=STATUS_CONFIRMED,
        url="http://target.test/path?token=abc123",
        evidence="Authorization: Bearer abc123; cookie=JSESSIONID=deadbeef",
        extra={
            "cookie": "JSESSIONID=deadbeef",
            "password": "hunter2",
            "authorization": "Bearer abc123",
            "vuln_type": "sqli",
            "baseline": "",
        },
    )
    ev = build_evidence(None, result, _StubSession(), "http://target.test/")
    dumped = json.dumps(ev.to_dict(), ensure_ascii=False)
    for secret in ("abc123", "deadbeef", "hunter2", "jsessionid="):
        assert secret.lower() not in dumped.lower(), f"证据摘要泄露凭据: {secret}"
    assert "vuln_type=sqli" in ev.matched_features
    assert all("cookie" not in f.lower() and "password" not in f.lower() for f in ev.matched_features)
    # digest 是摘要而非原文
    assert ev.request_digest.startswith("sha256:") and "target.test" not in ev.request_digest


def test_exception_evidence_uses_only_exception_class():
    ev = build_exception_evidence(None, ValueError("password=topsecret"), None, "http://t/")
    assert ev.negative_exclusions == ["exception_class=ValueError"]
    assert "topsecret" not in json.dumps(ev.to_dict(), ensure_ascii=False)


def test_evidence_does_not_issue_requests():
    """证据封装只读已有字段：会话桩的任何 HTTP 调用都会 AssertionError。"""
    engine = ScanEngine(threads=1)
    results = engine.run([_ConfirmedPlugin], "http://target.test/", _StubSession())
    assert results[0].evidence_v2 is not None


def _report_builder(schema: str) -> ReportBuilder:
    result = ScanResult(
        kind="vuln",
        name="报告-确认项",
        status=STATUS_CONFIRMED,
        url="http://target.test/x",
        evidence="响应匹配 marker",
        extra={"vuln_type": "sqli"},
    )
    result.evidence_v2 = build_evidence(None, result, _StubSession(), "http://target.test/")
    cov = build_coverage([result], candidates=["报告-确认项", "未执行项"], request_count=5)
    summary = {"started_at": "2026-12-16 00:00:00", "duration": 1.0, "request_count": 5, "mode": "p"}
    return ReportBuilder(
        results=[result],
        target="http://target.test/",
        summary=summary,
        dedup=False,
        coverage=cov,
        report_schema=schema,
    )


def test_report_schema_v2_contains_new_fields():
    builder = _report_builder("v2")
    data = builder.to_dict()
    assert data["coverage"]["total_candidates"] == 2
    assert data["coverage"]["effective_rate"] == 0.5
    assert data["results"][0]["evidence_v2"]["matched_features"]
    html = builder.to_html()
    assert "判定覆盖度" in html and "证据详情 v2" in html
    csv_text = builder.to_csv()
    assert "# 覆盖度汇总" in csv_text


def test_report_schema_v1_omits_new_fields():
    builder = _report_builder("v1")
    data = builder.to_dict()
    assert "coverage" not in data
    assert "evidence_v2" not in data["results"][0]
    html = builder.to_html()
    assert "判定覆盖度" not in html
    assert "证据详情 v2" not in html
    assert "# 覆盖度汇总" not in builder.to_csv()


def test_sarif_properties_add_evidence_and_coverage_without_changing_fingerprint():
    builder = _report_builder("v2")
    doc = json.loads(to_sarif(builder))
    run = doc["runs"][0]
    assert run["properties"]["coverage"]["effective_rate"] == 0.5
    entry = run["results"][0]
    assert entry["properties"]["evidence_v2"]["request_digest"].startswith("sha256:")
    url = "http://target.test/x"
    expected = f"报告-确认项:{hashlib.sha256(url.encode('utf-8')).hexdigest()[:8]}"
    assert entry["partialFingerprints"]["primaryLocationLineHash"] == expected


def test_cli_report_schema_argument():
    from main import build_parser

    parser = build_parser()
    assert parser.parse_args([]).report_schema == "v2"
    assert parser.parse_args(["-u", "http://x/", "--report-schema", "v1"]).report_schema == "v1"


def test_scan_request_report_schema_default():
    from core.orchestrator import ScanRequest

    assert ScanRequest(target="http://x/").report_schema == "v2"
    assert ScanRequest(target="http://x/", report_schema="v1").report_schema == "v1"
