"""v2.5 WP-2：SARIF 平台 schema 校验（report-sarif 升 verified 的 E2E 证据）。

- 用 OASIS 官方 SARIF 2.1.0 JSON Schema（schemas/sarif-schema-2.1.0.json）校验渲染产物
- 跨运行去重指纹必须保持 `ruleId:sha256(url)[:8]`，不得被新字段破坏
- 故意破坏字段时校验必须失败（红跑证明门禁有效）
"""

from __future__ import annotations

import json
from pathlib import Path

from common.models import STATUS_CONFIRMED, STATUS_SAFE, Evidence, ScanResult
from core.coverage import build_coverage
from core.report import ReportBuilder
from core.report_sarif import to_sarif
from scripts.check_sarif_schema import DEFAULT_SCHEMA, validate_document


def _builder() -> ReportBuilder:
    confirmed = ScanResult(
        kind="vuln",
        name="SARIF-确认项",
        severity="high",
        status=STATUS_CONFIRMED,
        url="http://target.test/x",
        evidence="命中 marker",
        extra={"vuln_type": "sqli"},
    )
    confirmed.evidence_v2 = Evidence(
        request_digest="sha256:1111111111111111",
        response_digest="sha256:2222222222222222",
        matched_features=["vuln_type=sqli"],
    )
    safe = ScanResult(
        kind="info",
        name="SARIF-排除项",
        status=STATUS_SAFE,
        url="http://target.test/y",
        evidence="排除",
    )
    safe.evidence_v2 = Evidence(
        request_digest="sha256:3333333333333333",
        response_digest="sha256:4444444444444444",
        negative_exclusions=["evidence: 排除"],
    )
    coverage = build_coverage([confirmed, safe], candidates=["SARIF-确认项", "SARIF-排除项"], request_count=2)
    return ReportBuilder(
        results=[confirmed, safe],
        target="http://target.test/",
        summary={"started_at": "2026-12-16 00:00:00", "duration": 1.0, "request_count": 2, "mode": "p"},
        dedup=False,
        coverage=coverage,
    )


def _doc() -> dict:
    return json.loads(to_sarif(_builder()))


def test_schema_file_present_and_valid_json():
    schema = json.loads(Path(DEFAULT_SCHEMA).read_text(encoding="utf-8"))
    assert schema["title"].startswith("Static Analysis Results Format (SARIF)")
    assert "runs" in schema["required"]


def test_generated_sarif_passes_official_schema():
    doc = _doc()
    assert validate_document(doc) == []


def test_render_all_sarif_file_passes_official_schema(tmp_path):
    paths = _builder().render_all(str(tmp_path), formats=["sarif"], stem="report")
    assert len(paths) == 1 and paths[0].endswith(".sarif")
    doc = json.loads(Path(paths[0]).read_text(encoding="utf-8"))
    assert validate_document(doc) == []
    assert doc["runs"][0]["properties"]["coverage"]["determined"] == 2
    assert doc["runs"][0]["properties"]["coverage"]["effective_rate"] == 1.0


def test_fingerprint_injection_is_detected():
    doc = _doc()
    doc["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "fake:00000000"
    problems = validate_document(doc)
    assert any("指纹" in p for p in problems)


def test_missing_evidence_property_is_detected():
    doc = _doc()
    doc["runs"][0]["results"][0]["properties"].pop("evidence_v2")
    problems = validate_document(doc)
    assert any("evidence_v2" in p for p in problems)


def test_schema_rejects_missing_message():
    doc = _doc()
    del doc["runs"][0]["results"][0]["message"]
    problems = validate_document(doc)
    assert any(p.startswith("schema[") for p in problems)
