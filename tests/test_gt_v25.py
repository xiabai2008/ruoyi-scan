"""v2.5 GT v1.2 门禁与视角口径测试。"""

from __future__ import annotations

import json

from scripts.check_gt_v25 import DEFAULT_DOC, compute, validate
from scripts.verdict_experiment import discover_reports_by_view, evaluate


def test_committed_gt_v12_data_passes_gate():
    gt, results, problems = compute()
    problems = validate(results, problems, DEFAULT_DOC)
    assert problems == [], problems

    primary = results["primary"]["dataset"]
    anon = results["anon"]["dataset"]
    auth = results["auth"]["dataset"]
    assert anon["sites_evaluated"] == 30
    assert primary["sites_evaluated"] == 30
    assert primary["effective_rate"] >= 0.75
    assert anon["effective_rate"] >= 0.75
    assert results["primary"]["modes"]["G0"]["precision"] >= 0.80
    assert results["auth"]["modes"]["G0"]["precision"] >= 0.80
    assert results["auth"]["modes"]["G0"]["fp"] == 0
    assert auth["requires_auth"]["determination_rate"] >= 0.70
    # G3 认证视角必须有真实的登录成功报告（不是匿名报告顶替）
    assert auth["sites_evaluated"] >= 1
    assert 0 < auth["sites_evaluated"] < 30


def test_auth_view_only_accepts_login_success_reports(tmp_path):
    for name, admin_status in (("S1-anon", "not_attempted"), ("S2-auth", "failed"), ("S3-auth", "ok")):
        d = tmp_path / name
        d.mkdir()
        payload = {
            "target": "http://s/",
            "results": [{"name": "A", "status": "SAFE"}],
            "meta": {"auth_status": {"admin": admin_status, "surface": "not_attempted"}},
        }
        (d / "report.json").write_text(json.dumps(payload), encoding="utf-8")
    auth_reports = discover_reports_by_view(tmp_path, "auth")
    assert set(auth_reports) == {"S3"}
    anon_reports = discover_reports_by_view(tmp_path, "anon")
    assert set(anon_reports) == {"S1"}


def test_candidates_only_excludes_not_loaded_plugin(tmp_path):
    report_dir = tmp_path / "S1-anon"
    report_dir.mkdir()
    (report_dir / "report.json").write_text(
        json.dumps(
            {
                "target": "http://s1/",
                "results": [{"name": "A", "status": "SAFE"}],
                "meta": {"auth_status": {"admin": "not_attempted"}},
            }
        ),
        encoding="utf-8",
    )
    gt = {
        "schema": "ruoyi-scan-verdict-gt",
        "entries": [
            {"site": "S1", "plugin": "A", "gt_label": "safe", "sources": ["x"]},
            {"site": "S1", "plugin": "B", "gt_label": "vulnerable", "sources": ["x"]},
        ],
    }
    strict = evaluate(gt, tmp_path, anon_only=True)
    assert strict["dataset"]["entries_evaluated"] == 2
    assert strict["dataset"]["statuses"].get("MISSING") == 1

    candidate = evaluate(gt, tmp_path, anon_only=True, candidates_only=True)
    assert candidate["dataset"]["entries_evaluated"] == 1
    assert candidate["dataset"]["decidable_entries"] == 1
    assert candidate["dataset"]["effective_rate"] == 1.0
    assert "MISSING" not in candidate["dataset"]["statuses"]


def test_gt_unknown_label_excluded_from_effective_rate(tmp_path):
    report_dir = tmp_path / "S1-anon"
    report_dir.mkdir()
    (report_dir / "report.json").write_text(
        json.dumps(
            {
                "target": "http://s1/",
                "results": [{"name": "A", "status": "SAFE"}, {"name": "B", "status": "UNKNOWN"}],
                "meta": {"auth_status": {"admin": "not_attempted"}},
            }
        ),
        encoding="utf-8",
    )
    gt = {
        "schema": "ruoyi-scan-verdict-gt",
        "entries": [
            {"site": "S1", "plugin": "A", "gt_label": "safe", "sources": ["x"]},
            {"site": "S1", "plugin": "B", "gt_label": "unknown", "sources": ["x"]},
        ],
    }
    result = evaluate(gt, tmp_path, anon_only=True, candidates_only=True)
    assert result["dataset"]["entries_evaluated"] == 2
    assert result["dataset"]["decidable_entries"] == 1
    assert result["dataset"]["effective_rate"] == 1.0
    assert result["dataset"]["effective_rate_all_entries"] == 0.5
