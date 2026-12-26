"""v2.5 WP-3：UNKNOWN 复扫闭环（--retry-unknown）测试。

覆盖：
- 仅 actionability=auto 的 UNKNOWN 进入复扫集合（brute_blocked 等被排除）
- 来源支持报告 JSON 与任务 id（findings）
- 目标/模式推断、attempt 递增、ScanRequest 注入 plugins/attempt
- coverage_diff 与仍 UNKNOWN 清单输出、coverage_diff.json 落盘
- 引擎 attempt 审计：证据 retry_count 与 extra.attempt
"""

from __future__ import annotations

import json

import pytest

from cli.retry_runner import (
    apply_retry_target,
    emit_retry_report,
    load_retry_source,
    rows_to_scan_results,
    select_retry_plugins,
)
from cli.runner import _build_scan_request
from common.models import STATUS_CONFIRMED, STATUS_UNKNOWN, ScanResult
from core.coverage import build_coverage
from core.engine import ScanEngine
from core.storage import Storage
from main import build_parser


def _row(name: str, status: str, reason: str = "", extra: dict | None = None) -> dict:
    return {
        "kind": "vuln" if status == STATUS_CONFIRMED else "info",
        "name": name,
        "status": status,
        "severity": "low",
        "url": "http://target.test/x",
        "evidence": "证据",
        "extra": extra or {},
        "unknown_reason": reason,
    }


def _write_report(tmp_path, results, coverage=None) -> str:
    data = {
        "target": "http://target.test/",
        "mode": "p",
        "scan_time": "2026-12-16 00:00:00",
        "request_count": 3,
        "results": results,
    }
    if coverage is not None:
        data["coverage"] = coverage
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_select_retry_plugins_filters_actionability():
    rows = [
        _row("A", STATUS_UNKNOWN, "auth_wall"),
        _row("B", STATUS_UNKNOWN, "brute_blocked"),
        _row("C", STATUS_CONFIRMED),
        _row("D", STATUS_UNKNOWN, "no_login_page"),
        _row("E", STATUS_UNKNOWN, "unclassified"),
        _row("F", STATUS_UNKNOWN, "no_session"),
        _row("A", STATUS_UNKNOWN, "budget_exceeded"),  # 重复名只保留一次
    ]
    assert select_retry_plugins(rows) == ["A", "F"]


def test_select_retry_plugins_empty_when_nothing_actionable():
    rows = [
        _row("B", STATUS_UNKNOWN, "brute_blocked"),
        _row("D", STATUS_UNKNOWN, "no_login_page"),
        _row("C", STATUS_CONFIRMED),
    ]
    assert select_retry_plugins(rows) == []


def test_load_retry_source_from_report_json(tmp_path):
    path = _write_report(tmp_path, [_row("A", STATUS_UNKNOWN, "auth_wall")])
    info = load_retry_source(path)
    assert info["kind"] == "report"
    assert info["target"] == "http://target.test/"
    assert info["mode"] == "p"
    assert len(info["results"]) == 1


def test_load_retry_source_from_task_id(tmp_path):
    db = tmp_path / "tasks.db"
    storage = Storage(str(db))
    storage.save_task(
        "task-abc",
        {"task_id": "task-abc", "status": "done", "target": "http://target.test/", "mode": "u"},
    )
    storage.save_results("task-abc", [_row("A", STATUS_UNKNOWN, "no_session")])
    info = load_retry_source("task-abc", db_path=str(db))
    assert info["kind"] == "task"
    assert info["target"] == "http://target.test/"
    assert info["mode"] == "u"
    assert info["results"][0]["name"] == "A"


def test_load_retry_source_missing_raises(tmp_path):
    with pytest.raises(ValueError):
        load_retry_source(str(tmp_path / "missing.json"))


def test_rows_to_scan_results_restores_evidence():
    ev = {
        "schema_version": "1.0",
        "request_digest": "sha256:111",
        "response_digest": "sha256:222",
    }
    rows = [
        {
            "name": "A",
            "status": STATUS_CONFIRMED,
            "evidence": "命中",
            "evidence_v2": ev,
            "severity_cn": "低",  # 展示字段必须被过滤
            "next_action": "",
        }
    ]
    results = rows_to_scan_results(rows)
    assert len(results) == 1
    assert results[0].status == STATUS_CONFIRMED
    assert results[0].evidence_v2 is not None
    assert results[0].evidence_v2.request_digest == "sha256:111"


def test_source_attempt_and_apply_retry_target(tmp_path):
    report = _write_report(
        tmp_path,
        [
            _row("A", STATUS_UNKNOWN, "auth_wall", {"attempt": 2}),
            _row("B", STATUS_UNKNOWN, "brute_blocked"),
        ],
    )
    args = build_parser().parse_args(["-u", "http://target.test/", "--retry-unknown", report])
    info = apply_retry_target(args)
    assert info["plugins"] == ["A"]
    assert info["attempt"] == 3  # 来源 attempt=2 → 本次复扫 attempt=3
    assert args._retry_info is info

    req = _build_scan_request("u", "http://target.test/", args)
    assert req.plugins == ["A"]
    assert req.attempt == 3


def test_apply_retry_target_infers_target_and_mode_from_report(tmp_path):
    report = _write_report(tmp_path, [_row("A", STATUS_UNKNOWN, "no_session")])
    args = build_parser().parse_args(["--retry-unknown", report])
    apply_retry_target(args)
    assert args.p == "http://target.test/"
    info = args._retry_info
    assert info["attempt"] == 2


def test_apply_retry_target_noop_when_no_actionable_unknown(tmp_path, capsys):
    report = _write_report(tmp_path, [_row("B", STATUS_UNKNOWN, "brute_blocked")])
    args = build_parser().parse_args(["-u", "http://target.test/", "--retry-unknown", report])
    with pytest.raises(SystemExit) as excinfo:
        apply_retry_target(args)
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "没有可自动复扫的 UNKNOWN" in out


def test_emit_retry_report_diff_and_sidecar(tmp_path):
    report = _write_report(
        tmp_path,
        [
            _row("插件A", STATUS_UNKNOWN, "auth_wall"),
            _row("插件B", STATUS_UNKNOWN, "brute_blocked"),
            _row("插件C", STATUS_UNKNOWN, "no_login_page"),
            _row("插件E", STATUS_UNKNOWN, "unclassified"),
        ],
    )
    out_dir = tmp_path / "out"
    args = build_parser().parse_args(["-u", "http://target.test/", "--retry-unknown", report, "--report", str(out_dir)])
    apply_retry_target(args)

    new_results = [
        ScanResult(kind="vuln", name="插件A", status=STATUS_CONFIRMED, url="http://target.test/x", evidence="命中"),
        ScanResult(
            kind="info",
            name="插件B",
            status=STATUS_UNKNOWN,
            url="http://target.test/y",
            evidence="锁定",
            unknown_reason="brute_blocked",
        ),
    ]
    new_cov = build_coverage(new_results, candidates=["插件A", "插件B"], request_count=1)
    payload = emit_retry_report(new_results, new_cov, args)

    diff = payload["coverage_diff"]
    assert diff["before_effective_rate"] == 0.0
    assert diff["after_effective_rate"] == 0.5
    assert diff["determined_delta"] == 1
    assert diff["still_unknown"] == 1
    # 全量复扫（非 plan-step 子集）输出结构保持不变
    assert "scope" not in diff and "comparison" not in diff
    # brute_blocked 在复扫后仍 UNKNOWN，且给出人工处理提示（不自动再跑）
    assert payload["still_unknown"] == [{"name": "插件B", "unknown_reason": "brute_blocked", "next_action_flag": ""}]
    sidecar = out_dir / "coverage_diff.json"
    assert sidecar.is_file()
    saved = json.loads(sidecar.read_text(encoding="utf-8"))
    assert saved["attempt"] == 2
    assert saved["plugins"] == ["插件A"]
    assert saved["coverage_diff"]["determined_delta"] == 1


class _StubSession:
    session_id = "sess-retry"
    authenticated = None


class _RetryPlugin:
    name = "复扫测试-确认项"
    path_scope = "api"
    requires_auth = False

    def verify(self, target, session):
        return ScanResult(
            kind="vuln",
            name=self.name,
            status=STATUS_CONFIRMED,
            url=target + "x",
            evidence="命中",
            extra={"vuln_type": "sqli"},
        )


def test_engine_records_attempt_and_retry_count():
    engine = ScanEngine(retry_count=2)
    results = engine.run([_RetryPlugin], "http://target.test/", _StubSession())
    result = results[0]
    assert result.extra["attempt"] == 3
    assert result.evidence_v2 is not None
    assert result.evidence_v2.retry_count == 2


def test_engine_first_scan_does_not_add_attempt_to_extra():
    engine = ScanEngine(retry_count=0)
    results = engine.run([_RetryPlugin], "http://target.test/", _StubSession())
    assert "attempt" not in results[0].extra
    assert results[0].evidence_v2.retry_count == 0


def test_retry_flag_does_not_collide_with_schedule():
    parser = build_parser()
    args = parser.parse_args(["-u", "http://x/", "--retry-unknown", "r.json", "--schedule", "*/5 * * * *"])
    assert args.retry_unknown == "r.json"
    assert args.schedule == "*/5 * * * *"
