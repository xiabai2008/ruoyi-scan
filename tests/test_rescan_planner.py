"""v2.7 WP-D：UNKNOWN 复扫规划器（确定性规则层 + CLI 联动）测试。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from cli.plan_runner import run_rescan_plan_mode
from cli.retry_runner import apply_retry_target, emit_retry_report, select_retry_plugins
from common.models import (
    ALL_UNKNOWN_REASONS,
    STATUS_CONFIRMED,
    STATUS_SAFE,
    STATUS_UNKNOWN,
    ScanResult,
    unknown_reason_action,
)
from core.coverage import ACTION_AUTO, actionability, build_coverage
from lib import rescan_planner
from main import build_parser


def _row(name: str, status: str, reason: str = "", evidence: str = "证据", url: str = "http://target.test/x") -> dict:
    return {
        "kind": "info",
        "name": name,
        "status": status,
        "severity": "low",
        "url": url,
        "evidence": evidence,
        "extra": {},
        "unknown_reason": reason,
    }


def _write_report(tmp_path: Path, results: list, coverage: dict | None = None) -> str:
    data = {
        "target": "http://target.test/",
        "mode": "p",
        "scan_time": "2026-12-26 00:00:00",
        "request_count": 7,
        "results": results,
    }
    if coverage is not None:
        data["coverage"] = coverage
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return str(path)


def _isolate_ai(monkeypatch, tmp_path: Path) -> None:
    for key in list(__import__("os").environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def test_plan_groups_and_sorts_by_gain_then_cost():
    rows = [
        _row("A", STATUS_UNKNOWN, "auth_wall"),
        _row("B", STATUS_UNKNOWN, "auth_wall"),
        _row("C", STATUS_UNKNOWN, "no_session"),
        _row("D", STATUS_UNKNOWN, "budget_exceeded"),
        _row("E", STATUS_UNKNOWN, "budget_exceeded"),
        _row("F", STATUS_UNKNOWN, "blocked"),
        _row("G", STATUS_UNKNOWN, "no_lowpriv"),
        _row("H", STATUS_UNKNOWN, "brute_blocked"),
        _row("I", STATUS_UNKNOWN, "no_evidence"),
        _row("J", STATUS_UNKNOWN, "endpoint_absent"),
        _row("K", STATUS_CONFIRMED),
        _row("L", STATUS_SAFE),
    ]
    plan = rescan_planner.build_rescan_plan(
        rows, target="http://target.test/", source="report.json", source_kind="report"
    )
    steps = plan["steps"]
    assert [s["step_id"] for s in steps] == ["auth_session", "time_budget", "waf_bypass", "low_priv_account"]
    assert [s["priority"] for s in steps] == [1, 2, 3, 4]
    assert [s["expected_gain"] for s in steps] == [3, 2, 1, 1]
    auth = steps[0]
    assert auth["plugins"] == ["A", "B", "C"]
    assert auth["unknown_reasons"] == {"auth_wall": 2, "no_session": 1}
    assert auth["next_action_flag"] == "--auth-login user:pass"
    assert auth["preconditions"][0]["requires_user_authorization"] is True
    assert auth["risk_level"] == "high"
    assert auth["command_hint"] == "ruoyi-scan --retry-unknown report.json --plan-step 1 --auth-login user:pass"
    assert auto_plugins_from_steps(plan) == ["A", "B", "C", "D", "E", "F", "G"]
    assert select_retry_plugins(rows) == ["A", "B", "C", "D", "E", "F", "G"]
    # manual / not_applicable 永不进入自动步骤
    step_plugins = set(auto_plugins_from_steps(plan))
    assert "H" not in step_plugins and "I" not in step_plugins and "J" not in step_plugins
    manual = {m["reason"]: m for m in plan["manual_items"]}
    assert set(manual) == {"brute_blocked", "no_evidence"}
    assert "不要继续爆破" in manual["brute_blocked"]["why_manual"]
    assert [item["reason"] for item in plan["not_applicable_items"]] == ["endpoint_absent"]
    summary = plan["summary"]
    assert summary["unknown_total"] == 10
    assert summary["auto"] == 7
    assert summary["manual"] == 2
    assert summary["not_applicable"] == 1
    assert summary["steps"] == 4
    assert summary["actionable_plugins"] == 7
    assert plan["plan_mode"] == "deterministic"
    assert plan["advisory"] == rescan_planner.ADVISORY_RULE
    assert plan["report_hash"].startswith("sha256:")


def auto_plugins_from_steps(plan: dict) -> list:
    out = []
    for step in plan["steps"]:
        for name in step["plugins"]:
            if name not in out:
                out.append(name)
    return out


def test_all_auto_reasons_map_to_steps_with_matching_action_flag():
    for reason in ALL_UNKNOWN_REASONS:
        if actionability(reason) != ACTION_AUTO:
            continue
        plan = rescan_planner.build_rescan_plan(
            [_row("P_" + reason, STATUS_UNKNOWN, reason)], source="r.json", source_kind="report"
        )
        assert plan["steps"], reason
        step = plan["steps"][0]
        assert step["plugins"] == ["P_" + reason]
        assert step["next_action_flag"] == unknown_reason_action(reason)["flag"], reason
        assert step["reason_actions"][reason]["flag"] == unknown_reason_action(reason)["flag"]


def test_unknown_reason_empty_stays_manual_and_does_not_expand_auto_set():
    rows = [_row("A", STATUS_UNKNOWN, "")]
    plan = rescan_planner.build_rescan_plan(rows, source="r.json", source_kind="report")
    assert plan["steps"] == []
    assert plan["summary"]["auto"] == 0
    assert plan["manual_items"][0]["reason"] == "unclassified"
    assert select_retry_plugins(rows) == []


def test_report_hash_is_stable_and_changes_with_results():
    rows = [_row("A", STATUS_UNKNOWN, "auth_wall")]
    assert rescan_planner.report_hash(rows) == rescan_planner.report_hash(list(rows))
    changed = [_row("A", STATUS_UNKNOWN, "no_session")]
    assert rescan_planner.report_hash(rows) != rescan_planner.report_hash(changed)


def test_select_plan_step_numeric_id_and_errors():
    plan = rescan_planner.build_rescan_plan(
        [
            _row("A", STATUS_UNKNOWN, "auth_wall"),
            _row("B", STATUS_UNKNOWN, "auth_wall"),
            _row("C", STATUS_UNKNOWN, "budget_exceeded"),
        ],
        source="report.json",
        source_kind="report",
    )
    assert rescan_planner.select_plan_step(plan, "1")["step_id"] == "auth_session"
    assert rescan_planner.select_plan_step(plan, "2")["step_id"] == "time_budget"
    assert rescan_planner.select_plan_step(plan, "time_budget")["step_id"] == "time_budget"
    with pytest.raises(ValueError):
        rescan_planner.select_plan_step(plan, "9")
    with pytest.raises(ValueError):
        rescan_planner.select_plan_step(plan, "nope")
    with pytest.raises(ValueError):
        rescan_planner.select_plan_step({"steps": []}, "1")


def test_write_plan_file_and_render_text(tmp_path):
    plan = rescan_planner.build_rescan_plan(
        [
            _row("插件A", STATUS_UNKNOWN, "auth_wall"),
            _row("插件B", STATUS_UNKNOWN, "brute_blocked"),
        ],
        target="http://target.test/",
        source="report.json",
        source_kind="report",
    )
    path = rescan_planner.write_plan_file(str(tmp_path / "out"), plan)
    saved = json.loads(Path(path).read_text(encoding="utf-8"))
    assert saved["schema_version"] == "1.0"
    assert saved["steps"][0]["plugins"] == ["插件A"]
    text = rescan_planner.render_plan_text(plan, use_color=False)
    assert "UNKNOWN 复扫计划" in text
    assert "[auth_session]" in text
    assert "预期收益 1 个插件" in text
    assert "命令：ruoyi-scan --retry-unknown report.json --plan-step 1 --auth-login user:pass" in text
    assert "人工复核（不进入自动复扫）" in text
    assert "计划仅为建议，不会自动执行" in text


def test_plan_step_filters_retry_plugins_and_writes_plan(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(
        tmp_path,
        [
            _row("A", STATUS_UNKNOWN, "auth_wall"),
            _row("B", STATUS_UNKNOWN, "auth_wall"),
            _row("C", STATUS_UNKNOWN, "budget_exceeded"),
            _row("D", STATUS_UNKNOWN, "brute_blocked"),
        ],
    )
    out_dir = tmp_path / "out"
    args = build_parser().parse_args(
        ["--retry-unknown", report, "--plan-step", "time_budget", "--report", str(out_dir), "--ai-disabled"]
    )
    info = apply_retry_target(args)
    assert info["plugins"] == ["C"]
    assert info["plan_step"] == "time_budget"
    assert info["attempt"] == 2
    assert args.p == "http://target.test/"
    assert (out_dir / "rescan_plan.json").is_file()
    assert (out_dir / "rescan_plan.ai.json").is_file()
    cap = capsys.readouterr().out
    assert "UNKNOWN 复扫计划" in cap
    assert "计划步骤 time_budget" in cap
    assert "只重跑 1 个插件" in cap
    saved = json.loads((out_dir / "rescan_plan.json").read_text(encoding="utf-8"))
    assert saved["plan_mode"] == "deterministic"


def test_with_ai_plan_without_step_keeps_existing_execution_set(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(
        tmp_path,
        [
            _row("A", STATUS_UNKNOWN, "auth_wall"),
            _row("C", STATUS_UNKNOWN, "budget_exceeded"),
            _row("D", STATUS_UNKNOWN, "brute_blocked"),
        ],
    )
    args = build_parser().parse_args(["--retry-unknown", report, "--with-ai-plan", "--ai-disabled"])
    info = apply_retry_target(args)
    assert info["plugins"] == ["A", "C"]
    assert "plan_step" not in info
    out = capsys.readouterr().out
    assert "UNKNOWN 复扫计划" in out
    assert "只重跑 2 个插件" in out


def test_plan_step_subset_coverage_diff_is_na_not_misleading_drop(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(
        tmp_path,
        [
            _row("Good", STATUS_CONFIRMED),
            _row("A", STATUS_UNKNOWN, "auth_wall"),
            _row("C", STATUS_UNKNOWN, "budget_exceeded"),
        ],
    )
    out_dir = tmp_path / "out"
    args = build_parser().parse_args(
        [
            "--retry-unknown",
            report,
            "--plan-step",
            "time_budget",
            "--report",
            str(out_dir),
            "--ai-disabled",
        ]
    )
    info = apply_retry_target(args)
    assert info["plugins"] == ["C"]
    assert info["plan_step"] == "time_budget"
    capsys.readouterr()  # 清掉计划文本，只看复扫结果输出

    # 来源全量 1/3 已判定；子集复扫把 C 从 UNKNOWN 变成 CONFIRMED。
    # 旧口径会显示 33.3% → 0.0%（未重跑插件被算作丢失），新口径必须标 N/A。
    new_results = [
        ScanResult(kind="vuln", name="C", status=STATUS_CONFIRMED, url="http://target.test/x", evidence="命中")
    ]
    new_cov = build_coverage(new_results, candidates=["C"], request_count=1)
    payload = emit_retry_report(new_results, new_cov, args)
    diff = payload["coverage_diff"]
    assert diff["scope"] == "subset"
    assert diff["comparison"] == "N/A"
    assert diff["before_effective_rate"] is None
    assert diff["after_effective_rate"] is None
    assert diff["plan_step"] == "time_budget"
    assert diff["subset_plugins"] == ["C"]
    assert diff["subset_before_effective_rate"] == 0.0
    assert diff["subset_after_effective_rate"] == 1.0
    assert diff["determined_delta"] == 1
    assert diff["source_effective_rate"] == pytest.approx(1 / 3)
    assert diff["still_unknown"] == 0
    out = capsys.readouterr().out
    assert "全局有效判定率 N/A" in out
    assert "子集复扫，未重跑插件不计作丢失" in out
    assert "33.3% → 0.0%" not in out
    saved = json.loads((out_dir / "coverage_diff.json").read_text(encoding="utf-8"))
    assert saved["coverage_diff"]["comparison"] == "N/A"
    assert saved["coverage_diff"]["subset_plugins"] == ["C"]


def test_plan_step_subset_still_unknown_counts_subset_only(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(
        tmp_path,
        [
            _row("Good", STATUS_CONFIRMED),
            _row("A", STATUS_UNKNOWN, "auth_wall"),
            _row("C", STATUS_UNKNOWN, "budget_exceeded"),
        ],
    )
    args = build_parser().parse_args(["--retry-unknown", report, "--plan-step", "time_budget", "--ai-disabled"])
    apply_retry_target(args)
    capsys.readouterr()
    still_c = [
        ScanResult(
            kind="info",
            name="C",
            status=STATUS_UNKNOWN,
            url="http://target.test/y",
            evidence="预算不足",
            unknown_reason="budget_exceeded",
        )
    ]
    new_cov = build_coverage(still_c, candidates=["C"], request_count=0)
    payload = emit_retry_report(still_c, new_cov, args)
    diff = payload["coverage_diff"]
    assert diff["comparison"] == "N/A"
    assert diff["before_effective_rate"] is None
    assert diff["after_effective_rate"] is None
    assert diff["determined_delta"] == 0
    assert diff["still_unknown"] == 1
    assert payload["still_unknown"][0]["name"] == "C"


def test_plan_step_invalid_exits_2(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(tmp_path, [_row("A", STATUS_UNKNOWN, "auth_wall")])
    args = build_parser().parse_args(["--retry-unknown", report, "--plan-step", "9", "--ai-disabled"])
    with pytest.raises(SystemExit) as exc:
        apply_retry_target(args)
    assert exc.value.code == 2
    assert "没有第 9 步" in capsys.readouterr().out


def test_run_ai_rescan_plan_mode_writes_plan_and_sidecar(tmp_path, monkeypatch, capsys):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(
        tmp_path,
        [_row("A", STATUS_UNKNOWN, "auth_wall"), _row("B", STATUS_UNKNOWN, "brute_blocked")],
    )
    out_dir = tmp_path / "plan_out"
    args = build_parser().parse_args(["--ai-rescan-plan", report, "--report", str(out_dir), "--ai-disabled"])
    assert run_rescan_plan_mode(args) == 0
    plan_file = out_dir / "rescan_plan.json"
    envelope_file = out_dir / "rescan_plan.ai.json"
    assert plan_file.is_file() and envelope_file.is_file()
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    envelope = json.loads(envelope_file.read_text(encoding="utf-8"))
    assert plan["steps"][0]["step_id"] == "auth_session"
    assert envelope["feature"] == "rescan_plan"
    assert envelope["status"] == "disabled"
    assert envelope["sections"][0]["type"] == "rescan_plan"
    out = capsys.readouterr().out
    assert "复扫计划已写入" in out
    assert "已使用确定性规则计划" in out


def test_ai_strict_returns_3_when_plan_ai_disabled(tmp_path, monkeypatch):
    _isolate_ai(monkeypatch, tmp_path)
    report = _write_report(tmp_path, [_row("A", STATUS_UNKNOWN, "auth_wall")])
    args = build_parser().parse_args(
        ["--ai-rescan-plan", report, "--report", str(tmp_path / "o"), "--ai-disabled", "--ai-strict"]
    )
    with pytest.raises(SystemExit) as exc:
        run_rescan_plan_mode(args)
    assert exc.value.code == 3


def test_main_validates_planner_flag_boundaries(monkeypatch, capsys):
    import main as main_mod

    monkeypatch.setattr(sys, "argv", ["main.py", "--with-ai-plan"])
    with pytest.raises(SystemExit) as exc:
        main_mod.main()
    assert exc.value.code == 2
    assert "--with-ai-plan / --plan-step 需配合 --retry-unknown" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["main.py", "--ai-rescan-plan", "r.json", "-u", "http://127.0.0.1:1/"])
    with pytest.raises(SystemExit) as exc2:
        main_mod.main()
    assert exc2.value.code == 2
    assert "只生成复扫计划" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["main.py", "--ai-rescan-plan", "r.json", "--retry-unknown", "r.json"])
    with pytest.raises(SystemExit) as exc3:
        main_mod.main()
    assert exc3.value.code == 2
    assert "不能与 --retry-unknown" in capsys.readouterr().out


def test_parser_flags_do_not_collide():
    args = build_parser().parse_args(
        [
            "-u",
            "http://x/",
            "--retry-unknown",
            "r.json",
            "--with-ai-plan",
            "--plan-step",
            "1",
            "--ai-rescan-plan",
            "r.json",
        ]
    )
    assert args.with_ai_plan is True
    assert args.plan_step == "1"
    assert args.ai_rescan_plan == "r.json"
