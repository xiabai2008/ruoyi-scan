"""v2.7 WP-D：复扫规划器 AI 说明层测试（只补说明、失败回退确定性计划）。"""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from common.models import STATUS_UNKNOWN
from lib import rescan_planner
from lib.ai_planner import (
    DEFAULT_PROMPT_VERSION,
    execute_rescan_plan,
)
from lib.ai_schemas import (
    validate_envelope,
    validate_rescan_plan_ai_output,
)
from tests.fake_llm_server import FakeLLMServer


def _row(name: str, reason: str, **extra) -> dict:
    return {
        "kind": "info",
        "name": name,
        "status": STATUS_UNKNOWN,
        "severity": "low",
        "url": "http://127.0.0.1:18080/?token=supersecret",
        "evidence": "Cookie: JSESSIONID=supersecret",
        "extra": {},
        "unknown_reason": reason,
        **extra,
    }


def _rows() -> list:
    return [
        _row("插件A", "auth_wall"),
        _row("插件B", "auth_wall"),
        _row("插件C", "budget_exceeded"),
        _row("插件D", "brute_blocked"),
    ]


def _clear_ai_env(monkeypatch, tmp_path) -> None:
    for key in list(os.environ):
        if key.startswith("RUOYI_AI_") or key == "RUOYI_SCAN_AI_CONFIG":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def _runtime(monkeypatch, tmp_path, base_url: str) -> object:
    from lib import ai_bootstrap

    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", base_url)
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_PROFILE", "local")
    monkeypatch.setenv("RUOYI_AI_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    return ai_bootstrap.resolve_runtime(None, feature="rescan_plan", explicit=True)


def _core_signature(plan: dict) -> list:
    return [
        (
            s["step_id"],
            s["priority"],
            list(s["plugins"]),
            s["expected_gain"],
            s["next_action_flag"],
            s["rationale"],
        )
        for s in plan["steps"]
    ]


def test_ai_success_only_adds_explanation_and_keeps_rule_order(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    rows = _rows()
    with FakeLLMServer("ok") as srv:
        rt = _runtime(monkeypatch, tmp_path, srv.base_url)
        plan, envelope, errors, version = execute_rescan_plan(
            rows,
            rt,
            target="http://127.0.0.1:18080/",
            mode="p",
            source="report.json",
            source_kind="report",
            task_id="task-plan-1",
        )
        assert len(srv.requests) == 1
        prompt = "\n".join(str(m.get("content", "")) for m in srv.requests[0]["json"]["messages"])
    deterministic = rescan_planner.build_rescan_plan(
        rows, target="http://127.0.0.1:18080/", mode="p", source="report.json", source_kind="report"
    )
    assert _core_signature(plan) == _core_signature(deterministic)
    assert plan["plan_mode"] == "llm_assisted"
    assert plan["advisory"] == rescan_planner.ADVISORY_AI
    assert plan["ai_summary"] == "mock 复扫计划概览"
    assert all(s["ai_explanation"].startswith("mock 复扫说明") for s in plan["steps"])
    assert envelope["feature"] == "rescan_plan"
    assert envelope["status"] == "ready"
    assert envelope["prompt_version"] == DEFAULT_PROMPT_VERSION
    assert envelope["usage"]["calls"] >= 1
    assert validate_envelope(envelope) == []
    assert envelope["sections"][0]["type"] == "rescan_plan"
    assert errors == []
    assert version == "rescan-plan-v1.0.0"
    # 只发送分组统计/插件名，不发送 URL/证据/凭据
    assert "<untrusted_target_data>" in prompt
    assert "可用 step_id：" in prompt
    assert "supersecret" not in prompt
    assert "Cookie" not in prompt


def test_ai_not_configured_or_disabled_keeps_deterministic_plan(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    from lib import ai_bootstrap

    rt = ai_bootstrap.resolve_runtime(None, feature="rescan_plan", explicit=True)
    assert rt.status == "not_configured"
    plan, envelope, errors, _v = execute_rescan_plan(_rows(), rt, source="report.json", source_kind="report")
    deterministic = rescan_planner.build_rescan_plan(_rows(), source="report.json", source_kind="report")
    assert _core_signature(plan) == _core_signature(deterministic)
    assert plan["plan_mode"] == "deterministic"
    assert plan["advisory"] == rescan_planner.ADVISORY_RULE
    assert plan["ai_summary"] == ""
    assert all(s["ai_explanation"] == "" for s in plan["steps"])
    assert envelope["status"] == "not_configured"
    assert envelope["usage"]["calls"] == 0
    assert errors == []

    monkeypatch.setenv("RUOYI_AI_DISABLED", "1")
    rt_disabled = ai_bootstrap.resolve_runtime(None, feature="rescan_plan", explicit=True)
    assert rt_disabled.status == "disabled"
    plan2, envelope2, errors2, _v2 = execute_rescan_plan(
        _rows(), rt_disabled, source="report.json", source_kind="report"
    )
    assert _core_signature(plan2) == _core_signature(deterministic)
    assert envelope2["status"] == "disabled"
    assert envelope2["reason"] == "disabled_by_kill_switch"
    assert errors2 == []


@pytest.mark.parametrize("mode", ["server_error", "invalid_json", "invalid_schema", "empty", "refusal"])
def test_ai_failures_fall_back_to_identical_deterministic_plan(monkeypatch, tmp_path, mode):
    _clear_ai_env(monkeypatch, tmp_path)
    rows = _rows()
    deterministic = rescan_planner.build_rescan_plan(rows, source="report.json", source_kind="report")
    with FakeLLMServer(mode) as srv:
        rt = _runtime(monkeypatch, tmp_path, srv.base_url)
        plan, envelope, errors, _v = execute_rescan_plan(rows, rt, source="report.json", source_kind="report")
    assert _core_signature(plan) == _core_signature(deterministic)
    assert plan["plan_mode"] == "deterministic"
    assert plan["advisory"] == rescan_planner.ADVISORY_RULE
    assert plan["ai_summary"] == ""
    assert envelope["status"] in ("fallback", "budget_exhausted")
    assert errors


def test_ai_unreachable_endpoint_falls_back_silently(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    from lib import ai_bootstrap

    monkeypatch.setenv("RUOYI_AI_ENABLED", "1")
    monkeypatch.setenv("RUOYI_AI_BASE_URL", "http://127.0.0.1:1/v1")
    monkeypatch.setenv("RUOYI_AI_MODEL", "mock-model")
    monkeypatch.setenv("RUOYI_AI_TIMEOUT", "1")
    rt = ai_bootstrap.resolve_runtime(None, feature="rescan_plan", explicit=True)
    plan, envelope, errors, _v = execute_rescan_plan(_rows(), rt, source="report.json", source_kind="report")
    deterministic = rescan_planner.build_rescan_plan(_rows(), source="report.json", source_kind="report")
    assert _core_signature(plan) == _core_signature(deterministic)
    assert envelope["status"] in ("fallback", "budget_exhausted")
    assert errors


def test_forbidden_verdict_in_ai_rationale_rejected(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    runtime = SimpleNamespace(
        status="ready",
        reason=None,
        enabled=True,
        config=SimpleNamespace(provider="mock", model="mock", profile="local", data_level="redacted", warnings=[]),
        make_gateway=lambda **_kw: None,
    )

    def llm(prompt):
        return json.dumps(
            {"summary": "总体说明", "rationale": {"auth_session": "这些项其实 SAFE 可直接忽略"}},
            ensure_ascii=False,
        )

    plan, envelope, errors, _v = execute_rescan_plan(
        _rows(), runtime, source="report.json", source_kind="report", llm_fn_override=llm
    )
    deterministic = rescan_planner.build_rescan_plan(_rows(), source="report.json", source_kind="report")
    assert _core_signature(plan) == _core_signature(deterministic)
    assert plan["plan_mode"] == "deterministic"
    assert envelope["status"] == "fallback"
    assert "invalid_output" in errors


def test_ai_extra_fields_cannot_change_order_plugins_or_flags(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    runtime = SimpleNamespace(
        status="ready",
        reason=None,
        enabled=True,
        config=SimpleNamespace(provider="mock", model="mock", profile="local", data_level="redacted", warnings=[]),
        make_gateway=lambda **_kw: None,
    )

    def llm(prompt):
        return json.dumps(
            {
                "summary": "概览",
                "rationale": {"auth_session": "先补高权会话收益最大", "invented_step": "虚构"},
                "steps": [{"step_id": "time_budget", "priority": 1, "plugins": ["被篡改"]}],
                "priority": 99,
            },
            ensure_ascii=False,
        )

    plan, envelope, _errors, _v = execute_rescan_plan(
        _rows(), runtime, source="report.json", source_kind="report", llm_fn_override=llm
    )
    deterministic = rescan_planner.build_rescan_plan(_rows(), source="report.json", source_kind="report")
    assert _core_signature(plan) == _core_signature(deterministic)
    assert plan["steps"][0]["step_id"] == "auth_session"
    assert plan["steps"][0]["plugins"] == ["插件A", "插件B"]
    assert plan["steps"][0]["ai_explanation"] == "先补高权会话收益最大"
    assert plan["ai_summary"] == "概览"
    assert envelope["status"] == "ready"
    assert plan["advisory"] == rescan_planner.ADVISORY_AI


def test_validate_rescan_plan_ai_output():
    ok, cleaned, err = validate_rescan_plan_ai_output({"summary": "s", "rationale": {"a": "r"}}, ["a", "b"])
    assert ok and err == ""
    assert cleaned == {"summary": "s", "rationale": {"a": "r"}}

    ok, cleaned, err = validate_rescan_plan_ai_output({"rationale": {"unknown": "x", "a": "ok"}}, ["a"])
    assert ok and cleaned["rationale"] == {"a": "ok"}

    for bad in (
        "not-a-dict",
        {},
        {"rationale": ["x"]},
        {"rationale": {"a": 3}},
        {"summary": "CONFIRMED"},
        {"rationale": {"a": "SAFE"}},
        {"status": "ready", "summary": "x"},
    ):
        ok, _cleaned, err = validate_rescan_plan_ai_output(bad, ["a"])
        assert not ok and err, bad


def test_plan_no_steps_skips_llm(monkeypatch, tmp_path):
    _clear_ai_env(monkeypatch, tmp_path)
    with FakeLLMServer("ok") as srv:
        rt = _runtime(monkeypatch, tmp_path, srv.base_url)
        plan, envelope, errors, _v = execute_rescan_plan(
            [_row("插件D", "brute_blocked")], rt, source="report.json", source_kind="report"
        )
        assert len(srv.requests) == 0
    assert plan["steps"] == []
    assert plan["plan_mode"] == "deterministic"
    assert envelope["status"] == "ready"
    assert envelope["usage"]["calls"] == 0
    assert errors == []
